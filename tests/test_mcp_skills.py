"""Skills over MCP (SEP-2640, `io.modelcontextprotocol/skills`) on the gateway.

The gateway serves one warehouse skill, `skill://<slug>/SKILL.md` with `references/*.md`, scoped to each caller's
groups and selectors. These tests check it on the wire in both protocol eras (`server/discover`, `skills/list`,
`skills/get`, `resources/read`, `resources/directory/read`, `resources/list`), verify every file against its listed
size, digest and frontmatter with the SDK's own client, and pin what a caller may never see: another group's
catalog, restricted columns, a hidden tool, any skill at all without a grant. They also pin the startup checks,
the per-file byte cap, digest stability across processes, and that a failing skill build never takes
`resources/list` down.
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import re
import subprocess
import sys
import time
from pathlib import Path

import anyio
import pytest
from mcp import Client
from mcp.extensions.skills.catalog import SkillCatalog
from mcp.extensions.skills.client import SkillsClientExtension, verify_file
from mcp.extensions.skills.types import Skill
from starlette.testclient import TestClient
from test_mcp_scoping import (
    ACME,
    ALL_TOOLS,
    ANALYTICS,
    KEYS_JSON,
    LEGACY,
    MARKETING,
    MODERN,
    PROFILES,
    VERSIONS,
    Wire,
    gateway,
)
from test_server_and_triage import OBS_CONFIG, ROOT, FakeBQClient

from refdesk import semantic as semantic_module
from refdesk.config import (
    MAX_SERVER_NAME_JSON_BYTES,
    ConceptSpec,
    MetricSpec,
    PolicyRule,
    TableSpec,
    load_gateway_config,
)
from refdesk.policy import PolicyEngine
from refdesk.question_app import QUESTIONS_APP_URI
from refdesk.semantic import (
    SKILL_REFERENCE_MAX_BYTES,
    SemanticEngine,
    check_skill_frontmatter,
)
from refdesk.server import MAX_SKILL_CATALOG_CACHE, GatewayRuntime, build_asgi_app, create_mcp_server

SKILL = "skill://acme-commerce/SKILL.md"
ROOT_DIR = "skill://acme-commerce"
REFS = {name: f"skill://acme-commerce/references/{name}.md" for name in ("concepts", "metrics", "tables")}
EXTENSION = "io.modelcontextprotocol/skills"
RESTRICTED_COLUMNS = ("customer_email", "customer_id")  # acme-commerce personal-data columns
OBS_KEYS_JSON = json.dumps({
    "editorial": {"key": "test-key-skills-editorial-0123", "groups": ["group:default/editorial"]},
    "analytics": {"key": "test-key-skills-analytics-0123", "groups": ["group:default/analytics"]},
})
STANDALONE = ROOT / "examples" / "standalone" / "gateway.yaml"
STANDALONE_SKILL = "skill://standalone-marketing-warehouse-governed-bigquery-mcp"
PRIVACY = "group:default/privacy"  # exempt from the standalone example's personal-data column forbid
PRIVACY_KEYS = {"restricted": "test-key-skills-restricted-0123", "exempt": "test-key-skills-exempt-01234"}
PRIVACY_KEYS_JSON = json.dumps({
    "restricted": {"key": PRIVACY_KEYS["restricted"], "groups": [ANALYTICS]},
    "exempt": {"key": PRIVACY_KEYS["exempt"], "groups": [ANALYTICS, PRIVACY]},
})
# What the observatory fixture hides from its editorial group (see test_policy_and_semantics).
EDITORIAL_HIDDEN = (
    "ai_crawler_request_share", "request_activity_daily", "page_events_dedup", "edge_request_activity", "obs_telemetry",
)


def _error(reply) -> dict:
    assert reply.status == 200 and "result" not in reply.message, reply.raw
    return reply.message["error"]


def _files(wire: Wire) -> dict[str, str]:
    """Every skill file `wire`'s caller can read, by URI, after checking each against its `skills/list` entry."""
    files: dict[str, str] = {}
    for entry in wire.result("skills/list")["skills"]:
        skill = Skill.model_validate(entry)
        for resource in skill.resources:
            contents = wire.result("resources/read", {"uri": resource.uri})["contents"]
            assert [item["uri"] for item in contents] == [resource.uri]
            verify_file(skill, resource.uri, contents[0]["text"].encode("utf-8"))
            files[resource.uri] = contents[0]["text"]
    return files


def _names(text: str, name: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", text) is not None


# --- The extension on the wire ----------------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
def test_skill_is_advertised_listed_fetched_read_and_browsed_on_both_eras(version):
    with gateway() as gw:
        wire = Wire(gw.client, version)
        handshake = wire.handshake().message["result"]
        assert handshake["capabilities"]["extensions"][EXTENSION] == {"directoryRead": True}

        listed = wire.result("skills/list")
        assert [skill["uri"] for skill in listed["skills"]] == [SKILL]
        entry = listed["skills"][0]
        assert entry["frontmatter"] == {
            "name": "acme-commerce", "description": gw.rt.semantic.skill_description(),
        }
        assert [r["uri"] for r in entry["resources"]] == [SKILL, REFS["concepts"], REFS["metrics"], REFS["tables"]]
        assert wire.result("skills/get", {"uri": SKILL})["skill"] == entry

        files = _files(wire)
        assert files[SKILL].startswith("---\nname: acme-commerce\n")
        assert "[Metrics](references/metrics.md)" in files[SKILL]

        root = wire.result("resources/directory/read", {"uri": ROOT_DIR})["resources"]
        assert [r["uri"] for r in root] == [SKILL, f"{ROOT_DIR}/references"]
        refs = wire.result("resources/directory/read", {"uri": f"{ROOT_DIR}/references"})["resources"]
        assert sorted(r["uri"] for r in refs) == sorted(REFS.values())
        assert _error(wire.send("resources/directory/read", {"uri": ROOT_DIR + "/"}))["code"] == -32602

        if version == MODERN:  # caching hints exist from 2026-07-28 on: one user's skill is never a shared entry
            for method, params in (
                ("skills/list", {}), ("skills/get", {"uri": SKILL}), ("resources/list", {}),
                ("resources/read", {"uri": SKILL}), ("resources/directory/read", {"uri": ROOT_DIR}),
            ):
                assert wire.result(method, params)["cacheScope"] == "private", method


def test_modern_resources_read_of_a_skill_needs_its_mcp_name_header():
    with gateway() as gw:
        headers = {
            "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
            "Authorization": "Bearer test-key-scoping-marketing-0123", "MCP-Protocol-Version": MODERN,
            "Mcp-Method": "resources/read",
        }
        meta = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
        body = {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": SKILL, "_meta": meta}}
        response = gw.client.post("/mcp", headers=headers, content=json.dumps(body))
        assert response.status_code == 400 and json.loads(response.content)["error"]["code"] == -32020


def test_every_file_verifies_through_the_sdk_skills_client():
    async def main() -> dict[str, bytes]:
        mcp, _ = create_mcp_server(ACME, bq_client=FakeBQClient(rows=[]))
        async with Client(mcp, extensions=[SkillsClientExtension()]) as client:
            skills = client.extension(SkillsClientExtension)
            listed = await skills.list_skills()
            assert listed.cache_scope == "private" and [skill.uri for skill in listed.skills] == [SKILL]
            (skill,) = listed.skills
            assert (await skills.get_skill(SKILL)).skill == skill
            # read_file checks size, SHA-256 digest and, for SKILL.md, YAML 1.2 frontmatter parity with the entry.
            read = {resource.uri: (await skills.read_file(skill, resource.uri)).content for resource in skill.resources}
            assert (await skills.read_file(skill, "references/metrics.md")).content == read[REFS["metrics"]]
            return read

    read = anyio.run(main)
    assert set(read) == {SKILL, *REFS.values()}


def test_resources_list_shows_each_skill_file_once_beside_the_other_resources():
    with gateway() as gw:
        wire = Wire(gw.client, LEGACY)
        for params in ({}, {"cursor": "ignored"}):
            listed = wire.result("resources/list", params)
            uris = [resource["uri"] for resource in listed["resources"]]
            assert "nextCursor" not in listed
            assert sorted(uris) == sorted({QUESTIONS_APP_URI, "guide://agent-skill", SKILL, *REFS.values()})
            assert len(uris) == len(set(uris))
        assert [t["uriTemplate"] for t in wire.result("resources/templates/list")["resourceTemplates"]] == [
            "metric://{name}", "concept://{name}",
        ]


# --- Scope: groups, selectors, grants ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", ["", *PROFILES])
def test_no_skill_file_names_a_hidden_tool_or_a_restricted_column(version, query):
    visible = PROFILES.get(query, ALL_TOOLS)
    with gateway() as gw:
        for key in ("marketing", "analytics"):
            files = _files(Wire(gw.client, version, key=key, query=query))
            text = "\n".join(files.values())
            for tool in set(ALL_TOOLS) - set(visible):
                assert not _names(text, tool), (key, query, tool)
            for column in RESTRICTED_COLUMNS:
                assert column not in text, (key, query, column)
            for metric in ACME.metrics:  # names and descriptions only, never canonical SQL
                assert metric.sql_expression not in text and "SAFE_DIVIDE" not in text
            if not files:
                # no workflow tool, no skill: feedback alone, or the questions surface
                assert visible in (("report_feedback",), ("list_questions", "get_question", "answer_question")), visible


def test_selectors_choose_the_reference_files():
    with gateway() as gw:
        def uris(query: str) -> list[str]:
            return sorted(_files(Wire(gw.client, LEGACY, query=query)))

        assert uris("") == sorted([SKILL, *REFS.values()])
        assert uris("?toolsets=catalog") == [SKILL, REFS["tables"]]
        assert uris("?toolsets=metrics") == [SKILL, REFS["metrics"]]
        assert uris("?toolsets=concepts") == [SKILL, REFS["concepts"]]
        assert uris("?toolsets=query") == [SKILL, REFS["tables"]]
        assert uris("?toolsets=feedback") == []
        read_only = _files(Wire(gw.client, LEGACY, query="?read_only=true"))
        assert sorted(read_only) == sorted([SKILL, *REFS.values()]) and "report_feedback" not in read_only[SKILL]
        assert "report_feedback" in _files(Wire(gw.client, LEGACY))[SKILL]


@pytest.mark.parametrize("version", VERSIONS)
def test_a_hidden_skill_file_reads_exactly_like_an_unknown_one(version):
    with gateway() as gw:
        catalog = Wire(gw.client, version, query="?toolsets=catalog")
        for uri in (REFS["metrics"], REFS["concepts"], "skill://acme-commerce/references/nope.md"):
            error = _error(catalog.send("resources/read", {"uri": uri}))
            assert error == {"code": -32602, "message": f"Unknown resource: {uri}", "data": {"uri": uri}}


@pytest.mark.parametrize("version", VERSIONS)
def test_a_caller_without_a_grant_is_served_no_skill(version):
    with gateway() as gw:
        nogrant = Wire(gw.client, version, key="nogrant")
        assert nogrant.result("skills/list")["skills"] == []
        assert _error(nogrant.send("skills/get", {"uri": SKILL})) == {
            "code": -32602, "message": f"Unknown skill: {SKILL}", "data": {"uri": SKILL},
        }
        for uri in (SKILL, *REFS.values()):
            assert _error(nogrant.send("resources/read", {"uri": uri}))["message"] == f"Unknown resource: {uri}"
        assert _error(nogrant.send("resources/directory/read", {"uri": ROOT_DIR}))["code"] == -32602
        assert not [r for r in nogrant.result("resources/list")["resources"] if r["uri"].startswith("skill://")]
        # The control: a granted caller of the same server is served the skill.
        assert Wire(gw.client, version).result("skills/list")["skills"]


@pytest.mark.parametrize("key", PRIVACY_KEYS)
@pytest.mark.parametrize("query", ["", "?read_only=true"])
def test_reference_text_naming_a_restricted_column_or_a_hidden_tool_is_left_out(key, query):
    """One approved table, metric and concept whose catalog text names the restricted `buyer_email_hash` and/or
    `report_feedback`: each text is shown only to a caller who may read that column and call that tool."""
    both = "Deduplicated by buyer_email_hash. Use report_feedback for corrections."
    standalone = load_gateway_config(STANDALONE)
    (orders,), (cvr,) = standalone.tables, standalone.metrics
    config = dataclasses.replace(
        standalone,
        tables=(dataclasses.replace(orders, description=both),),
        metrics=(dataclasses.replace(cvr, display_name="CVR by buyer_email_hash", description="Fix it with report_feedback."),),
        concepts=(ConceptSpec(concept_id="concept:acme/order", title="Order", description=both),),
    )
    app, _ = build_asgi_app(config, bq_client=FakeBQClient(rows=[]), keys_json=PRIVACY_KEYS_JSON)
    with TestClient(app) as client:
        files = _files(Wire(client, LEGACY, query=query, headers={"Authorization": f"Bearer {PRIVACY_KEYS[key]}"}))
    refs = {name: files[f"{STANDALONE_SKILL}/references/{name}.md"] for name in ("tables", "metrics", "concepts")}
    column_ok, tool_ok = key == "exempt", query == ""
    assert ("buyer_email_hash" in "\n".join(files.values())) == column_ok
    assert ("report_feedback" in "\n".join(refs.values())) == tool_ok
    assert (both in refs["tables"]) == (both in refs["concepts"]) == (column_ok and tool_ok)
    assert ("CVR by buyer_email_hash" in refs["metrics"]) == column_ok
    assert ("Fix it with report_feedback." in refs["metrics"]) == tool_ok
    # Identifiers always stay; only the text that names something the caller may not use goes.
    assert "curated.orders_daily`" in refs["tables"] and "- `conversion_rate`" in refs["metrics"]
    assert "- `concept:acme/order` — Order" in refs["concepts"]


def test_visible_display_labels_cannot_cancel_restricted_column_or_hidden_tool_exclusions():
    """Even when a visible metric's display_name equals a hidden tool (`report_feedback`) or a visible concept's
    title equals a restricted column (`buyer_email_hash`), both stay excluded from every scoped reference."""
    standalone = load_gateway_config(STANDALONE)
    (orders,), (cvr,) = standalone.tables, standalone.metrics
    config = dataclasses.replace(
        standalone,
        tables=(dataclasses.replace(orders, description="Keyed on buyer_email_hash. Call report_feedback for gaps."),),
        metrics=(dataclasses.replace(cvr, display_name="report_feedback", description="Normal CVR."),),
        concepts=(ConceptSpec(concept_id="concept:acme/identity", title="buyer_email_hash", description="Normal note."),),
    )
    app, _ = build_asgi_app(config, bq_client=FakeBQClient(rows=[]), keys_json=PRIVACY_KEYS_JSON)
    with TestClient(app) as client:
        files = _files(Wire(
            client, LEGACY, query="?read_only=true", headers={"Authorization": f"Bearer {PRIVACY_KEYS['restricted']}"},
        ))
    all_text = "\n".join(files.values())
    assert "buyer_email_hash" not in all_text
    assert "report_feedback" not in all_text
    assert "- `acme-dwh.curated.orders_daily`\n" in files[f"{STANDALONE_SKILL}/references/tables.md"]
    assert "- `conversion_rate` — Normal CVR.\n" in files[f"{STANDALONE_SKILL}/references/metrics.md"]
    assert "- `concept:acme/identity` — Normal note.\n" in files[f"{STANDALONE_SKILL}/references/concepts.md"]


def test_each_group_sees_only_its_own_metrics_tables_and_concepts():
    config = load_gateway_config(OBS_CONFIG)
    app, _ = build_asgi_app(config, bq_client=FakeBQClient(rows=[]), keys_json=OBS_KEYS_JSON)
    with TestClient(app) as client:
        def text(key: str) -> str:
            wire = Wire(client, LEGACY, headers={"Authorization": f"Bearer {key}"})
            return "\n".join(_files(wire).values())

        editorial, analytics = text("test-key-skills-editorial-0123"), text("test-key-skills-analytics-0123")
    for needle in EDITORIAL_HIDDEN:
        assert needle not in editorial, needle
        assert needle in analytics, needle
    assert "organic_ctr" in editorial and "granted_page_views_daily" in editorial


def test_groups_outside_every_policy_share_one_cached_catalog():
    rt = GatewayRuntime(ACME)
    visible = frozenset(ALL_TOOLS)
    first = rt.skill_catalog((MARKETING, "group:x/unrelated"), visible)
    assert rt.skill_catalog((MARKETING, "group:y/other"), visible) is first
    assert rt.skill_catalog((MARKETING,), visible) is first
    assert rt.skill_catalog((ANALYTICS,), visible) is not first
    assert list(first.skills) == [SKILL]


def test_the_skill_catalog_cache_is_bounded():
    rt = GatewayRuntime(ACME)
    tools = sorted(ALL_TOOLS)
    for mask in range(1, 2 ** len(tools)):
        rt.skill_catalog((MARKETING,), frozenset(t for i, t in enumerate(tools) if mask >> i & 1))
    assert len(rt._skill_catalogs) == MAX_SKILL_CATALOG_CACHE < 2 ** len(tools) - 1


class NoBigQuery:
    """A BigQuery client that fails any use: building a skill must never call BigQuery."""

    def __getattr__(self, name):
        raise AssertionError(f"BigQuery called: {name}")


def _discovery_config(**changes):
    standalone = load_gateway_config(ROOT / "examples" / "standalone" / "gateway.yaml")
    return dataclasses.replace(standalone, tables=(), metrics=(), **changes)


def test_discovery_mode_serves_a_skill_without_calling_bigquery():
    config = _discovery_config(policies=(), default_allow_dataset=True)
    app, rt = build_asgi_app(config, bq_client=NoBigQuery(), keys_json=KEYS_JSON)
    with TestClient(app) as client:
        files = _files(Wire(client, LEGACY))
    assert sorted(files) == ["skill://standalone-marketing-warehouse-governed-bigquery-mcp/SKILL.md"]
    assert "references/" not in next(iter(files.values()))  # no declared tables, metrics or concepts to list


@pytest.mark.parametrize("changes", [
    {"policies": (), "default_allow_dataset": False},  # list_tables could list nothing
    {"policies": (PolicyRule(rule_id="other", effect="permit", resource_kind="dataset",
                             principal_groups=("group:default/other",)),)},
])
def test_discovery_mode_without_a_dataset_grant_serves_no_skill(changes):
    config = _discovery_config(**changes)
    app, _ = build_asgi_app(config, bq_client=NoBigQuery(), keys_json=KEYS_JSON)
    with TestClient(app) as client:
        assert Wire(client, LEGACY).result("skills/list")["skills"] == []


@pytest.mark.parametrize(("key", "forbid", "served"), [
    ("analytics", False, True),   # the example's permit names curated.orders_daily for this group
    ("marketing", False, False),  # default deny: no permit names this group
    ("analytics", True, False),   # a forbid on that table still wins
])
def test_discovery_mode_applies_a_permit_that_names_one_table_without_calling_bigquery(key, forbid, served):
    policies = load_gateway_config(STANDALONE).policies
    if forbid:
        policies += (PolicyRule(rule_id="yaml.block_orders", effect="forbid", resource_kind="dataset",
                                resource_id="acme-dwh.curated.orders_daily"),)
    config = _discovery_config(policies=policies)
    app, rt = build_asgi_app(config, bq_client=NoBigQuery(), keys_json=KEYS_JSON)
    with TestClient(app) as client:
        listed = Wire(client, LEGACY, key=key).result("skills/list")["skills"]
    assert [skill["uri"] for skill in listed] == ([f"{STANDALONE_SKILL}/SKILL.md"] if served else [])
    assert len(rt._skill_catalogs) == 1  # built and cached: a build that touched BigQuery would fail, never cached


# --- Failure isolation and the worker thread --------------------------------------------------------------------

class _Records(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.ERROR)
        self.records: list[logging.LogRecord] = []

    def emit(self, record):
        self.records.append(record)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_failing_skill_build_serves_no_skill_and_leaves_resources_list_working(version, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    # On the logger itself: build_asgi_app's configure_logging() replaces the root handlers.
    logger, records = logging.getLogger("refdesk.skills"), _Records()
    logger.addHandler(records)
    try:
        with gateway() as gw:
            monkeypatch.setattr(gw.rt.semantic, "build_skill_bundle", broken)
            wire = Wire(gw.client, version)
            assert [r["uri"] for r in wire.result("resources/list")["resources"]] == [QUESTIONS_APP_URI, "guide://agent-skill"]
            assert wire.result("skills/list")["skills"] == []
            assert "Agent Skill" in wire.result("resources/read", {"uri": "guide://agent-skill"})["contents"][0]["text"]
            assert _error(wire.send("resources/read", {"uri": SKILL}))["code"] == -32602
            assert gw.rt._skill_catalogs == {}  # a failure is never cached
    finally:
        logger.removeHandler(records)
    assert records.records and all(record.exc_info for record in records.records)


def test_a_skill_is_built_on_a_worker_thread_once_per_cache_key(monkeypatch):
    with gateway() as gw:
        real, threads = gw.rt.semantic.build_skill_bundle, []

        def recording(*args, **kwargs):
            try:
                asyncio.get_running_loop()
                threads.append("event loop")
            except RuntimeError:
                threads.append("worker")
            return real(*args, **kwargs)

        monkeypatch.setattr(gw.rt.semantic, "build_skill_bundle", recording)
        wire = Wire(gw.client, MODERN)
        for method in ("skills/list", "resources/list", "skills/list"):
            wire.result(method)
        assert threads == ["worker"]


# --- Content limits ---------------------------------------------------------------------------------------------

def _large_config(count: int = 800):
    filler = "x" * 180
    tables = tuple(
        TableSpec(dataset_id=f"curated_mart.t{i:04d}", project="acme-analytics", dataset="curated_mart",
                  table=f"t{i:04d}", description=f"Table {i} {filler}")
        for i in range(count)
    )
    metrics = tuple(
        MetricSpec(metric_id=f"metric:x/m{i:04d}", name=f"m{i:04d}", display_name=f"Metric {i}",
                   description=f"Metric {i} {filler}", sql_expression="SUM(1)")
        for i in range(count)
    )
    concepts = tuple(ConceptSpec(concept_id=f"concept:x/c{i:04d}", title=f"C {i}", description=filler) for i in range(count))
    return dataclasses.replace(ACME, tables=tables, metrics=metrics, concepts=concepts, policies=(), stringline_root="")


def test_reference_files_stop_at_the_byte_cap_with_a_deterministic_tail():
    sem = SemanticEngine(_large_config(), PolicyEngine(_large_config()))
    sem.check_skill_bundle()
    full = SkillCatalog(sem.build_skill_bundle()).files
    assert full == SkillCatalog(sem.build_skill_bundle()).files
    for name, tool in (("tables", "list_tables"), ("metrics", "list_metrics"), ("concepts", None)):
        text = full[f"acme-commerce/references/{name}.md"]
        assert SKILL_REFERENCE_MAX_BYTES - 300 < len(text.encode("utf-8")) <= SKILL_REFERENCE_MAX_BYTES
        kept = text.count("\n- `")
        tail = f"\n{800 - kept} more {name} not listed here." + (f" Call `{tool}` for the rest." if tool else "") + "\n"
        assert text.endswith(tail), text[-200:]
    query_only = SkillCatalog(sem.build_skill_bundle(visible_tools=frozenset({"run_query"}))).files
    tables = query_only["acme-commerce/references/tables.md"]
    assert tables.endswith(" more tables not listed here.\n") and "list_tables" not in tables


def test_references_give_exact_usable_identifiers_that_round_trip_through_tools():
    """Two projects' `curated.orders_daily` are two `project.dataset.table` entries, a 300-character table name is
    listed whole and round-trips through `describe_table`, metric/concept references publish only unambiguous lookup
    keys within `get_metric`/`get_concept`'s 160-char cap (falling back to unique aliases/IDs and omitting ambiguous
    or unlookupable entries regardless of order), and every published identifier resolves to its exact object via
    `tools/call`."""
    standalone = load_gateway_config(STANDALONE)
    (orders,) = standalone.tables
    long_table = "t" * 300
    tables = (
        orders,
        dataclasses.replace(orders, project="acme-dwh-eu"),
        dataclasses.replace(orders, table=long_table, dataset_id=f"curated.{long_table}", description="d" * 400),
    )
    max_metric = MetricSpec(
        metric_id="metric:x/" + "m" * 160, name="m" * 160, display_name="L" * 300, description="",
        sql_expression="SUM(orders)", source_tables=(orders.fq_name,),
    )
    aliased_metric = MetricSpec(
        metric_id="metric:x/" + "a" * 300, name="a" * 300, display_name="Aliased", description="Has short synonym.",
        synonyms=("short_metric_alias",), sql_expression="SUM(sessions)", source_tables=(orders.fq_name,),
    )
    shared_metric_a = MetricSpec(
        metric_id="metric:x/shared_a", name="shared_metric", display_name="Shared A", description="",
        sql_expression="SUM(orders)", source_tables=(orders.fq_name,),
    )
    shared_metric_b = MetricSpec(
        metric_id="metric:x/shared_b", name="shared_metric", display_name="Shared B", description="",
        sql_expression="SUM(sessions)", source_tables=(orders.fq_name,),
    )
    unlookupable_metric = MetricSpec(
        metric_id="metric:x/" + "u" * 300, name="u" * 300, display_name="U" * 300, description="",
        sql_expression="COUNT(*)", source_tables=(orders.fq_name,),
    )
    max_concept = ConceptSpec(concept_id="concept:x/" + "c" * 150, title="Max Concept", description="")
    aliased_concept = ConceptSpec(concept_id="concept:x/" + "z" * 300, title="Short Concept Title", description="")
    dup_concept_a = ConceptSpec(concept_id="concept:x/" + "d" * 180, title="Orders", description="")
    dup_concept_b = ConceptSpec(concept_id="concept:x/" + "e" * 180, title="Orders", description="")
    unlookupable_concept = ConceptSpec(concept_id="concept:x/" + "q" * 300, title="Q" * 300, description="")
    keys_json = '{"local": "test-key-roundtrip-0123456789"}'

    for concept_pair in ((dup_concept_a, dup_concept_b), (dup_concept_b, dup_concept_a)):
        config = dataclasses.replace(
            standalone,
            tables=tables,
            metrics=(max_metric, aliased_metric, shared_metric_a, shared_metric_b, unlookupable_metric),
            concepts=(max_concept, aliased_concept, *concept_pair, unlookupable_concept),
            policies=(),
            allowed_datasets=(("acme-dwh", "curated"), ("acme-dwh-eu", "curated")),
        )
        app, _ = build_asgi_app(config, bq_client=FakeBQClient(rows=[]), keys_json=keys_json)
        with TestClient(app) as client:
            wire = Wire(client, MODERN, headers={"Authorization": "Bearer test-key-roundtrip-0123456789"})
            files = _files(wire)

            table_lines = files[f"{STANDALONE_SKILL}/references/tables.md"].splitlines()[2:]
            table_ids = [line.split("`")[1] for line in table_lines]
            assert table_ids == sorted(t.fq_name for t in tables)
            assert table_lines[2] == f"- `{tables[2].fq_name}` — {'d' * 197}..."
            for fq in table_ids:
                res = wire.result("tools/call", {"name": "describe_table", "arguments": {"table": fq}})
                assert not res.get("isError") and res["structuredContent"]["fq_name"] == fq, (fq, res)

            metric_lines = files[f"{STANDALONE_SKILL}/references/metrics.md"].splitlines()[2:]
            metric_keys = [line.split("`")[1] for line in metric_lines]
            expected_metrics = {
                "short_metric_alias": aliased_metric.metric_id,
                max_metric.name: max_metric.metric_id,
                shared_metric_a.metric_id: shared_metric_a.metric_id,
                shared_metric_b.metric_id: shared_metric_b.metric_id,
            }
            assert metric_keys == list(expected_metrics)
            assert f"- `{max_metric.name}` — {'L' * 117}...\n" in files[f"{STANDALONE_SKILL}/references/metrics.md"]
            assert unlookupable_metric.name not in files[f"{STANDALONE_SKILL}/references/metrics.md"]
            for key, expected_id in expected_metrics.items():
                res = wire.result("tools/call", {"name": "get_metric", "arguments": {"query": key}})
                body = res["structuredContent"]
                assert not res.get("isError") and not body["ambiguous"] and body["metric_id"] == expected_id, (key, res)

            concept_lines = files[f"{STANDALONE_SKILL}/references/concepts.md"].splitlines()[2:]
            concept_keys = [line.split("`")[1] for line in concept_lines]
            expected_concepts = {
                max_concept.concept_id: max_concept.concept_id,
                "Short Concept Title": aliased_concept.concept_id,
            }
            assert concept_keys == list(expected_concepts)
            assert "Orders" not in files[f"{STANDALONE_SKILL}/references/concepts.md"]
            assert unlookupable_concept.concept_id not in files[f"{STANDALONE_SKILL}/references/concepts.md"]
            for key, expected_id in expected_concepts.items():
                res = wire.result("tools/call", {"name": "get_concept", "arguments": {"query": key}})
                body = res["structuredContent"]
                assert not res.get("isError") and body["concept_id"] == expected_id, (key, res)


def test_building_metric_references_scales_linearly():
    """Ordinary unique metric names resolve via a precomputed index in linear time, not an O(n^2) scan."""
    standalone = load_gateway_config(STANDALONE)
    (orders,) = standalone.tables
    metrics = tuple(
        MetricSpec(
            metric_id=f"metric:x/m{i}", name=f"metric_{i}", display_name=f"Metric {i}",
            description="Metric description.", sql_expression="COUNT(*)", source_tables=(orders.fq_name,),
        )
        for i in range(4_000)
    )
    config = dataclasses.replace(standalone, metrics=metrics, policies=())
    engine = SemanticEngine(config, PolicyEngine(config))
    t0 = time.perf_counter()
    bundle = engine.build_skill_bundle()
    elapsed = time.perf_counter() - t0
    assert bundle is not None and f"{bundle.name}/references/metrics.md" in SkillCatalog(bundle).files
    assert elapsed < 0.25, f"build_skill_bundle(4000 metrics) took {elapsed:.3f}s (quadratic scan)"


def test_bundle_digests_are_identical_across_processes_with_different_hash_seeds():
    script = """
import dataclasses, json, sys
sys.path[:0] = [sys.argv[1], sys.argv[2]]
from test_mcp_skills import _large_config
from refdesk.config import load_gateway_config
from refdesk.server import GatewayRuntime
out = []
acme = load_gateway_config(sys.argv[3])
for config in (acme, _large_config(60)):
    rt = GatewayRuntime(config)
    for groups in (("group:default/marketing",), ("group:default/analytics", "group:default/marketing")):
        for visible in (None, ("list_tables", "describe_table", "run_query"), ("get_metric", "list_metrics", "get_concept")):
            tools = frozenset(visible or ("list_tables", "describe_table", "list_metrics", "get_metric", "get_concept",
                                          "run_query", "report_feedback"))
            catalog = rt.skill_catalog(groups, tools)
            out.append([r.model_dump() for skill in catalog.skills.values() for r in skill.resources])
print(json.dumps(out))
"""
    tests_dir, src_dir = str(Path(__file__).parent), str(ROOT / "src")
    acme_path = str(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
    outputs = []
    for seed in ("1", "2", "12345"):
        result = subprocess.run(
            [sys.executable, "-c", script, tests_dir, src_dir, acme_path], capture_output=True, text=True, check=True,
            env={"PYTHONHASHSEED": seed, "PATH": "/usr/bin:/bin"}, cwd=ROOT,
        )
        outputs.append(json.loads(result.stdout.strip().splitlines()[-1]))
    assert outputs[0] == outputs[1] == outputs[2]
    assert all(outputs[0]) and len({json.dumps(x) for x in outputs[0]}) > 1


# --- Startup checks ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["anthropic-skills", "my-claude-skill", "Upper", "x" * 65, "", "a--b", "-a"])
def test_startup_check_refuses_a_skill_name_claude_would_refuse(name):
    with pytest.raises(ValueError, match="Skill name"):
        check_skill_frontmatter(name, "Governed analytics.")


@pytest.mark.parametrize("description", [
    "", "a & b", "a --- b", "\ufeffa", "x" * 1025, "<b>bold</b>", "two\nlines", "tab\there", "nul\x00",
])
def test_startup_check_refuses_a_description_claude_would_refuse(description):
    with pytest.raises(ValueError, match="Skill description"):
        check_skill_frontmatter("acme-commerce", description)


def test_startup_check_round_trips_yaml_sensitive_values():
    for description in ("yes", "2026-01-01", "1e3", "null", 'quote " and \\ backslash', "key: value # not a comment"):
        assert check_skill_frontmatter("acme-commerce", description) == {"name": "acme-commerce", "description": description}


@pytest.mark.parametrize("server_name", [
    'Claude: "Anthropic" `ticks` #1 --- <b>bold</b>\nsecond line \\ back slash & co',
    "x" * MAX_SERVER_NAME_JSON_BYTES,  # the longest name the config accepts
    "Claude Anthropic",
    "Café — 🚀 warehouse: {a: [b]} &amp; \ufeff\u2028 -\u200b-\u200b-",
])
def test_hostile_server_names_still_give_a_valid_served_skill(server_name):
    config = dataclasses.replace(ACME, server_name=server_name)
    sem = SemanticEngine(config, PolicyEngine(config))
    sem.check_skill_bundle()
    description = sem.skill_description()
    assert "&" not in description and "---" not in description and "\ufeff" not in description
    (skill,) = SkillCatalog(sem.build_skill_bundle((MARKETING,))).skills.values()
    assert skill.frontmatter == {"name": sem.skill_name, "description": description}


def test_a_skill_claude_would_refuse_fails_the_boot(monkeypatch):
    monkeypatch.setattr(SemanticEngine, "skill_description", lambda self: "Analytics & more")
    with pytest.raises(ValueError, match="Skill description"):
        create_mcp_server(ACME, bq_client=FakeBQClient(rows=[]))
    monkeypatch.setattr(semantic_module, "SKILL_MD_MAX_BYTES", 100)
    monkeypatch.setattr(SemanticEngine, "skill_description", lambda self: "Analytics.")
    with pytest.raises(ValueError, match="SKILL.md exceeds"):
        create_mcp_server(ACME, bq_client=FakeBQClient(rows=[]))
