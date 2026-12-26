"""Fail-closed Cedar parsing, policy/config validation, policy-filtered semantics, and skill export."""
from __future__ import annotations

import dataclasses
import re
import zipfile
from pathlib import Path

import pytest
import yaml

from refdesk.config import (
    MAX_SERVER_NAME_JSON_BYTES,
    ConceptSpec,
    MetricSpec,
    QueryLimits,
    TableSpec,
    _load_triage,
    load_gateway_config,
)
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.stringline_loader import PolicyParseError, load_stringline_estate, parse_cedar_policies

ROOT = Path(__file__).resolve().parents[1]
OBS_DIR = ROOT / "tests" / "fixtures" / "acme-observatory"
OBS_CONFIG = OBS_DIR / "gateway.yaml"
STANDALONE_CONFIG = ROOT / "examples" / "standalone" / "gateway.yaml"

EDITORIAL = ("group:default/editorial",)
ANALYTICS = ("group:default/analytics",)
PRIVACY = ("group:default/analytics", "group:default/privacy")

ACT = 'action == Acme::Action::"query"'
VALID = f'permit (principal in Acme::Group::"g", {ACT}, resource == Acme::Dataset::"d");\n'
COL_FORBID = f"forbid (principal, {ACT}, resource is Acme::Column)"


# ---------------------------------------------------------------------------
# Cedar parser
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "text,statement,offending",
    [
        pytest.param(f'{COL_FORBID} when {{ resource.owner != "none" }};', 1, "owner", id="unknown-when-attribute"),
        pytest.param(f'{COL_FORBID} when {{ resource.personalData == "none" }};', 1, "==", id="unknown-when-operator"),
        pytest.param(f'{COL_FORBID} when {{ resource.personalData != "direct" }};', 1, "direct", id="unknown-when-literal"),
        pytest.param(
            f'forbid (principal, {ACT}, resource == Acme::Dataset::"d") when {{ resource.personalData != "none" }};',
            1, "when", id="when-on-dataset-forbid",
        ),
        pytest.param(
            VALID + f'permit (principal in Acme::Group::"g", {ACT}, resource == Acme::Dataset::"d") when {{ context.ip == "1" }};',
            2, "when", id="when-on-permit",
        ),
        pytest.param(f'permit (principal, {ACT}, resource) unless {{ principal in Acme::Group::"x" }};', 1, "unless", id="unless-on-permit"),
        pytest.param(f'permit (principal == Acme::User::"alice", {ACT}, resource);', 1, "==", id="principal-eq-user"),
        pytest.param(f'permit (principal in Acme::User::"alice", {ACT}, resource);', 1, "User", id="principal-in-user"),
        pytest.param(f'permit (principal in Acme::Group::"g) , evil", {ACT}, resource);', 1, "g) , evil", id="group-id-with-paren"),
        pytest.param(f'permit (principal in Acme::Group::"group://evil", {ACT}, resource);', 1, "group://evil", id="group-id-with-slashes"),
        pytest.param(r'permit (principal in Acme::Group::"a\"b", ' + ACT + ", resource);", 1, 'a"b', id="group-id-with-quote"),
        pytest.param('permit (principal, action == Acme::Action::"delete", resource);', 1, "delete", id="action-delete"),
        pytest.param('permit (principal, action in [Acme::Action::"query"], resource);', 1, "in", id="action-in-list"),
        pytest.param('permit (principal, action, resource);', 1, ",", id="action-unconstrained"),
        pytest.param(f'permit (principal, {ACT}, resource) garbage;', 1, "garbage", id="garbage-before-semicolon"),
        pytest.param(VALID + "garbage", 2, "garbage", id="garbage-after-statement"),
        pytest.param(VALID + 'permit (principal in Acme::Group::"g\n, ' + ACT, 2, "unterminated string", id="unclosed-string"),
        pytest.param(VALID + 'permit (principal in Acme::Group::"g', 2, "unterminated string", id="unclosed-string-at-eof"),
        pytest.param(f"permit (principal, {ACT}, resource", 1, "end of input", id="unclosed-paren"),
        pytest.param(f'{COL_FORBID} when {{ resource.personalData != "none" ;', 1, ";", id="unclosed-brace"),
        pytest.param(f"permit (principal, {ACT}, resource)", 1, "end of input", id="missing-semicolon"),
        pytest.param(f'@advice("x") permit (principal, {ACT}, resource);', 1, "advice", id="unknown-annotation"),
        pytest.param(f'permit (principal, {ACT}, resource in Acme::Dataset::"d");', 1, "in", id="resource-in"),
        pytest.param(f'permit (principal, {ACT}, resource == Acme::Table::"d");', 1, "Table", id="resource-unknown-type"),
        pytest.param(f"{COL_FORBID};", 1, ";", id="column-forbid-without-when"),
        pytest.param(f"permit (principal, {ACT}, resource is Acme::Column);", 1, "permit", id="column-permit"),
        pytest.param(
            f'{COL_FORBID} when {{ resource.personalData != "none" }} '
            'unless { principal in Acme::Group::"a" && principal in Acme::Group::"b" };',
            1, "&", id="unless-with-and",
        ),
        pytest.param(f'permit (principal in Other::Group::"g", {ACT}, resource);', 1, "Acme", id="mixed-namespaces"),
        pytest.param(VALID.replace("permit", '@id("x") permit') * 2, 2, "permit", id="duplicate-id"),
        pytest.param("// only a comment\n#", 1, "#", id="comment-then-invalid-token"),
        pytest.param('permit(principal, action == A::Action::"query", resource);\n#', 2, "#", id="invalid-token-after-statement"),
        pytest.param(f"{COL_FORBID};#", 1, "requires", id="statement-checked-before-next-token"),
    ],
)
def test_cedar_parser_rejects_unenforceable_policies(text: str, statement: int, offending: str):
    with pytest.raises(PolicyParseError) as exc_info:
        parse_cedar_policies(text, source_name="policies/bad.cedar")
    msg = str(exc_info.value)
    assert msg.startswith("policies/bad.cedar: ")
    assert f"statement {statement}:" in msg
    assert offending in msg


def test_cedar_parser_is_string_aware_and_supports_the_full_subset():
    text = (
        '// comment with "quotes" and ) parens; permit (principal, action, resource);\n'
        '@id("ds.forbid") // trailing comment\n'
        f'forbid (principal in Acme::Group::"group:default/contractors", {ACT}, resource == Acme::Dataset::"dataset:x/y")\n'
        '  unless { principal in Acme::Group::"group:default/a" || principal in Acme::Group::"group:default/b" };\n'
        f'permit (principal in Acme::Group::"group:default/\\u{{61}}nalytics", {ACT}, resource);\n'
        f'{COL_FORBID} unless {{ principal in Acme::Group::"p" }} when {{ resource.personalData != "none" }};\n'
    )
    rules = parse_cedar_policies(text, source_name="p.cedar")
    assert [r.rule_id for r in rules] == ["ds.forbid", "p.cedar#2", "p.cedar#3"]
    assert rules[0].effect == "forbid" and rules[0].resource_id == "dataset:x/y"
    assert rules[0].principal_groups == ("group:default/contractors",)
    assert rules[0].unless_groups == ("group:default/a", "group:default/b")
    assert rules[1].principal_groups == ("group:default/analytics",) and rules[1].resource_id is None
    assert rules[2].resource_kind == "column" and rules[2].personal_data_ne_none and rules[2].unless_groups == ("p",)
    assert parse_cedar_policies("") == []
    assert parse_cedar_policies("// nothing here\n") == []


def test_observatory_cedar_parses_to_exact_rules():
    text = (OBS_DIR / "policies" / "observatory.cedar").read_text(encoding="utf-8")
    rules = parse_cedar_policies(text, source_name="policies/observatory.cedar")
    assert [(r.rule_id, r.effect) for r in rules] == [
        ("observatory.editorial_read_page_views", "permit"),
        ("observatory.editorial_read_gsc", "permit"),
        ("observatory.analytics_read_page_views", "permit"),
        ("observatory.analytics_read_gsc", "permit"),
        ("observatory.analytics_read_request_activity", "permit"),
        ("telemetry.analytics_read_page_events", "permit"),
        ("global.personal_data_restricted", "forbid"),
    ]
    assert all(r.resource_kind == "dataset" and r.resource_id and len(r.principal_groups) == 1 for r in rules[:6])
    forbid = rules[6]
    assert (forbid.resource_kind, forbid.resource_id, forbid.principal_groups) == ("column", None, ())
    assert forbid.personal_data_ne_none is True
    assert forbid.unless_groups == ("group:default/privacy",)


def test_missing_or_non_directory_estate_fails_closed(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_stringline_estate(tmp_path / "missing", default_project="p", default_dataset="d")
    not_a_dir = tmp_path / "estate.txt"
    not_a_dir.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        load_stringline_estate(not_a_dir, default_project="p", default_dataset="d")

    with pytest.raises(FileNotFoundError):
        load_gateway_config(_write_gateway(tmp_path, _standalone_doc(stringline={"estate_dir": "missing"})))
    with pytest.raises(ValueError, match="estate_dir"):
        load_gateway_config(_write_gateway(tmp_path, _standalone_doc(stringline={})))


# ---------------------------------------------------------------------------
# Config + PolicyEngine fail-closed behaviour
# ---------------------------------------------------------------------------

def _standalone_doc(tables=("orders_daily", "refunds_daily"), policies=None, **extra) -> dict:
    doc: dict = {
        "server": {"name": "Test Warehouse"},
        "bigquery": {
            "billing_project": "acme-bill",
            "data_project": "acme-dwh",
            "default_dataset": "curated",
            "allowed_datasets": ["acme-dwh.curated"],
        },
        "tables": [{"id": f"curated.{t}", "table": t} for t in tables],
    }
    if policies is not None:
        doc["policies"] = policies
    doc.update(extra)
    return doc


def _write_gateway(tmp_path: Path, doc: dict, name: str = "gateway.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _estate(tmp_path: Path, cedar: str | None) -> Path:
    estate = tmp_path / "estate"
    (estate / "policies").mkdir(parents=True)
    (estate / "stringline.yaml").write_text('stringline: "0.1"\norg: acme\n', encoding="utf-8")
    if cedar is not None:
        (estate / "policies" / "p.cedar").write_text(cedar, encoding="utf-8")
    return _write_gateway(tmp_path, _standalone_doc(stringline={"estate_dir": "estate"}))


@pytest.mark.parametrize(
    "cedar",
    [
        None,
        "",
        f'{COL_FORBID} when {{ resource.personalData != "none" }};',
        f'forbid (principal in Acme::Group::"g", {ACT}, resource == Acme::Dataset::"curated.orders_daily");',
    ],
    ids=["no-policy-file", "empty-policy-file", "column-forbid-only", "dataset-forbid-only"],
)
def test_estate_without_dataset_permit_fails_to_load(tmp_path: Path, cedar: str | None):
    with pytest.raises(PolicyParseError, match="no dataset `permit`"):
        load_gateway_config(_estate(tmp_path, cedar))


def test_estate_with_invalid_policy_fails_to_load(tmp_path: Path):
    with pytest.raises(PolicyParseError, match=r"policies/p\.cedar: statement 2:"):
        load_gateway_config(_estate(tmp_path, VALID + 'permit (principal == Acme::User::"x", ' + ACT + ", resource);"))


def test_forbid_only_yaml_policy_set_is_default_deny(tmp_path: Path):
    cfg = load_gateway_config(
        _write_gateway(
            tmp_path,
            _standalone_doc(
                policies=[
                    {"id": "yaml.block_editorial", "effect": "forbid", "resource_id": "curated.orders_daily", "groups": list(EDITORIAL)}
                ],
                auth={"default_allow_dataset": True},  # must not re-open a configured policy set
            ),
        )
    )
    pe = PolicyEngine(cfg)
    orders, refunds = cfg.find_table("curated.orders_daily"), cfg.find_table("curated.refunds_daily")
    undeclared = TableSpec(dataset_id="curated.secret", project="acme-dwh", dataset="curated", table="secret")

    forbidden = pe.can_access_table(EDITORIAL, orders)
    assert forbidden.rule_id == "yaml.block_editorial"
    # The caller reads the reason: neither the rule nor the contract ID is in it (both stay in rule_id and telemetry).
    assert forbidden.reason == "Access to `curated.orders_daily` is forbidden by policy."
    for groups, table in [(ANALYTICS, orders), (ANALYTICS, refunds), (EDITORIAL, refunds), (ANALYTICS, undeclared)]:
        decision = pe.can_access_table(groups, table)
        assert (decision.allowed, decision.rule_id) == (False, "policy.default_deny")
        assert decision.reason.startswith(f"Groups {sorted(groups)} are not permitted to query `{table.short_name}`.")
        assert table.dataset_id not in decision.reason.replace(f"`{table.short_name}`", "")
    assert pe.visible_tables(ANALYTICS) == []


def test_standalone_without_dataset_rules_allows_only_declared_tables(tmp_path: Path):
    undeclared = TableSpec(dataset_id="curated.secret", project="acme-dwh", dataset="curated", table="secret")
    outside = TableSpec(dataset_id="raw.secret", project="acme-dwh", dataset="raw", table="secret")

    cfg = load_gateway_config(_write_gateway(tmp_path, _standalone_doc()))
    pe = PolicyEngine(cfg)
    assert cfg.default_allow_dataset is False
    assert pe.can_access_table(ANALYTICS, cfg.find_table("curated.orders_daily")).rule_id == "gateway.default_allow_dataset"
    assert pe.can_access_table(ANALYTICS, undeclared).rule_id == "policy.default_deny"

    cfg_open = load_gateway_config(_write_gateway(tmp_path, _standalone_doc(bigquery={**_standalone_doc()["bigquery"], "default_allow_dataset": True})))
    pe_open = PolicyEngine(cfg_open)
    assert cfg_open.default_allow_dataset is True
    assert pe_open.can_access_table(ANALYTICS, undeclared).allowed is True
    assert pe_open.can_access_table(ANALYTICS, outside).rule_id == "gateway.allowed_datasets"


def test_stringline_mode_denies_undeclared_tables_inside_allowed_datasets():
    cfg = load_gateway_config(OBS_CONFIG)
    undeclared = TableSpec(dataset_id="obs_curated.x", project="acme-observatory", dataset="obs_curated", table="x")
    assert PolicyEngine(cfg).can_access_table(PRIVACY, undeclared).rule_id == "policy.default_deny"


@pytest.mark.parametrize(
    "policy,match",
    [
        ({"id": "r", "resource_id": "curated.orders_daily", "groups": ["g"]}, "effect"),
        ({"id": "r", "effect": "allow", "resource_id": "curated.orders_daily"}, "effect"),
        ({"id": "r", "effect": "forbid", "resource_kind": "columns", "personal_data_ne_none": True}, "resource_kind"),
        ({"id": "r", "effect": "forbid", "resource_id": "curated.orders_daily", "groups": "group:default/editorial"}, "groups"),
        ({"id": "r", "effect": "forbid", "resource_kind": "column", "personal_data_ne_none": "yes"}, "personal_data_ne_none"),
        ({"id": "r", "effect": "forbid", "resource_kind": "column"}, "personal_data_ne_none"),
        ({"id": "r", "effect": "permit", "resource_kind": "column", "columns": ["email"]}, "column-level"),
    ],
    ids=["missing-effect", "invalid-effect", "invalid-kind", "groups-not-list", "non-bool-flag", "column-forbid-no-trigger", "column-permit"],
)
def test_yaml_policies_that_would_not_be_enforced_raise(tmp_path: Path, policy: dict, match: str):
    with pytest.raises(ValueError, match=match):
        load_gateway_config(_write_gateway(tmp_path, _standalone_doc(policies=[policy])))


def test_config_defaults_and_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("REFDESK_ACTOR_HASH_SALT", raising=False)
    assert load_gateway_config(STANDALONE_CONFIG).telemetry.actor_hash_salt == ""
    obs = load_gateway_config(OBS_CONFIG)
    assert obs.telemetry.actor_hash_salt == ""
    assert obs.triage.max_bytes_billed_gib == 1.0
    assert obs.triage.dataset_layers == {"obs_telemetry": "staging", "obs_searchconsole": "staging"}
    assert ("acme-observatory", "bing_webmaster") not in obs.authorized_view_upstream_datasets
    assert "2026-11-18" not in obs.instructions_extra

    defaults = load_gateway_config(_write_gateway(tmp_path, _standalone_doc()))
    assert (defaults.triage.max_bytes_billed_gib, defaults.triage.dataset_layers) == (1.0, {})

    for bad in [
        {"triage": {"max_bytes_billed_gib": 0}},
        {"triage": {"max_bytes_billed_gib": 0.009}},  # below BigQuery's 10 MiB minimum billed bytes
        {"triage": {"max_bytes_billed_gib": float("nan")}},
        {"triage": {"max_bytes_billed_gib": True}},
        {"triage": {"dataset_layers": {"x": "gold"}}},
        {"triage": {"max_bytes": 1}},
        {"auth": {"default_allow_dataset": "false"}},
        {"auth": {"default_allow_dataset": True}, "bigquery": {**_standalone_doc()["bigquery"], "default_allow_dataset": False}},
    ]:
        with pytest.raises(ValueError):
            load_gateway_config(_write_gateway(tmp_path, _standalone_doc(**bad)))


def _limits_doc(**limits) -> dict:
    doc = _standalone_doc()
    doc["bigquery"]["limits"] = limits
    return doc


@pytest.mark.parametrize(
    "limits",
    [
        {"max_bytes_billed_gib": 0.001},          # ~1 MiB: below BigQuery's 10 MiB minimum billed bytes
        {"max_bytes_billed_gib": 0},
        {"max_bytes_billed_gib": "5"},
        {"max_bytes_billed_gib": True},
        {"max_bytes_billed_gib": float("inf")},
        {"max_dry_run_bytes": 0},
        {"max_dry_run_bytes": -1},
        {"max_dry_run_bytes": 1.5},
        {"max_dry_run_bytes": True},
        {"max_dry_run_bytes": "1048576"},
        {"max_bytes_billed_gib": 1, "max_dry_run_bytes": 2**30 + 1},  # a dry-run cap above the job cap
    ],
)
def test_query_limits_reject_unenforceable_byte_caps(tmp_path: Path, limits: dict):
    with pytest.raises(ValueError, match=r"max_bytes_billed_gib|max_dry_run_bytes"):
        load_gateway_config(_write_gateway(tmp_path, _limits_doc(**limits)))


def test_query_limits_accept_bigquery_minimum_and_sub_minimum_dry_run_cap(tmp_path: Path):
    minimum = load_gateway_config(_write_gateway(tmp_path, _limits_doc(max_bytes_billed_gib=10 / 1024)))
    assert minimum.limits.max_bytes_billed == 10 * 2**20
    assert minimum.limits.max_dry_run_bytes is None and minimum.limits.dry_run_cap == 10 * 2**20

    tight = load_gateway_config(_write_gateway(tmp_path, _limits_doc(max_bytes_billed_gib=1, max_dry_run_bytes=2**20)))
    assert (tight.limits.max_bytes_billed, tight.limits.max_dry_run_bytes, tight.limits.dry_run_cap) == (2**30, 2**20, 2**20)
    assert load_gateway_config(STANDALONE_CONFIG).limits.dry_run_cap == 10 * 2**30


@pytest.mark.parametrize("days", [0, -1, 1.5, True, "30"])
def test_max_partition_span_days_must_be_a_positive_whole_number(tmp_path: Path, days):
    with pytest.raises(ValueError, match="max_partition_span_days"):
        load_gateway_config(_write_gateway(tmp_path, _limits_doc(max_partition_span_days=days)))
    with pytest.raises(ValueError, match="max_partition_span_days"):
        QueryLimits(max_partition_span_days=days)


def test_max_partition_span_days_is_off_unless_configured(tmp_path: Path):
    assert load_gateway_config(STANDALONE_CONFIG).limits.max_partition_span_days is None
    assert load_gateway_config(_write_gateway(tmp_path, _limits_doc(max_partition_span_days=None))).limits.max_partition_span_days is None
    assert load_gateway_config(_write_gateway(tmp_path, _limits_doc(max_partition_span_days=90))).limits.max_partition_span_days == 90


@pytest.mark.parametrize("layers", [False, 0, "", []])
def test_false_valued_dataset_layers_raise(layers):
    with pytest.raises(ValueError, match="dataset_layers"):
        _load_triage({"dataset_layers": layers})
    assert _load_triage({"dataset_layers": None}).dataset_layers == {}  # an empty YAML value means absent


# ---------------------------------------------------------------------------
# Policy-filtered semantics
# ---------------------------------------------------------------------------

@pytest.fixture()
def obs() -> tuple:
    cfg = load_gateway_config(OBS_CONFIG)
    return cfg, SemanticEngine(cfg, PolicyEngine(cfg))


def _with_metrics(cfg, *extra: MetricSpec) -> SemanticEngine:
    new_cfg = dataclasses.replace(cfg, metrics=cfg.metrics + extra)
    return SemanticEngine(new_cfg, PolicyEngine(new_cfg))


def test_editorial_cannot_see_ai_crawler_metric(obs):
    _, sem = obs
    hidden = "metric:observatory/ai_crawler_request_share"

    assert hidden not in [m["metric_id"] for m in sem.list_metrics(EDITORIAL)]
    assert sem.get_metric_detail("ai crawler share", EDITORIAL) is None
    assert sem.get_metric_detail("ai_crawler_request_share", EDITORIAL) is None
    assert hidden not in [m.metric_id for m in sem.search_metrics("crawler", EDITORIAL)]
    assert sem.is_hidden_metric("ai crawler share", EDITORIAL) is True
    assert sem.is_hidden_metric("organic ctr", EDITORIAL) is False
    assert sem.is_hidden_metric("no such metric", EDITORIAL) is False

    assert sem.get_metric_detail("ai crawler share", ANALYTICS)["metric_id"] == hidden
    assert sem.is_hidden_metric("ai crawler share", ANALYTICS) is False
    assert len(sem.list_metrics()) == len(sem.list_metrics(ANALYTICS)) == 5
    assert len(sem.list_metrics(EDITORIAL)) == 3


def test_metric_using_restricted_column_is_hidden(obs):
    cfg, _ = obs
    sem = _with_metrics(
        cfg,
        MetricSpec(
            metric_id="metric:telemetry/unique_clients",
            name="unique_clients",
            display_name="Unique Clients",
            description="Distinct pseudonymous clients.",
            sql_expression="COUNT(DISTINCT client_id)",
            source_tables=("acme-observatory.obs_telemetry.page_events_dedup",),
        ),
        MetricSpec(
            metric_id="metric:raw/x",
            name="raw_metric",
            display_name="Raw Metric",
            description="",
            sql_expression="SUM(x)",
            source_tables=("acme-observatory.obs_raw.events",),
        ),
    )
    assert sem.get_metric_detail("unique clients", ANALYTICS) is None
    assert sem.is_hidden_metric("unique clients", ANALYTICS) is True
    assert sem.get_metric_detail("unique clients", PRIVACY)["name"] == "unique_clients"
    assert sem.get_metric_detail("raw metric", PRIVACY) is None


@pytest.mark.parametrize(
    "sql,visible",
    [
        ("COUNTIF(page_path = 'client_id')", True),  # a string literal is not a column read
        ('COUNTIF(page_path = "client_id")', True),
        ("COUNT(*) -- client_id", True),
        ("COUNT(DISTINCT client_id)", False),
        ("COUNT(DISTINCT `client_id`)", False),
        ("COUNT(DISTINCT e.client_id)", False),
        ("COUNTIF(page_path = 'x'", False),  # unparseable: could read anything
    ],
)
def test_metric_visibility_reads_columns_not_literals(obs, sql: str, visible: bool):
    _, sem = obs
    metric = MetricSpec(
        metric_id="metric:telemetry/paths",
        name="paths",
        display_name="Paths",
        description="",
        sql_expression=sql,
        source_tables=("acme-observatory.obs_telemetry.page_events_dedup",),
    )
    assert sem.is_metric_visible(metric, ANALYTICS) is visible
    assert sem.is_metric_visible(metric, PRIVACY) is (sql != "COUNTIF(page_path = 'x'")


def _metric(sql: str, *source_tables: str) -> MetricSpec:
    return MetricSpec(
        metric_id="metric:test/m", name="m", display_name="M", description="", sql_expression=sql,
        source_tables=tuple(source_tables),
    )


EVENTS_FQ = "acme-observatory.obs_telemetry.page_events_dedup"
REQUESTS_FQ = "acme-observatory.obs_curated.request_activity_daily"


@pytest.mark.parametrize(
    "sql,sources,visible",
    [
        # run_query rejects `unlisted` on the contracted table, so the metric must not be advertised.
        ("COUNT(unlisted)", (EVENTS_FQ,), False),
        ("COUNT(e.unlisted)", (EVENTS_FQ,), False),
        ("COUNT(DISTINCT page_path)", (EVENTS_FQ,), True),
        ("COUNT(DISTINCT e.page_path)", (EVENTS_FQ,), True),      # alias.column
        ("COUNT(*)", (EVENTS_FQ,), True),
        ("SUM(request_count) + COUNT(page_path)", (EVENTS_FQ, REQUESTS_FQ), True),  # declared by some source
        ("SUM(request_count) + COUNT(unlisted)", (EVENTS_FQ, REQUESTS_FQ), False),
        # Without source tables nothing can resolve a column, so only a data-independent expression is visible.
        ("COUNT(page_path)", (), False),
        ("1", (), True),
        ("COUNTIF(", (), False),  # unparseable
    ],
)
def test_metric_visibility_applies_the_contract_allowlist(obs, sql, sources, visible):
    _, sem = obs
    assert sem.is_metric_visible(_metric(sql, *sources), ANALYTICS) is visible


def test_sourceless_metric_still_needs_a_visible_table(obs):
    cfg, sem = obs
    assert sem.is_metric_visible(_metric("1"), ANALYTICS) is True
    no_permits = dataclasses.replace(cfg, policies=())  # Stringline mode without permits: default deny
    assert SemanticEngine(no_permits, PolicyEngine(no_permits)).is_metric_visible(_metric("1"), ANALYTICS) is False


def test_concepts_follow_their_metrics_visibility(obs):
    _, sem = obs
    hidden = "concept:observatory/edge_request_activity"
    for query in ("edge_request_activity", hidden, "Edge Request"):
        assert sem.get_concept(query, EDITORIAL) is None
        assert sem.is_hidden_concept(query, EDITORIAL) is True
        assert sem.get_concept(query, ANALYTICS).concept_id == hidden
        assert sem.is_hidden_concept(query, ANALYTICS) is False
        assert sem.get_concept(query).concept_id == hidden  # no groups: the full catalog (CLI, export)
    assert sem.get_concept("page_view", EDITORIAL).concept_id == "concept:observatory/page_view"
    assert sem.is_hidden_concept("page_view", EDITORIAL) is False
    assert sem.is_hidden_concept("no such concept", EDITORIAL) is False
    assert sem.get_concept("   ", EDITORIAL) is None


def test_empty_and_stopword_queries_never_pick_a_metric(obs):
    _, sem = obs
    for query in ["", "   ", "rate", "total count", "what is the share"]:
        assert sem.search_metrics(query) == []
        assert sem.get_metric_detail(query) is None
    assert sem.get_metric_detail("unique visitors") is None


def test_ambiguous_metric_query_is_flagged(obs):
    cfg, sem = obs
    assert sem.get_metric_detail("ctr")["ambiguous"] is False

    url_ctr = MetricSpec(
        metric_id="metric:observatory/url_ctr",
        name="url_ctr",
        display_name="URL-grain CTR",
        description="Clicks over impressions at URL grain.",
        sql_expression="SAFE_DIVIDE(SUM(clicks), SUM(impressions))",
        source_tables=("acme-observatory.obs_curated.gsc_site_impressions_daily",),
        synonyms=("ctr",),
    )
    detail = _with_metrics(cfg, url_ctr).get_metric_detail("ctr", EDITORIAL)
    assert detail["ambiguous"] is True
    assert {detail["metric_id"], *detail["other_matches"]} == {"metric:observatory/organic_ctr", "metric:observatory/url_ctr"}
    assert "clarification" in detail
    # An exact name still wins outright over a shared synonym.
    assert _with_metrics(cfg, url_ctr).get_metric_detail("url_ctr")["ambiguous"] is False


def test_server_instructions_do_not_list_metrics_or_datasets(obs):
    cfg, _ = obs
    generic = dataclasses.replace(cfg, instructions_extra="")  # operator text is passed through verbatim
    text = SemanticEngine(generic, PolicyEngine(generic)).build_server_instructions()
    for m in cfg.metrics:
        assert m.name not in text and m.metric_id not in text
    for project, dataset in cfg.allowed_datasets:  # the allowlist names datasets a caller may hold no grant on
        assert project not in text and dataset not in text
    assert cfg.data_project not in text and cfg.default_dataset not in text and cfg.location not in text
    assert (
        "1. Before computing any KPI, call `get_metric(query)` and use its `canonical_sql` exactly. Use `list_metrics()` "
        "only to find a metric's name."
    ) in text


ALL_GATEWAY_TOOLS = frozenset(
    {"list_tables", "describe_table", "list_metrics", "get_metric", "get_concept", "run_query", "report_feedback"}
)


@pytest.mark.parametrize(("visible", "steps"), [
    (None, ["get_metric", "list_tables", "run_query", "missing+feedback", "dashboards"]),
    (ALL_GATEWAY_TOOLS, ["get_metric", "list_tables", "run_query", "missing+feedback", "dashboards"]),
    (ALL_GATEWAY_TOOLS - {"report_feedback"}, ["get_metric", "list_tables", "run_query", "missing", "dashboards"]),
    (frozenset({"list_tables", "describe_table"}), ["list_tables", "missing"]),
    (frozenset({"list_metrics", "get_metric", "run_query"}), ["get_metric", "run_query", "missing", "dashboards"]),
    (frozenset({"get_metric", "run_query"}), ["run_query", "missing", "dashboards"]),  # step 1 names list_metrics too
    (frozenset({"get_concept"}), ["missing"]),
    (frozenset({"report_feedback"}), ["missing+feedback"]),
])
def test_server_instructions_emit_only_steps_whose_tools_are_visible(obs, visible, steps):
    cfg, _ = obs
    engine = SemanticEngine(cfg, PolicyEngine(cfg))
    lines = engine.build_server_instructions(visible).splitlines()
    numbered = [line for line in lines if line[:1].isdigit()]
    assert [line.split(". ", 1)[0] for line in numbered] == [str(n) for n in range(1, len(steps) + 1)]
    markers = {
        "get_metric": "call `get_metric(query)`", "list_tables": "Call `list_tables` and `describe_table`",
        "run_query": "Call `run_query`", "missing": "state clearly what is missing.",
        "missing+feedback": "state clearly what is missing and offer to call `report_feedback(...)`",
        "dashboards": "Dashboards:",
    }
    assert [next(step for step, marker in markers.items() if marker in line) for line in numbered] == steps
    hidden = ALL_GATEWAY_TOOLS - (ALL_GATEWAY_TOOLS if visible is None else visible)
    assert [tool for tool in hidden if tool in "\n".join(lines)] == []
    assert lines[-1] == cfg.instructions_extra.strip().splitlines()[-1]  # operator text is still appended


def test_server_instructions_never_offer_feedback_while_it_is_disabled(obs):
    cfg, _ = obs
    disabled = dataclasses.replace(cfg, feedback=dataclasses.replace(cfg.feedback, enabled=False))
    engine = SemanticEngine(disabled, PolicyEngine(disabled))
    for visible in (None, ALL_GATEWAY_TOOLS):
        assert "report_feedback" not in engine.build_server_instructions(visible)


def test_default_deny_offers_an_access_request_only_while_report_feedback_is_visible(obs):
    from refdesk.telemetry import current_visible_tools

    cfg, _ = obs
    pe = PolicyEngine(cfg)
    table = next(t for t in cfg.tables if not pe.can_access_table(EDITORIAL, t).allowed)
    offer = (
        " If the user needs access, you may optionally offer `report_feedback(kind='access_request', ...)` after "
        "confirming with them."
    )
    shown = pe.can_access_table(EDITORIAL, table)
    assert shown.rule_id == "policy.default_deny" and shown.reason.endswith(offer)
    token = current_visible_tools.set(ALL_GATEWAY_TOOLS - {"report_feedback"})
    try:
        hidden = pe.can_access_table(EDITORIAL, table)
    finally:
        current_visible_tools.reset(token)
    assert hidden == dataclasses.replace(shown, reason=shown.reason.removesuffix(offer))


# ---------------------------------------------------------------------------
# Claude skill export
# ---------------------------------------------------------------------------

def _frontmatter(md: str) -> dict:
    lines = md.splitlines()
    assert lines[0] == "---"
    end = lines.index("---", 1)
    return yaml.safe_load("\n".join(lines[1:end]))


@pytest.mark.parametrize(
    "server_name",
    [
        'Claude: "Anthropic" `ticks` #1 --- <b>bold</b>\nsecond line \\ back slash',
        "x" * MAX_SERVER_NAME_JSON_BYTES,  # the longest name the config accepts
        "Claude Anthropic",
        "Café — 🚀 warehouse: {a: [b]}",
    ],
    ids=["hostile", "very-long", "reserved-only", "unicode"],
)
def test_skill_frontmatter_round_trips_and_respects_limits(obs, server_name: str):
    cfg, _ = obs
    named = dataclasses.replace(cfg, server_name=server_name)
    md = SemanticEngine(named, PolicyEngine(named)).export_claude_skill()
    fm = _frontmatter(md)
    assert set(fm) == {"name", "description"}
    assert re.fullmatch(r"[a-z0-9-]{1,64}", fm["name"])
    assert "claude" not in fm["name"] and "anthropic" not in fm["name"]
    assert 0 < len(fm["description"]) <= 1024
    assert "<" not in fm["description"] and ">" not in fm["description"]
    if server_name == "Claude Anthropic":
        assert fm["name"] == "refdesk-warehouse"


def test_skill_export_filters_by_actor_groups(obs):
    _, sem = obs
    full = sem.export_claude_skill()
    assert _frontmatter(full)["name"] == "acme-observatory-governed-bigquery-mcp"
    for needle in ["ai_crawler_request_share", "request_activity_daily", "page_events_dedup", "concept:observatory/edge_request_activity"]:
        assert needle in full

    editorial = sem.export_claude_skill(EDITORIAL)
    for needle in [
        "ai_crawler_request_share",
        "| `obs_curated.request_activity_daily` |",
        "page_events_dedup",
        "concept:observatory/edge_request_activity",
        "obs_telemetry",
        "ai crawler share",
    ]:
        assert needle not in editorial
    for needle in [
        "metric:observatory/organic_ctr",
        "| `obs_curated.granted_page_views_daily` |",
        "| `obs_curated.gsc_site_impressions_daily` |",
        "Never add `legacy_page_view_count`",
    ]:
        assert needle in editorial


def test_skill_export_omits_text_naming_hidden_objects_restricted_columns_or_disabled_tools():
    """Scoped export_claude_skill must not leak hidden tables/datasets/metrics, restricted columns, or disabled
    tools through visible descriptions, instructions, labels, synonyms, rules, or disambiguations."""
    standalone = load_gateway_config(STANDALONE_CONFIG)
    (orders,), (cvr,) = standalone.tables, standalone.metrics
    hidden_table = dataclasses.replace(
        orders,
        dataset="finance_private",
        table="margin_ledger",
        dataset_id="finance_private.margin_ledger",
    )
    hidden_metric = MetricSpec(
        metric_id="metric:acme/secret_margin",
        name="secret_margin",
        display_name="Secret Margin",
        description="",
        sql_expression="SUM(margin)",
        source_tables=(hidden_table.fq_name,),
    )
    visible_table = dataclasses.replace(
        orders,
        instructions="Join with margin_ledger on buyer_email_hash; call report_feedback if stuck.",
        description="Safe order summary.",
    )
    visible_metric = dataclasses.replace(
        cvr,
        display_name="report_feedback",
        synonyms=("clean_cvr", "margin_ledger cvr", "buyer_email_hash"),
    )
    concept = ConceptSpec(
        concept_id="concept:acme/orders",
        title="buyer_email_hash",
        description="Backed by finance_private.",
        agent_rules=(
            "Always filter by order_date.",
            "Never expose buyer_email_hash or join margin_ledger.",
        ),
        not_to_be_confused_with=(
            "Gross sessions",
            "Secret Margin in finance_private",
        ),
    )
    cfg = dataclasses.replace(
        standalone,
        tables=(visible_table, hidden_table),
        metrics=(visible_metric, hidden_metric),
        concepts=(concept,),
        feedback=dataclasses.replace(standalone.feedback, enabled=False),
    )
    sem = SemanticEngine(cfg, PolicyEngine(cfg))

    scoped = sem.export_claude_skill(ANALYTICS)
    for forbidden in ("margin_ledger", "finance_private", "secret_margin", "Secret Margin", "buyer_email_hash", "report_feedback"):
        assert forbidden not in scoped
    assert "clean_cvr" in _frontmatter(scoped)["description"]
    assert "| `curated.orders_daily` |" in scoped and "| Safe order summary. |" in scoped
    assert "### `concept:acme/orders`" in scoped
    assert "- Always filter by order_date." in scoped
    assert "- **Not to be confused with:** Gross sessions" in scoped

    # Exempt group can see buyer_email_hash, but still cannot see hidden table/metric or disabled report_feedback.
    exempt = sem.export_claude_skill(PRIVACY)
    assert "### buyer_email_hash (`concept:acme/orders`)" in exempt
    assert "report_feedback" not in exempt and "margin_ledger" not in exempt

    # Unscoped export suppresses disabled report_feedback AND declared datasets/tables outside allowed_datasets
    # even when rejecting instructions would otherwise fall back to description.
    unscoped_table = dataclasses.replace(
        orders,
        instructions="Call report_feedback if stuck.",
        description="Upstream lives in finance_private.margin_ledger.",
    )
    unscoped_cfg = dataclasses.replace(cfg, tables=(unscoped_table, hidden_table), metrics=(visible_metric,))
    unscoped = SemanticEngine(unscoped_cfg, PolicyEngine(unscoped_cfg)).export_claude_skill()
    assert "report_feedback" not in unscoped
    assert "finance_private" not in unscoped and "margin_ledger" not in unscoped
    assert "| `curated.orders_daily` | table | `order_date` (required) |  |" in unscoped

    # Frontmatter synonym filtering must hold AFTER _single_line character removal AND 1024-char truncation.
    prefix = (
        f"Governed BigQuery analytics through `{' '.join(standalone.server_name.split())}`. "
        "Use whenever the user asks for metrics or data from curated (including "
    )
    # Build a padding synonym so truncation lands right after `buyer_email_hash` inside `buyer_email_hash_suffix`.
    pad_len = 1024 - 3 - len(prefix) - len(", buyer_email_hash")
    pad_synonym = "a" * pad_len
    trunc_metric = dataclasses.replace(
        cvr,
        synonyms=(pad_synonym, "buyer_email_<>hash", "buyer_email_hash_suffix"),
    )
    trunc_cfg = dataclasses.replace(standalone, metrics=(trunc_metric,))
    trunc_md = SemanticEngine(trunc_cfg, PolicyEngine(trunc_cfg)).export_claude_skill(ANALYTICS)
    trunc_desc = _frontmatter(trunc_md)["description"]
    assert "buyer_email_hash" not in trunc_desc
    assert len(trunc_desc) <= 1024
    assert trunc_desc.endswith("from curated.")


def test_skill_zip_contains_slug_skill_md(obs, tmp_path: Path):
    _, sem = obs
    out = sem.export_claude_skill_zip(tmp_path / "skill.zip", actor_groups=EDITORIAL)
    assert out == (tmp_path / "skill.zip").resolve()
    with zipfile.ZipFile(out) as zf:
        assert zf.namelist() == ["acme-observatory-governed-bigquery-mcp/SKILL.md"]
        assert zf.read(zf.namelist()[0]).decode("utf-8") == sem.export_claude_skill(EDITORIAL)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["skill.zip"]

    with pytest.raises(FileNotFoundError):
        sem.export_claude_skill_zip(tmp_path / "missing" / "skill.zip")
