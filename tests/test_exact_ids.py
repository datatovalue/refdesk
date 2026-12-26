"""An exact ID names its own object. One written as an ID is never taken by another that is alike only in case or
Unicode form (`straße` and `strasse`, `sales` and fullwidth `ｓａｌｅｓ`, `1` and `①`, composed and decomposed `Å`), and
every key the served skill publishes looks up the object it lists, on both protocol versions."""
from __future__ import annotations

import dataclasses
import json
import re

import pytest
from starlette.testclient import TestClient

from refdesk.config import ColumnSpec, ConceptSpec, GatewayConfig, MetricSpec, PolicyRule, TableSpec
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.server import build_asgi_app
from test_mcp_contract import HttpWire, _call
from test_mcp_scoping import VERSIONS, Reply, Wire, _structured, gateway
from test_mcp_skills import _files
from test_metric_matching import FINANCE, MARKETING, _estate
from test_server_and_triage import FakeBQClient

# Pairs of slugs alike in Unicode form, each with the word that names its object.
PAIRS = (
    (("strasse", "Signups"), ("straße", "Billing")),
    (("sales", "Visits"), ("ｓａｌｅｓ", "Bookings")),
    (("orders_1", "First"), ("orders_①", "Circled")),
    (("\u00c5rlig", "Composed"), ("A\u030arlig", "Decomposed")),
)
OBJECTS = tuple(obj for pair in PAIRS for obj in pair)
ORDERS = "acme-analytics.curated.orders_daily"
FINANCE_TABLE = "acme-analytics.curated.finance_daily"


def _metric(slug: str, word: str, table: str = ORDERS) -> MetricSpec:
    return MetricSpec(
        metric_id=f"metric:acme/{slug}", name=slug, display_name=word, description=f"Counts {word.lower()}.",
        sql_expression="SUM(orders)", source_tables=(table,), concept_id=f"concept:acme/{slug}",
    )


def _concept(slug: str, word: str) -> ConceptSpec:
    return ConceptSpec(concept_id=f"concept:acme/{slug}", title=word, description=f"About {word.lower()}.")


def _config(objects=OBJECTS, *, hidden=(), extra_concepts=()) -> GatewayConfig:
    """Marketing sees a metric and a concept for each of `objects`; the `hidden` ones are finance's alone."""
    cfg = _estate(
        tuple(_metric(slug, word) for slug, word in objects)
        + tuple(_metric(slug, word, FINANCE_TABLE) for slug, word in hidden),
        extra_tables=(TableSpec(
            dataset_id="curated.finance_daily", project="acme-analytics", dataset="curated", table="finance_daily",
            columns=(ColumnSpec("orders", "INT64", personal_data="none"),),
        ),),
        extra_policies=(PolicyRule(
            rule_id="acme.finance_only", effect="permit", resource_kind="dataset", resource_id="curated.finance_daily",
            principal_groups=FINANCE,
        ),),
    )
    return dataclasses.replace(
        cfg, concepts=tuple(_concept(slug, word) for slug, word in (*objects, *hidden)) + tuple(extra_concepts),
    )


def _error_text(reply: Reply) -> str:
    assert reply.status == 200 and "error" not in reply.message, reply.raw
    result = reply.message["result"]
    assert result.get("isError") is True, reply.raw
    return "\n".join(block["text"] for block in result["content"])


@pytest.mark.parametrize("version", VERSIONS)
def test_every_exact_id_finds_its_own_object(version):
    with gateway(_config()) as gw:
        wire = Wire(gw.client, version)
        for slug, word in OBJECTS:
            metric = _structured(wire.call("get_metric", {"query": f"metric:acme/{slug}"}))
            assert (metric["display_name"], metric["ambiguous"]) == (word, False), slug
            assert _structured(wire.call("get_metric", {"query": slug}))["display_name"] == word, slug
            assert _structured(wire.call("get_concept", {"query": f"concept:acme/{slug}"}))["title"] == word, slug
            assert _structured(wire.call("get_concept", {"query": slug}))["title"] == word, slug


@pytest.mark.parametrize("version", VERSIONS)
def test_every_key_the_skill_publishes_finds_the_object_it_lists(version):
    with gateway(_config()) as gw:
        wire = Wire(gw.client, version)
        files = _files(wire)
        for tool, reference, field, key_of in (
            ("get_concept", "concepts", "title", lambda slug: f"concept:acme/{slug}"),
            ("get_metric", "metrics", "display_name", lambda slug: slug),
        ):
            (text,) = [body for uri, body in files.items() if uri.endswith(f"/references/{reference}.md")]
            listed = {}
            for line in text.splitlines()[2:]:
                key = line.split("`")[1]
                (word,) = [word for _, word in OBJECTS if re.search(rf"\b{word}\b", line)]  # its label, or its key
                listed[word] = key
                assert _structured(wire.call(tool, {"query": key}))[field] == word, (tool, key)
            assert listed == {word: key_of(slug) for slug, word in OBJECTS}, tool  # each object, by its own ID


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("third", ["ｓales", "straſſe"])  # alike to both IDs of a pair, written as neither
def test_a_spelling_alike_to_two_ids_asks_which_one_is_meant(version, third):
    pair = {"ｓales": ("sales", "ｓａｌｅｓ"), "straſſe": ("strasse", "straße")}[third]
    with gateway(_config()) as gw:
        wire = Wire(gw.client, version)
        metric = _structured(wire.call("get_metric", {"query": f"metric:acme/{third}"}))
        assert metric["ambiguous"] is True
        assert {metric["metric_id"], *metric["other_matches"]} >= {f"metric:acme/{slug}" for slug in pair}
        text = _error_text(wire.call("get_concept", {"query": f"concept:acme/{third}"}))
        assert (
            f"`concept:acme/{third}` names several business concepts equally: `concept:acme/{pair[0]}`, "
            f"`concept:acme/{pair[1]}`. Ask the user which one they mean"
        ) in text, text


@pytest.mark.parametrize("version", VERSIONS)
def test_one_slug_in_two_namespaces_asks_which_one_is_meant(version):
    other = ConceptSpec(concept_id="concept:beta/strasse", title="Roads", description="About roads.")
    with gateway(_config(extra_concepts=(other,))) as gw:
        wire = Wire(gw.client, version)
        text = _error_text(wire.call("get_concept", {"query": "strasse"}))
        assert "`concept:acme/strasse`, `concept:beta/strasse`" in text
        resource = wire.result("resources/read", {"uri": "concept://strasse"})["contents"][0]["text"]
        assert resource.startswith("`strasse` names several business concepts equally") and text.endswith(resource)
        assert _structured(wire.call("get_concept", {"query": "concept:beta/strasse"}))["title"] == "Roads"


@pytest.mark.parametrize("version", VERSIONS)
def test_an_id_written_as_a_hidden_one_is_denied_not_answered_by_its_look_alike(version):
    config = _config((("strasse", "Signups"), ("sales", "Visits")), hidden=(("straße", "Billing"), ("ｓａｌｅｓ", "Bookings")))
    with gateway(config) as gw:
        wire = Wire(gw.client, version)
        for tool, prefix in (("get_metric", "metric"), ("get_concept", "concept")):
            for slug in ("straße", "ｓａｌｅｓ"):
                text = _error_text(wire.call(tool, {"query": f"{prefix}:acme/{slug}"}))
                assert "your access group may not query" in text, (tool, slug)
                assert "Billing" not in text and "Bookings" not in text
        assert _structured(wire.call("get_metric", {"query": "metric:acme/sales"}))["display_name"] == "Visits"
        assert _structured(wire.call("get_concept", {"query": "concept:acme/strasse"}))["title"] == "Signups"


# IDs that `lower` makes one: the Kelvin sign and the Angstrom sign are `k` and `å` in lower case, as `K` and `Å` are.
CASE_PAIRS = (
    (("K", "Alpha"), ("\u212a", "Beta")),
    (("\u00c5rlig", "Composed"), ("\u212brlig", "Angstrom")),
    (("Case", "Upper"), ("case", "Lower")),
)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("pair", CASE_PAIRS, ids=["kelvin", "angstrom", "case"])
def test_an_id_as_written_finds_its_object_and_links_its_concept_beside_one_alike_in_case(version, pair):
    """A metric links the concept its `concept` names as written (`linked_0` and `linked_1`, whose own IDs are unlike);
    each ID finds its own object; a third spelling of both IDs still asks which one."""
    linked = tuple(
        dataclasses.replace(_metric(f"linked_{n}", f"Linked {n}"), concept_id=f"concept:acme/{slug}")
        for n, (slug, _) in enumerate(pair)
    )
    config = _config(pair)
    with gateway(dataclasses.replace(config, metrics=(*config.metrics, *linked))) as gw:
        wire = Wire(gw.client, version)
        for n, (_, word) in enumerate(pair):
            assert _structured(wire.call("get_metric", {"query": f"metric:acme/linked_{n}"}))["concept"]["title"] == word
        for slug, word in pair:
            assert _structured(wire.call("get_concept", {"query": f"concept:acme/{slug}"}))["title"] == word, slug
            metric = _structured(wire.call("get_metric", {"query": f"metric:acme/{slug}"}))
            assert (metric["display_name"], metric["ambiguous"], metric["concept"]["title"]) == (word, False, word), slug
        third = f"concept:acme/{pair[0][0].swapcase()}"  # `k`, `åRLIG`, `cASE`: as neither, alike to both
        assert "names several business concepts equally" in _error_text(wire.call("get_concept", {"query": third}))


MARKETING_TABLE = "acme-analytics.curated.marketing_daily"
LINK_KEYS = {
    "marketing": "test-key-exact-ids-marketing-0123", "finance": "test-key-exact-ids-finance-01234",
    "both": "test-key-exact-ids-both-01234567",
}
LINK_GROUPS = {"marketing": MARKETING, "finance": FINANCE, "both": (*MARKETING, *FINANCE)}


def _linked_config(pair) -> GatewayConfig:
    """The first of `pair` is linked by a metric only marketing sees, the second by one only finance sees. `Solo` is
    linked by marketing's `concept:acme/SOLO`, case aside; `Unlinked` by nothing; the twins `Twin` and `twin` only by
    finance's `concept:acme/TWIN`, which names neither."""
    def table(name: str, groups: tuple[str, ...]) -> tuple[TableSpec, PolicyRule]:
        return (
            TableSpec(dataset_id=f"curated.{name}", project="acme-analytics", dataset="curated", table=name,
                      columns=(ColumnSpec("orders", "INT64", personal_data="none"),)),
            PolicyRule(rule_id=f"acme.{name}", effect="permit", resource_kind="dataset", resource_id=f"curated.{name}",
                       principal_groups=groups),
        )

    def linked(name: str, table: str, slug: str) -> MetricSpec:
        return dataclasses.replace(_metric(name, name.title(), table), concept_id=f"concept:acme/{slug}")

    marketing_table, marketing_rule = table("marketing_daily", MARKETING)
    finance_table, finance_rule = table("finance_daily", FINANCE)
    cfg = _estate(
        (linked("first_link", MARKETING_TABLE, pair[0][0]), linked("solo_link", MARKETING_TABLE, "SOLO"),
         linked("second_link", FINANCE_TABLE, pair[1][0]), linked("twin_link", FINANCE_TABLE, "TWIN")),
        extra_tables=(marketing_table, finance_table), extra_policies=(marketing_rule, finance_rule),
    )
    concepts = (*pair, ("Solo", "Solo"), ("unlinked", "Unlinked"), ("Twin", "Gamma"), ("twin", "Delta"))
    return dataclasses.replace(cfg, concepts=tuple(_concept(slug, word) for slug, word in concepts))


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("pair", CASE_PAIRS, ids=["kelvin", "angstrom", "case"])
def test_a_concept_is_shown_to_whoever_sees_the_metric_that_links_it_as_written(version, pair):
    """Two concepts alike in case are two concepts to show or deny, as they are two to find: each caller sees the one
    its own metric links and is denied the other; a link alike in case to one concept links it, one alike to several
    links none and leaves neither looking unlinked; a concept nothing links is everyone's."""
    (_, first), (_, second) = pair
    shown = {
        "marketing": {first, "Solo", "Unlinked"}, "finance": {second, "Unlinked"},
        "both": {first, second, "Solo", "Unlinked"},
    }
    config = _linked_config(pair)
    sem = SemanticEngine(config, PolicyEngine(config))
    keys = json.dumps({name: {"key": key, "groups": list(LINK_GROUPS[name])} for name, key in LINK_KEYS.items()})
    app, _ = build_asgi_app(config, bq_client=FakeBQClient(), keys_json=keys)
    with TestClient(app) as client:
        for caller, titles in shown.items():
            assert {c.title for c in sem.visible_concepts(LINK_GROUPS[caller])} == titles, caller
            wire = HttpWire(client, version, key=LINK_KEYS[caller])
            for concept in config.concepts:
                where = (caller, concept.concept_id)
                result = _call(wire, "get_concept", {"query": concept.concept_id}).message["result"]
                if concept.title in titles:
                    assert result["structuredContent"]["title"] == concept.title, where
                else:
                    assert result["isError"] is True, where
                    assert "your access group may not query" in result["content"][0]["text"], where
