"""Tests for `get_concept` token/title/id/tag matching, singular/plural, and bounded visible fallback list."""
from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

import pytest
import yaml
from mcp.server.mcpserver.exceptions import ToolError

from refdesk.config import ColumnSpec, ConceptSpec, GatewayConfig, MetricSpec, PolicyRule, TableSpec, load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.server import GatewayRuntime
from refdesk.telemetry import current_actor_groups
from test_mcp_scoping import VERSIONS, Wire, _structured, gateway
from test_server_and_triage import FakeBQClient

ROOT = Path(__file__).resolve().parent.parent
ACME_CONFIG = ROOT / "examples" / "acme-commerce" / "gateway.yaml"
MARKETING = ("group:default/marketing",)
FINANCE = ("group:default/finance",)


def _concept_estate(concepts: tuple[ConceptSpec, ...], *, extra_concepts: tuple[ConceptSpec, ...] = ()) -> GatewayConfig:
    orders = TableSpec(
        dataset_id="curated.orders_daily",
        project="acme-analytics",
        dataset="curated",
        table="orders_daily",
        columns=(ColumnSpec("orders", "INT64", personal_data="none"),),
    )
    finance = TableSpec(
        dataset_id="curated.finance_daily",
        project="acme-analytics",
        dataset="curated",
        table="finance_daily",
        columns=(ColumnSpec("margin", "NUMERIC", personal_data="none"),),
    )
    metrics = tuple(
        MetricSpec(
            metric_id=f"metric:acme/m_{i}",
            name=f"m_{i}",
            display_name=f"Metric {i}",
            description="",
            sql_expression="SUM(orders)",
            source_tables=("acme-analytics.curated.orders_daily",),
            concept_id=c.concept_id,
        )
        for i, c in enumerate(concepts)
    ) + tuple(
        MetricSpec(
            metric_id=f"metric:acme/fin_{i}",
            name=f"fin_{i}",
            display_name=f"Finance {i}",
            description="",
            sql_expression="SUM(margin)",
            source_tables=("acme-analytics.curated.finance_daily",),
            concept_id=c.concept_id,
        )
        for i, c in enumerate(extra_concepts)
    )
    policies = (
        PolicyRule(
            rule_id="acme.marketing_orders",
            effect="permit",
            resource_kind="dataset",
            resource_id="curated.orders_daily",
            principal_groups=("group:default/marketing", "group:default/finance"),
        ),
        PolicyRule(
            rule_id="acme.finance_only",
            effect="permit",
            resource_kind="dataset",
            resource_id="curated.finance_daily",
            principal_groups=("group:default/finance",),
        ),
    )
    return GatewayConfig(
        server_name="Acme",
        billing_project="acme-bill",
        data_project="acme-analytics",
        location="EU",
        default_dataset="curated",
        allowed_datasets=(("acme-analytics", "curated"),),
        tables=(orders, finance),
        metrics=metrics,
        concepts=concepts + extra_concepts,
        policies=policies,
    )


def test_get_concept_matches_words_in_title_id_and_tags_with_singular_plural():
    repair_prices = ConceptSpec(
        concept_id="concept:acme/repair_prices",
        title="Repair prices",
        description="What a repair costs.",
        tags=("tariff", "front_desk"),
    )
    channel_credit = ConceptSpec(
        concept_id="concept:acme/order_attribution",
        title="Channel Credit",
        description="How orders are credited to marketing sources.",
        tags=("marketing", "categories"),
    )
    cfg = _concept_estate((repair_prices, channel_credit))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))

    # Plural query matches singular word in title ("repairs" -> "Repair prices").
    assert sem.get_concept("repairs", MARKETING).concept_id == "concept:acme/repair_prices"
    assert sem.get_concept("repair", MARKETING).concept_id == "concept:acme/repair_prices"
    # Matches word in concept_id.
    assert sem.get_concept("attribution", MARKETING).concept_id == "concept:acme/order_attribution"
    # Matches tag with singular/plural normalization ("category" <-> "categories", "tariffs" <-> "tariff").
    assert sem.get_concept("category", MARKETING).concept_id == "concept:acme/order_attribution"
    assert sem.get_concept("tariffs", MARKETING).concept_id == "concept:acme/repair_prices"
    # Generic words alone do not match.
    for empty in ("average", "total", "rate", "concept", "the of"):
        assert sem.get_concept(empty, MARKETING) is None, empty


def test_stringline_okf_frontmatter_and_standalone_yaml_load_concept_tags(tmp_path):
    acme = load_gateway_config(ACME_CONFIG)
    by_id = {c.concept_id: c for c in acme.concepts}
    assert "revenue" in by_id["concept:commerce/net_revenue"].tags
    assert "sessions" in by_id["concept:commerce/session"].tags

    # Standalone gateway.yaml also accepts `tags` on concepts.
    gw = tmp_path / "gateway.yaml"
    gw.write_text(
        """
server: {name: "Acme"}
bigquery:
  billing_project: acme-bill
  data_project: acme-analytics
  default_dataset: curated
  allowed_datasets: ["acme-analytics.curated"]
tables:
  - id: curated.orders_daily
    table: orders_daily
    columns:
      - {name: orders, type: INT64, personal_data: "none"}
metrics:
  - name: paid_repairs
    sql: "SUM(orders)"
    source_tables: ["acme-analytics.curated.orders_daily"]
    concept: "concept:acme/repair_prices"
concepts:
  - id: "concept:acme/repair_prices"
    title: "Repair prices"
    description: "What a repair costs."
    tags: ["repairs", "tariffs"]
    body: "Detailed body."
""",
        encoding="utf-8",
    )
    standalone = load_gateway_config(gw)
    assert standalone.concepts[0].tags == ("repairs", "tariffs")
    sem = SemanticEngine(standalone, PolicyEngine(standalone))
    assert sem.get_concept("tariff").concept_id == "concept:acme/repair_prices"


def test_get_concept_miss_lists_only_visible_concept_names_bounded():
    visible = tuple(
        ConceptSpec(
            concept_id=f"concept:acme/topic_{i:02d}",
            title=f"Acme Topic {i:02d}",
            description=f"SECRET_DESC_{i:02d}",
            body_markdown=f"SECRET_BODY_{i:02d}",
            agent_rules=(f"SECRET_RULE_{i:02d}",),
        )
        for i in range(1, 26)
    )
    hidden = (
        ConceptSpec(
            concept_id="concept:acme/secret_margin",
            title="Secret Margin Formula",
            description="Finance only.",
            tags=("margin",),
        ),
    )
    cfg = _concept_estate(visible, extra_concepts=hidden)
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient())

    tok = current_actor_groups.set(MARKETING)
    try:
        with pytest.raises(ToolError) as exc_info:
            rt.get_concept("nonexistent_thing")
    finally:
        current_actor_groups.reset(tok)

    msg = str(exc_info.value)
    assert "No business concept found matching `nonexistent_thing`" in msg
    assert "Acme Topic 01" in msg
    # Bounded: 25 visible concepts truncated to 20 with remainder count.
    assert "+5 more" in msg
    assert "Acme Topic 25" not in msg
    # Names only: no description, body or rules leaked.
    assert "SECRET_DESC_" not in msg and "SECRET_BODY_" not in msg and "SECRET_RULE_" not in msg
    # Hidden finance concept never appears in the list.
    assert "Secret Margin Formula" not in msg and "secret_margin" not in msg

    # Asking directly for the hidden concept still raises policy denial (must-not-change).
    tok = current_actor_groups.set(MARKETING)
    try:
        with pytest.raises(ToolError, match="access group may not query"):
            rt.get_concept("margins")
    finally:
        current_actor_groups.reset(tok)


def test_get_concept_exact_id_and_title_still_win_first():
    """Must-not-change: exact concept_id and exact title match cleanly."""
    cfg = load_gateway_config(ACME_CONFIG)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    assert sem.get_concept("concept:commerce/net_revenue", MARKETING).concept_id == "concept:commerce/net_revenue"
    assert sem.get_concept("Net Revenue", MARKETING).concept_id == "concept:commerce/net_revenue"
    assert sem.get_concept("web sessions", MARKETING).concept_id == "concept:commerce/session"


def _concept(slug: str, title: str, *tags: str) -> ConceptSpec:
    return ConceptSpec(concept_id=f"concept:acme/{slug}", title=title, description="", tags=tags)


def _found(query: str, *concepts: ConceptSpec, hidden: tuple[ConceptSpec, ...] = ()) -> str:
    """What marketing gets: the concept's title, `denied` or `not found`."""
    rt = GatewayRuntime(_concept_estate(concepts, extra_concepts=hidden), bq_client=FakeBQClient())
    tok = current_actor_groups.set(MARKETING)
    try:
        return rt.get_concept(query)["title"]
    except ToolError as exc:
        return "denied" if "your access group may not query" in str(exc) else "not found"
    finally:
        current_actor_groups.reset(tok)


@pytest.mark.parametrize("query", ["customer margin", "Customer margin", "customer-margin", "what is the customer margin"])
def test_name_of_a_hidden_concept_is_a_denial_not_another_concept(query):
    hidden = (_concept("customer-margin", "Customer margin"),)
    assert _found(query, _concept("customer", "Customer"), hidden=hidden) == "denied"


@pytest.mark.parametrize("query", ["average order value", "order margin", "status of my request"])
def test_one_shared_word_is_not_a_concept_match(query):
    assert _found(query, _concept("order-status", "Order status")) == "not found"


def test_one_shared_word_with_a_hidden_concept_is_not_a_denial():
    assert _found("subscription plan", _concept("returns", "Returns"), hidden=(_concept("bonus-plan", "Bonus plan"),)) == "not found"


@pytest.mark.parametrize("query", ["order", "orders", "order status", "status order", "what does order status mean", "order-status"])
def test_a_question_within_a_title_or_a_title_within_a_question_finds_it(query):
    assert _found(query, _concept("order-status", "Order status"), _concept("returns", "Returns")) == "Order status"


def test_a_title_comes_before_a_tag():
    refund, net = _concept("a-refund-policy", "Refund policy", "revenue"), _concept("net-revenue", "Net revenue")
    assert _found("revenue", refund, net) == "Net revenue"
    assert _found("revenue", refund) == "Refund policy"


def test_part_of_a_compound_word_in_a_title_finds_the_concept():
    """Dutch and German write compounds as one word; 0.5.0 found them by substring."""
    concepts = (_concept("vat", "Omzetbelasting"), _concept("credit", "Attribution window"))
    assert _found("omzet", *concepts) == "Omzetbelasting"
    assert _found("belasting", *concepts) == "Omzetbelasting"
    assert _found("attribut", *concepts) == "Attribution window"
    assert _found("rate", _concept("cr", "Corporate giving")) == "not found"  # generic words never reach that search


def test_tags_of_a_hidden_concept_cannot_be_probed():
    hidden = (_concept("plan", "Bonus plan", "layoffs"),)
    assert _found("layoffs", _concept("returns", "Returns"), hidden=hidden) == "not found"
    assert _found("bonus", _concept("returns", "Returns"), hidden=hidden) == "denied"


def test_one_tag_written_as_text_is_one_tag(tmp_path):
    raw = (ACME_CONFIG.parents[1] / "standalone" / "gateway.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(raw)
    config["concepts"] = [{"id": "concept:acme/returns", "title": "Returned goods", "tags": "refunds"}]
    config["metrics"][0]["synonyms"] = "turnover"
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    loaded = load_gateway_config(path)
    assert loaded.concepts[0].tags == ("refunds",)
    assert loaded.metrics[0].synonyms == ("turnover",)


def test_a_tag_in_any_script_finds_its_concept_exactly():
    """A visible concept is found by a tag written exactly as asked, whatever the script; a hidden one's still is not."""
    assert _found("返品", _concept("abc", "ABC", "返品")) == "ABC"
    assert _found("💶", _concept("money", "Money", "💶")) == "Money"  # no word at all: exact only
    assert _found("Retouren", _concept("abc", "ABC", "retouren")) == "ABC"
    assert _found("返品", _concept("returns", "Returns"), hidden=(_concept("abc", "ABC", "返品"),)) == "not found"
    assert _found("返品", _concept("returns", "Returns", "返品"), _concept("abc", "返品 policy")) == "返品 policy"  # title first


@pytest.mark.parametrize("version", VERSIONS)
def test_a_concept_named_by_a_word_that_says_when_is_found_by_a_question_that_holds_it(version):
    concepts = (_concept("week", "Week"), _concept("order-status", "Order status"))
    for query in ("how do we define a week", "what is a week"):
        assert _found(query, *concepts) == "Week", query
        with gateway(_concept_estate(concepts)) as gw:
            assert _structured(Wire(gw.client, version).call("get_concept", {"query": query}))["title"] == "Week", query


TITLED = {
    title: ConceptSpec(concept_id=f"concept:acme/{slug}", title=title, description="", body_markdown=f"BODY {title}")
    for slug, title in (
        ("total-hours", "Total hours"), ("average-hours", "Average hours"), ("current-ratio", "Current ratio"),
        ("revenue", "Revenue"), ("net-revenue", "Net revenue"), ("order-status", "Order status"), ("week", "Week"),
    )
}
TITLES_HELD_OR_NOT = [
    ("what is our total revenue per hour", ("Total hours", "Revenue"), "Revenue"),
    ("total revenue per hour", ("Total hours", "Revenue"), "Revenue"),
    ("how do we define average revenue per hour", ("Average hours", "Revenue"), "Revenue"),
    ("what is our average revenue per hour", ("Average hours", "Revenue"), "Revenue"),
    ("what is the current exchange rate", ("Current ratio", "Order status"), None),
    ("what is current revenue", ("Current ratio", "Net revenue"), None),
    ("what is our current budget in 2025", ("Current ratio", "Net revenue"), None),
    # Controls: titles the question writes out whole.
    ("how do we define a week", ("Week", "Order status"), "Week"),
    ("what is total hours", ("Total hours", "Revenue"), "Total hours"),
    ("what is current ratio", ("Current ratio", "Order status"), "Current ratio"),
]


@pytest.mark.parametrize("version", VERSIONS)
def test_a_concept_title_counts_its_words_that_say_when_only_where_the_question_writes_it_whole(version):
    """`total revenue per hour` is "Revenue", not "Total hours" on `hour` and the shared `total`; `current exchange rate`
    is no concept, not "Current ratio" on `current` alone: by the runtime, `get_concept` and the `concept://` body."""
    for query, titles, expected in TITLES_HELD_OR_NOT:
        for order in (titles, titles[::-1]):
            concepts = tuple(TITLED[title] for title in order)
            assert _found(query, *concepts) == (expected or "not found"), (query, order)
            with gateway(_concept_estate(concepts)) as gw:
                wire = Wire(gw.client, version)
                reply = wire.call("get_concept", {"query": query})
                if expected:
                    assert _structured(reply)["title"] == expected, (query, order)
                else:
                    assert reply.message["result"]["isError"] is True, (query, order)
                text = wire.result("resources/read", {"uri": f"concept://{quote(query)}"})["contents"][0]["text"]
                assert text == (f"BODY {expected}" if expected else f"Concept `{query}` not found."), (query, order)
