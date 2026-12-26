"""Tests for `get_metric` generic-word rejection, nearest-candidate hints, and singular/plural matching."""
from __future__ import annotations

import re
from urllib.parse import quote

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient

from refdesk.config import ColumnSpec, GatewayConfig, MetricSpec, PolicyRule, TableSpec
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.server import GatewayRuntime, build_asgi_app
from refdesk.telemetry import current_actor_groups
from test_mcp_contract import GATEWAY_KEYS_JSON, VERSIONS, HttpWire, _call, _success
from test_mcp_scoping import Wire, _structured, gateway
from test_server_and_triage import FakeBQClient

MARKETING = ("group:default/marketing",)
FINANCE = ("group:default/finance",)


def _estate(metrics: tuple[MetricSpec, ...], *, extra_tables: tuple[TableSpec, ...] = (), extra_policies: tuple[PolicyRule, ...] = ()) -> GatewayConfig:
    orders = TableSpec(
        dataset_id="curated.orders_daily",
        project="acme-analytics",
        dataset="curated",
        table="orders_daily",
        columns=(
            ColumnSpec("order_date", "DATE", personal_data="none"),
            ColumnSpec("orders", "INT64", personal_data="none"),
            ColumnSpec("revenue", "NUMERIC", personal_data="none"),
            ColumnSpec("waiting_time", "FLOAT64", personal_data="none"),
            ColumnSpec("stock_age", "FLOAT64", personal_data="none"),
        ),
    )
    policies = (
        PolicyRule(
            rule_id="acme.marketing_orders",
            effect="permit",
            resource_kind="dataset",
            resource_id="curated.orders_daily",
            principal_groups=("group:default/marketing", "group:default/finance"),
        ),
        *extra_policies,
    )
    return GatewayConfig(
        server_name="Acme",
        billing_project="acme-bill",
        data_project="acme-analytics",
        location="EU",
        default_dataset="curated",
        allowed_datasets=(("acme-analytics", "curated"),),
        tables=(orders, *extra_tables),
        metrics=metrics,
        policies=policies,
    )


def _metric(name: str, display_name: str, *, synonyms: tuple[str, ...] = (), description: str = "", table: str = "acme-analytics.curated.orders_daily", sql: str = "SUM(orders)") -> MetricSpec:
    return MetricSpec(
        metric_id=f"metric:acme/{name}",
        name=name,
        display_name=display_name,
        description=description,
        sql_expression=sql,
        source_tables=(table,),
        synonyms=synonyms,
    )


def test_average_order_value_does_not_match_average_waiting_time_or_stock_age():
    cfg = _estate((
        _metric("average_waiting_time", "Average waiting time", sql="AVG(waiting_time)"),
        _metric("average_stock_age", "Average stock age", sql="AVG(stock_age)"),
    ))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    assert sem.search_metrics("average order value", MARKETING) == []
    assert sem.get_metric_detail("average order value", MARKETING) is None

    rt = GatewayRuntime(cfg, bq_client=FakeBQClient())
    tok = current_actor_groups.set(MARKETING)
    try:
        with pytest.raises(ToolError) as exc_info:
            rt.get_metric("average order value")
    finally:
        current_actor_groups.reset(tok)

    message = str(exc_info.value)
    assert "No canonical metric found matching `average order value`" in message
    # Nearest names offered as candidates, clearly marked not as matches.
    assert "not matches" in message.lower() or "not a match" in message.lower()
    assert "average_waiting_time" in message
    assert "average_stock_age" in message


def test_generic_words_alone_never_match():
    cfg = _estate((
        _metric("number_of_sessions", "Number of sessions"),
        _metric("total_impressions", "Total impressions"),
        _metric("conversion_rate", "Conversion rate"),
        _metric("return_percentage", "Return percentage"),
        _metric("median_latency", "Median latency"),
    ))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    for query in (
        "average",
        "mean score",
        "median price",
        "number of orders",
        "total clicks",
        "click rate per day",
        "discount percentage",
        "sum of refunds",
        "weekly kpi ratio",
    ):
        assert sem.search_metrics(query, MARKETING) == [], query
        assert sem.get_metric_detail(query, MARKETING) is None, query


def test_real_average_order_value_metric_still_wins():
    """Must-not-change: a metric whose real name is Average order value wins outright."""
    cfg = _estate((
        _metric("average_waiting_time", "Average waiting time", sql="AVG(waiting_time)"),
        _metric("average_stock_age", "Average stock age", sql="AVG(stock_age)"),
        _metric("average_order_value", "Average order value", synonyms=("aov",), sql="SAFE_DIVIDE(SUM(revenue), SUM(orders))"),
    ))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    detail = sem.get_metric_detail("average order value", MARKETING)
    assert detail is not None
    assert detail["metric_id"] == "metric:acme/average_order_value"
    assert detail["ambiguous"] is False

    # Generic word breaks a tie AFTER substantive tokens match.
    cfg_tie = _estate((
        _metric("total_order_value", "Total order value", sql="SUM(revenue)"),
        _metric("average_order_value", "Average order value", sql="SAFE_DIVIDE(SUM(revenue), SUM(orders))"),
    ))
    sem_tie = SemanticEngine(cfg_tie, PolicyEngine(cfg_tie))
    picked = sem_tie.get_metric_detail("average order value eur", MARKETING)
    assert picked is not None
    assert picked["metric_id"] == "metric:acme/average_order_value"
    assert picked["ambiguous"] is False


def test_hidden_metric_not_leaked_in_generic_word_candidates_or_denials():
    finance_table = TableSpec(
        dataset_id="curated.finance_daily",
        project="acme-analytics",
        dataset="curated",
        table="finance_daily",
        columns=(ColumnSpec("margin", "NUMERIC", personal_data="none"),),
    )
    cfg = _estate(
        (
            _metric("average_waiting_time", "Average waiting time", sql="AVG(waiting_time)"),
            _metric("average_margin", "Average margin", table="acme-analytics.curated.finance_daily", sql="AVG(margin)"),
        ),
        extra_tables=(finance_table,),
        extra_policies=(
            PolicyRule(
                rule_id="acme.finance_only",
                effect="permit",
                resource_kind="dataset",
                resource_id="curated.finance_daily",
                principal_groups=("group:default/finance",),
            ),
        ),
    )
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    # Generic-only overlap ("average") against a hidden metric must NOT trigger policy_denied.
    assert sem.is_hidden_metric("average order value", MARKETING) is False
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient())
    tok = current_actor_groups.set(MARKETING)
    try:
        with pytest.raises(ToolError) as exc_info:
            rt.get_metric("average order value")
    finally:
        current_actor_groups.reset(tok)
    msg = str(exc_info.value)
    assert "No canonical metric found" in msg
    assert "average_waiting_time" in msg
    assert "average_margin" not in msg
    assert "Average margin" not in msg


def test_metric_singular_and_plural_matching():
    cfg = _estate((
        _metric("net_revenue", "Net revenue", sql="SUM(revenue)"),
        _metric("order_volume", "Order volume", sql="SUM(orders)"),
        _metric("category_roas", "Category ROAS", sql="SUM(revenue)"),
    ))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    assert sem.get_metric_detail("revenues", MARKETING)["name"] == "net_revenue"
    assert sem.get_metric_detail("orders volume", MARKETING)["name"] == "order_volume"
    assert sem.get_metric_detail("categories roas", MARKETING)["name"] == "category_roas"
    # Non-plural ending in 's' ("roas") stays intact and matches.
    assert sem.get_metric_detail("roas", MARKETING)["name"] == "category_roas"


def test_fully_covered_name_beats_partial_overlap_and_description_noise():
    """A name whose non-generic words are fully covered ('total revenue' for 'revenue') must beat
    partial overlaps ('revenue per repair', 'wage share of revenue') even when the partial
    overlaps repeat the query word in their descriptions."""
    cfg = _estate((
        _metric(
            "wage_share",
            "Wage share",
            synonyms=("wage share of revenue",),
            description="Wages expressed as a share of revenue.",
            sql="SAFE_DIVIDE(SUM(orders), SUM(revenue))",
        ),
        _metric(
            "revenue_per_repair",
            "Revenue per repair",
            description="Net revenue divided by repairs.",
            sql="SAFE_DIVIDE(SUM(revenue), SUM(orders))",
        ),
        _metric(
            "total_revenue",
            "Total revenue",
            description="Sum of paid order amounts.",
            sql="SUM(revenue)",
        ),
    ))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    detail = sem.get_metric_detail("revenue", MARKETING)
    assert detail is not None
    assert detail["metric_id"] == "metric:acme/total_revenue"
    assert detail["ambiguous"] is False
    assert detail["other_matches"][:2] == [
        "metric:acme/revenue_per_repair",
        "metric:acme/wage_share",
    ]


def test_repairs_done_beats_breakdown_metrics_on_repair_questions():
    """Shorter non-breakdown metric labels ('repairs done') beat longer breakdowns
    ('repairs by mechanic', 'repairs by pickup day'), and a fully covered synonym beats partial
    overlap even when another metric mentions extra query words in its description."""
    cfg = _estate((
        _metric(
            "repairs_by_mechanic",
            "Repairs by mechanic",
            description="Repairs broken down by mechanic.",
        ),
        _metric(
            "repairs_by_pickup_day",
            "Repairs by pickup day",
            description="Repairs broken down by pickup day.",
        ),
        _metric(
            "repairs_done",
            "Repairs done",
            description="Count of finished repairs.",
        ),
    ))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    for phrase in ("repair jobs", "how many repairs did we do"):
        detail = sem.get_metric_detail(phrase, MARKETING)
        assert detail is not None, phrase
        assert detail["metric_id"] == "metric:acme/repairs_done", (phrase, detail)

    # Full coverage on a synonym ("total repairs" -> 1/1) beats partial overlap even when a breakdown's
    # description mentions another query word ("jobs").
    cfg_syn = _estate((
        _metric(
            "repairs_by_mechanic",
            "Repairs by mechanic",
            description="Repair jobs broken down by mechanic.",
        ),
        _metric(
            "repairs_done",
            "Repairs done",
            synonyms=("total repairs",),
            description="Count of finished repairs.",
        ),
    ))
    sem_syn = SemanticEngine(cfg_syn, PolicyEngine(cfg_syn))
    picked = sem_syn.get_metric_detail("repair jobs", MARKETING)
    assert picked is not None
    assert picked["metric_id"] == "metric:acme/repairs_done"
    assert picked["ambiguous"] is False


def test_tied_query_keeps_tied_metrics_and_close_runner_up_in_other_matches():
    """When top candidates tie, `other_matches` includes every tied peer plus close runners-up
    instead of dropping runners-up."""
    cfg = _estate((
        _metric("gross_revenue", "Gross revenue", description="Gross revenue before refunds.", sql="SUM(revenue)"),
        _metric("net_revenue", "Net revenue", description="Net revenue after refunds.", sql="SUM(revenue)"),
        _metric("revenue_per_order", "Revenue per order", description="Average order value.", sql="AVG(revenue)"),
    ))
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    detail = sem.get_metric_detail("revenue", MARKETING)
    assert detail is not None
    assert detail["ambiguous"] is True
    assert {detail["metric_id"], *detail["other_matches"]} == {
        "metric:acme/gross_revenue",
        "metric:acme/net_revenue",
        "metric:acme/revenue_per_order",
    }


def _finance_only(*metrics: MetricSpec) -> tuple[SemanticEngine, GatewayRuntime]:
    """An estate where marketing may not see metrics on `curated.finance_daily`."""
    cfg = _estate(
        metrics,
        extra_tables=(TableSpec(
            dataset_id="curated.finance_daily", project="acme-analytics", dataset="curated", table="finance_daily",
            columns=(ColumnSpec("orders", "INT64", personal_data="none"),),
        ),),
        extra_policies=(PolicyRule(
            rule_id="acme.finance_only", effect="permit", resource_kind="dataset", resource_id="curated.finance_daily",
            principal_groups=FINANCE,
        ),),
    )
    return SemanticEngine(cfg, PolicyEngine(cfg)), GatewayRuntime(cfg, bq_client=FakeBQClient())


FINANCE_TABLE = "acme-analytics.curated.finance_daily"


@pytest.mark.parametrize("visible", ["Customer", "Customers"])
@pytest.mark.parametrize("query", ["customer margin", "Customer Margin", "customer_margin", "what is the customer margin"])
def test_name_of_a_hidden_metric_is_a_denial_not_another_metric(visible, query):
    sem, rt = _finance_only(
        _metric("customer_margin", "Customer margin", table=FINANCE_TABLE), _metric(visible.lower(), visible),
    )
    assert sem.get_metric_detail(query, FINANCE)["name"] == "customer_margin"
    tok = current_actor_groups.set(MARKETING)
    try:
        with pytest.raises(ToolError, match="your access group may not query") as denied:
            rt.get_metric(query)
    finally:
        current_actor_groups.reset(tok)
    assert "`customer_margin`" not in str(denied.value).replace(f"`{query}`", "")


def test_a_hidden_metric_only_wins_over_a_visible_one_when_the_question_names_more_of_it():
    sem, _ = _finance_only(
        _metric("revenue_finance", "Total revenue", table=FINANCE_TABLE),
        _metric("margin_region", "Customer margin per region", table=FINANCE_TABLE),
        _metric("net_revenue", "Net revenue"),
        _metric("customers", "Customers"),
    )
    # As much of a visible name was asked for: the caller gets it, as in 0.5.0.
    assert sem.get_metric_detail("revenue", MARKETING)["name"] == "net_revenue"
    # `total` is only in the hidden name.
    with_total, _ = _finance_only(
        _metric("revenue_finance", "Total revenue", table=FINANCE_TABLE), _metric("net_revenue", "Net revenue"),
    )
    assert with_total.get_metric_detail("what is our total revenue", MARKETING) is None
    # The question does not hold the hidden name whole (no region), so it does not name that metric.
    assert sem.get_metric_detail("customer margin", MARKETING)["name"] == "customers"
    # Both exact: the visible one answers.
    both, _ = _finance_only(
        _metric("a", "Revenue", table=FINANCE_TABLE), _metric("b", "Net revenue", synonyms=("revenue",)),
    )
    assert both.get_metric_detail("revenue", MARKETING)["name"] == "b"


def _first(query: str, *metrics: MetricSpec) -> str | None:
    cfg = _estate(metrics)
    detail = SemanticEngine(cfg, PolicyEngine(cfg)).get_metric_detail(query, MARKETING)
    return detail["name"] if detail else None


@pytest.mark.parametrize("query", [
    "Refunds: share of orders", "refund_share", "metric:acme/refund_share", "KPI: refunds", "refunds: what is it",
])
def test_a_colon_in_a_question_does_not_stop_the_search(query):
    assert _first(query, _metric("refund_share", "Refunds: share of orders"), _metric("clicks", "Clicks")) == "refund_share"


def test_a_qualified_id_that_does_not_exist_is_not_searched_by_its_words():
    assert _first("metric:acme/refund_shares", _metric("refund_share", "Refund share")) is None


@pytest.mark.parametrize("name,display_name,query", [
    ("packing_lists", "Packing lists", "how many lists"),
    ("days_to_ship", "Days to ship", "shipping days"),
    ("day_rate", "Day rate", "what is our day rate"),
    ("day_rate", "Day rate", "day rates"),
    ("total_count", "Total count", "what is the total count"),
])
def test_a_generic_word_counts_when_it_names_the_thing(name, display_name, query):
    assert _first(query, _metric(name, display_name), _metric("clicks", "Clicks")) == name


@pytest.mark.parametrize("query", ["list the rate", "rate", "total bookings", "bookings per day", "aantal klanten", "gemiddelde korting"])
def test_generic_words_still_do_not_match_on_their_own(query):
    assert _first(
        query, _metric("day_rate", "Day rate"), _metric("total_count", "Total count"), _metric("packing_lists", "Packing lists"),
        _metric("complaint_count", "Aantal klachten"), _metric("waiting_time", "Gemiddelde wachttijd"),
    ) is None


def test_small_words_do_not_break_a_tie():
    """`per` says nothing about which metric is meant; `day` does."""
    assert _first(
        "repairs per day", _metric("revenue_per_repair", "Revenue per repair"), _metric("repairs_by_pickup_day", "Repairs by pickup day"),
    ) == "repairs_by_pickup_day"


@pytest.mark.parametrize("one,many", [
    ("transactie", "transacties"), ("conversie", "conversies"), ("movie", "movies"), ("cookie", "cookies"), ("size", "sizes"),
    ("category", "categories"), ("ad", "ads"), ("video", "videos"), ("campagne", "campagnes"), ("box", "boxes"),
    ("match", "matches"), ("class", "classes"), ("series", "series"), ("status", "status"),
])
def test_singular_and_plural_find_each_other(one, many):
    assert _first(many, _metric("m", f"{one} value")) == "m"
    assert _first(one, _metric("m", f"{many} value")) == "m"


@pytest.mark.parametrize("one,many", [
    ("area", "areas"), ("pizza", "pizzas"), ("taxi", "taxis"), ("status", "statuses"), ("bonus", "bonuses"), ("bus", "buses"),
    ("house", "houses"), ("idea", "ideas"),
])
def test_plurals_in_as_is_and_uses_find_their_singular(one, many):
    assert _first(many, _metric("m", f"{one} value")) == "m"
    assert _first(one, _metric("m", f"{many} value")) == "m"


@pytest.mark.parametrize("query,other", [
    ("news", "New"), ("goods", "Good"), ("gas", "GA"), ("pos", "PO"), ("bus", "BU"), ("basis", "Basi"), ("analysis", "Analysi"),
    ("status", "Statu"), ("statuses", "Statu"), ("class", "Clas"), ("address", "Addres"), ("roas", "ROA"), ("alias", "Alia"),
])
def test_words_that_only_look_like_a_plural_stay_apart(query, other):
    assert _first(query, _metric("m", f"{other} value")) is None


BY_WORDS = (
    _metric("orders", "Orders", synonyms=("bestellingen",)),
    _metric("repairs_by_mechanic", "Repairs by mechanic", description="Repair jobs split by mechanic."),
    _metric("cost_per_click", "Cost per click"),
    _metric("total_revenue", "Total revenue", synonyms=("omzet",)),
)


def _hint(query: str, *metrics: MetricSpec) -> str | None:
    """`clarification` as marketing gets it from the tool."""
    rt = GatewayRuntime(_estate(metrics or BY_WORDS), bq_client=FakeBQClient())
    tok = current_actor_groups.set(MARKETING)
    try:
        return rt.get_metric(query).get("clarification")
    finally:
        current_actor_groups.reset(tok)


@pytest.mark.parametrize("query,words", [
    ("average order value", "`value`"),
    ("repair jobs", "`jobs`"),  # in the description, which is not what matched
    ("Repeat orders from Germany", "`repeat`, `germany`"),
    ("repeat orders last month", "`repeat`"),
    ("cost per lead", "`lead`"),
    ("net-revenue", "`net`"),
    ("geannuleerde bestellingen", "`geannuleerde`"),
    ("omzet per café", "`café`"),
])
def test_a_word_the_matched_name_does_not_hold_is_named(query, words):
    hint = _hint(query)
    assert hint.startswith(f"Not in the name or synonym that matched: {words}.")
    assert "Tell the user what this metric counts" in hint


@pytest.mark.parametrize("query", [
    "orders", "Total revenue", "omzet", "order", "average orders", "KPI: revenue", "revenue 2025", "revenue in november",
    "orders in the last 30 days", "how many orders did we get last week", "how many orders have we shipped", "what do we pay per click",
    "what is our net revenue",  # a real gap, but in a sentence the hint would mostly name verbs
    "omzet van dit jaar", "wat is de omzet dit jaar", "hoeveel bestellingen hadden we gisteren", "metric:acme/orders",
])
def test_a_time_or_a_whole_sentence_gets_no_hint(query):
    assert _hint(query) is None


def test_a_synonym_that_holds_the_word_needs_no_hint():
    assert _hint("order value", _metric("aov", "Basket size", synonyms=("order value in euros",)), *BY_WORDS) is None


def test_a_tie_asks_and_does_not_name_words():
    hint = _hint("revenue growth", _metric("net_revenue", "Net revenue"), _metric("gross_revenue", "Gross revenue"))
    assert hint.startswith("Several canonical metrics match")
    assert "growth" not in hint


def test_a_plural_generic_word_says_how_not_what():
    """`counts` is `count`: it says how, so `order counts` that finds Orders holds no missing word."""
    assert _hint("order counts") is None
    assert _hint("order totals") is None


# --- clarification reads the label that won, and every script ------------------------------------------------------

GMV = _metric("gross_merchandise_value", "Gross merchandise value", synonyms=("revenue",))


def _http_hint(version: str, query: str, *metrics: MetricSpec) -> str | None:
    """`clarification` from `get_metric` over HTTP at `version`, as marketing."""
    app, _ = build_asgi_app(_estate(metrics), bq_client=FakeBQClient(), keys_json=GATEWAY_KEYS_JSON)
    with TestClient(app) as client:
        return _success(_call(HttpWire(client, version), "get_metric", {"query": query})).get("clarification")


@pytest.mark.parametrize("version", VERSIONS)
def test_clarification_names_the_word_the_winning_synonym_lacks(version):
    """The synonym `revenue` wins `gross revenue` (nothing of it missing), so `gross` is the word to confirm."""
    hint = _http_hint(version, "gross revenue", GMV, _metric("clicks", "Clicks"))
    assert (hint or "").startswith("Not in the name or synonym that matched: `gross`."), hint
    assert "`revenue`" not in hint


@pytest.mark.parametrize("version", VERSIONS)
def test_a_tie_still_asks_over_http(version):
    hint = _http_hint(version, "revenue growth", _metric("net_revenue", "Net revenue"), _metric("gross_revenue", "Gross revenue"))
    assert hint.startswith("Several canonical metrics match")


SALES = (_metric("revenue", "Revenue"), _metric("orders", "Orders"), _metric("retention_30d", "30 day retention"))


@pytest.mark.parametrize("query,words", [
    ("US revenue", "`us`"), ("US repeat orders", "`us`, `repeat`"), ("US average order value", "`us`, `value`"),
    ("orders US", "`us`"), ("show US revenue", "`us`"), ("us revenue", "`us`"),
])
def test_the_country_us_is_named_not_read_as_a_sentence(query, words):
    hint = _hint(query, *SALES)
    assert (hint or "").startswith(f"Not in the name or synonym that matched: {words}."), hint


@pytest.mark.parametrize("query", [
    "show us revenue", "give us the orders", "revenue for us", "how much revenue did the US make", "what did US orders do",
])
def test_us_the_pronoun_and_whole_sentences_get_no_hint(query):
    assert _hint(query, *SALES) is None


@pytest.mark.parametrize("query,words", [("60 day retention", "`60`"), ("7 day retention", "`7`"), ("retention 90 days", "`90`")])
def test_a_number_that_differs_from_the_one_in_the_name_is_named(query, words):
    hint = _hint(query, *SALES)
    assert (hint or "").startswith(f"Not in the name or synonym that matched: {words}."), hint


@pytest.mark.parametrize("query", [
    "revenue 2025", "orders in the last 30 days", "retention 30 days", "30 day retention 2025", "orders 2025",
])
def test_a_number_beside_a_name_without_another_number_gets_no_hint(query):
    assert _hint(query, *SALES) is None


@pytest.mark.parametrize("query,words", [
    ("revenue per hour", "`hour`"), ("revenue per week", "`week`"), ("orders per day", "`day`"), ("omzet per maand", "`maand`"),
    ("orders per weeks", "`weeks`"),
])
def test_a_time_after_per_is_a_rate_and_is_named(query, words):
    hint = _hint(query)
    assert (hint or "").startswith(f"Not in the name or synonym that matched: {words}."), hint


@pytest.mark.parametrize("query", ["revenue last week", "orders today", "revenue this month", "orders previous week", "omzet sinds maart"])
def test_a_time_that_says_when_gets_no_hint(query):
    assert _hint(query) is None


@pytest.mark.parametrize("query,words", [
    ("orders 取消", "`取消`"), ("orders 日本", "`日本`"), ("売上 orders", "`売上`"), ("revenue 日本", "`日本`"),
    ("заказы orders", "`заказы`"), ("omzet per café", "`café`"), ("orders cliënt", "`cliënt`"),
    ("orders cafe\u0301", "`café`"),  # decomposed: NFKC composes it
])
def test_a_word_in_any_script_the_name_lacks_is_named(query, words):
    hint = _hint(query)
    assert (hint or "").startswith(f"Not in the name or synonym that matched: {words}."), hint


@pytest.mark.parametrize("version", VERSIONS)
def test_a_cjk_word_the_name_lacks_is_named_over_http(version):
    hint = _http_hint(version, "orders 取消", *BY_WORDS)
    assert (hint or "").startswith("Not in the name or synonym that matched: `取消`."), hint


def test_words_in_any_script_rank_like_latin_ones():
    assert _first("売上 日本", _metric("sales_jp", "売上"), _metric("clicks", "Clicks")) == "sales_jp"
    assert _first("ｏｒｄｅｒｓ", _metric("orders", "Orders")) == "orders"  # fullwidth, folded by NFKC
    assert _hint("売上 日本", _metric("sales_jp", "売上")).startswith("Not in the name or synonym that matched: `日本`.")


@pytest.mark.parametrize("version", VERSIONS)
def test_metric_resource_carries_the_clarification(version):
    """`metric://revenue%20drop` warns as `get_metric("revenue drop")` does (Acme's net_revenue has synonym `revenue`)."""
    with gateway() as gw:
        wire = Wire(gw.client, version)
        drop = wire.result("resources/read", {"uri": "metric://revenue%20drop"})["contents"][0]["text"]
        plain = wire.result("resources/read", {"uri": "metric://revenue"})["contents"][0]["text"]
    assert drop.startswith("# Net Revenue (`metric:commerce/net_revenue`)\n\n> Not in the name or synonym that matched: `drop`.")
    assert "Not in the name" not in plain and "Several canonical metrics" not in plain


@pytest.mark.parametrize("version", VERSIONS)
def test_a_tied_metric_resource_lists_the_other_matches_it_points_to(version):
    with gateway(_estate((_metric("gross_revenue", "Gross revenue"), _metric("net_revenue", "Net revenue")))) as gw:
        text = Wire(gw.client, version).result("resources/read", {"uri": "metric://revenue%20growth"})["contents"][0]["text"]
    assert text.startswith(
        "# Gross revenue (`metric:acme/gross_revenue`)\n\n> Several canonical metrics match this query equally well "
        "(see `other_matches`)."
    ), text
    assert "\n\n`other_matches`: `metric:acme/net_revenue`\n\n" in text


# --- plurals that name something, and words with combining marks -------------------------------------------------

@pytest.mark.parametrize("query,metrics,name,words", [
    ("facebook shares", (_metric("facebook_likes", "Facebook likes"), _metric("shares", "Shares")), "shares", "`facebook`"),
    ("post shares", (_metric("post_likes", "Post likes"), _metric("shares", "Shares")), "shares", "`post`"),
    ("video shares", (_metric("video_views", "Video views"), _metric("total_shares", "Total shares")), "total_shares", "`video`"),
    ("shares sold", (_metric("units_sold", "Units sold"), _metric("shares", "Shares")), "shares", "`sold`"),
    ("exchange rates", (_metric("exchange_value", "Exchange value"), _metric("rates", "Rates")), "rates", "`exchange`"),
    ("shares", (_metric("post_shares", "Post shares"),), "post_shares", None),
    ("shares last week", (_metric("shares", "Shares"), _metric("likes", "Likes")), "shares", None),
])
def test_shares_and_rates_name_what_is_counted(query, metrics, name, words):
    """Only `days`, `shares` and `rates` of the plural generic words name something; `order counts` stays Orders."""
    assert _first(query, *metrics) == name
    hint = _hint(query, *metrics)
    assert hint is None if words is None else (hint or "").startswith(f"Not in the name or synonym that matched: {words}.")


@pytest.mark.parametrize("query,other", [
    ("लाभ", "भाव"), ("भाव", "लाभ"),  # Hindi: profit, price
    ("விற்பனை", "வருவாய்"),  # Tamil: sales, revenue
    ("লাভ", "ভাড়া"),  # Bengali: profit, rent
    ("رِبْح", "رَاتِب"),  # Arabic with vowel marks: profit, salary
])
def test_a_word_with_combining_marks_is_one_word(query, other):
    assert _first(query, _metric("m", other)) is None  # no shared letter makes them one word
    assert _first(query, _metric("m", query)) == "m"
    sem, _ = _finance_only(_metric("hidden", other, table=FINANCE_TABLE), _metric("clicks", "Clicks"))
    assert not sem.is_hidden_metric(query, MARKETING)  # nor a denial


def test_a_missing_word_with_combining_marks_is_named_whole():
    assert _hint("राजस्व कुल", _metric("rajasva", "राजस्व")).startswith("Not in the name or synonym that matched: `कुल`.")


# --- numbers: compact windows, windows that say when, years, and digits int() does not read ----------------------

@pytest.mark.parametrize("display_name", ["30d retention", "Retention (30D)", "30 day retention"])
@pytest.mark.parametrize("query,words", [
    ("7 day retention", "`7`"), ("60 day retention", "`60`"), ("7d retention", "`7d`"), ("retention 60D", "`60d`"),
    ("30 day retention", None), ("30d retention", None), ("retention 30D", None), ("30 day retention last 7 days", None),
    ("retention past 7d", None), ("30d retention over the previous 90 days", None),
])
def test_a_window_in_either_spelling_is_compared(display_name, query, words):
    hint = _hint(query, _metric("retention_30d", display_name))
    assert hint is None if words is None else (hint or "").startswith(f"Not in the name or synonym that matched: {words}."), hint


@pytest.mark.parametrize("version", VERSIONS)
def test_a_compact_window_is_compared_over_http(version):
    with gateway(_estate((_metric("retention_30d", "30d retention"),))) as gw:
        wire = Wire(gw.client, version)
        tool = _structured(wire.call("get_metric", {"query": "7 day retention"}))
        resource = wire.result("resources/read", {"uri": "metric://7%20day%20retention"})["contents"][0]["text"]
    assert tool["clarification"].startswith("Not in the name or synonym that matched: `7`.")
    assert resource.startswith("# 30d retention (`metric:acme/retention_30d`)\n\n> Not in the name or synonym that matched: `7`.")


@pytest.mark.parametrize("query,label,words", [
    ("budget 2025", "Budget 2024", "`2025`"), ("budget 2024", "Budget 2024", None), ("revenue 2025", "Revenue", None),
    ("30 day retention 2025", "30 day retention", None),
])
def test_a_year_is_compared_only_with_a_year_in_the_name(query, label, words):
    hint = _hint(query, _metric("m", label))
    assert hint is None if words is None else (hint or "").startswith(f"Not in the name or synonym that matched: {words}."), hint


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query,label", [
    ("retention ❶❷❸❹", "30 day retention"), ("orders ፩፩፩፩", "Orders 30"), ("retention ❶❷❸❹", "Retention"),
])
def test_digits_int_does_not_read_are_a_word_not_a_crash(version, query, label):
    word = query.split()[1]
    assert _hint(query, _metric("m", label)).startswith(f"Not in the name or synonym that matched: `{word}`.")
    assert _http_hint(version, query, _metric("m", label)).startswith(f"Not in the name or synonym that matched: `{word}`.")


# --- small words: a unit said as an adverb, request verbs, symbols with letters, words that only look plural -----

@pytest.mark.parametrize("query,label", [
    ("orders per day", "Daily orders"), ("orders per month", "Monthly orders"), ("orders per week", "Weekly orders"),
    ("orders per year", "Annual orders"), ("orders per year", "Yearly orders"), ("orders per hour", "Hourly orders"),
    ("bestellingen per maand", "Maandelijkse bestellingen"),
])
def test_a_unit_the_name_says_as_an_adverb_is_held(query, label):
    assert _hint(query, _metric("m", label)) is None
    assert _hint("revenue per hour", _metric("m", "Revenue")).startswith("Not in the name or synonym that matched: `hour`.")


@pytest.mark.parametrize("query,named", [
    ("tell us revenue", None), ("send us orders", None), ("let us see orders", None), ("tell us the orders", None),
    ("US revenue", "us"), ("show US orders", "us"),  # the country, still named
])
def test_us_after_a_request_verb_is_the_pronoun(query, named):
    hint = _hint(query, *SALES)
    assert hint is None if named is None else hint.startswith(f"Not in the name or synonym that matched: `{named}`.")


def test_a_symbol_spelled_with_letters_does_not_join_the_word_before_it():
    # Metric names without `acme`, so only the display name can hold it.
    assert _first("acme revenue", _metric("a", "Acme™ revenue"), _metric("clicks", "Clicks")) == "a"
    assert _hint("acme revenue", _metric("a", "Acme™ revenue"), _metric("clicks", "Clicks")) is None
    assert _first("Acme™ orders", _metric("b", "Acme orders"), _metric("clicks", "Clicks")) == "b"
    assert _hint("Acme™ orders", _metric("b", "Acme orders"), _metric("clicks", "Clicks")) is None
    sem, _ = _finance_only(_metric("restricted", "Acme™ margin", table=FINANCE_TABLE), _metric("margin", "Margin"))
    assert sem.get_metric_detail("acme margin", MARKETING) is None and sem.is_hidden_metric("acme margin", MARKETING)


@pytest.mark.parametrize("query,other", [("canvas", "Canva"), ("vegas", "Vega"), ("atlas", "Atla"), ("texas", "Texa"),
                                         ("claus", "Clause"), ("terras", "Terra")])
def test_more_words_that_only_look_like_a_plural_stay_apart(query, other):
    assert _first(query, _metric("m", f"{other} spend")) is None


@pytest.mark.parametrize("one,many", [("sku", "skus"), ("menu", "menus"), ("cpu", "cpus"), ("dau", "daus")])
def test_a_plural_of_a_word_in_u_finds_it(one, many):
    assert _first(many, _metric("m", f"{one.upper()} count")) == "m"
    assert _first(one, _metric("m", f"{many} count")) == "m"


# --- round 3: a rate beside its count, windows by number and unit, request verbs, names against CJK text ---------

@pytest.mark.parametrize("query,count,rate", [
    ("what are our conversion rates", ("conversions", "Conversions"), ("conversion_rate", "Conversion rate")),
    ("conversion rates", ("conversions", "Conversions"), ("conversion_rate", "Conversion rate")),
    ("refund rates", ("refunds", "Refunds"), ("refund_rate", "Refund rate")),
    ("return rates", ("returns", "Returns"), ("return_rate", "Return rate")),
    ("bounce rates", ("bounces", "Bounces"), ("bounce_rate", "Bounce rate")),
    ("market shares", ("markets", "Markets"), ("market_share", "Market share")),
    ("click rates", ("click_count", "Click count"), ("click_rate", "Click rate")),
])
def test_a_plural_rate_or_share_finds_the_rate_beside_its_count(query, count, rate):
    metrics = (_metric(*count), _metric(*rate))
    assert _first(query, *metrics) == rate[0]
    assert _hint(query, *metrics) is None


@pytest.mark.parametrize("query", [
    "retention 7d", "7 day retention", "retention ٧d", "D7 retention", "7 day retention last 30 days",
])
def test_a_window_in_any_spelling_finds_its_metric_beside_a_plain_or_another_numbered_one(query):
    for metrics in (
        (_metric("retention", "Retention"), _metric("retention_7d", "7d retention")),
        (_metric("retention_7d", "7d retention"), _metric("retention_30d", "30d retention")),
    ):
        assert _first(query, *metrics) == "retention_7d", metrics
        assert _hint(query, *metrics) is None, metrics


@pytest.mark.parametrize("query,label,words", [
    ("retention 30h", "30d retention", "`30h`"), ("30w retention", "30d retention", "`30w`"),
    ("30mo retention", "30d retention", "`30mo`"), ("retention ٣٠h", "30d retention", "`٣٠h`"),
    ("30 hours retention", "30d retention", "`hours`"), ("7 day retention", "D30 retention", "`7`"),
    ("7d retention", "D30 retention", "`7d`"),
    ("retention 30D", "30d retention", None), ("30 day retention", "30d retention", None),
    ("retention ٠٣٠d", "30d retention", None), ("30 day retention", "D30 retention", None),
    ("30 day retention last 7 days", "30d retention", None), ("retention past 7d", "30d retention", None),
])
def test_a_window_is_compared_by_its_number_and_its_unit(query, label, words):
    hint = _hint(query, _metric("m", label))
    assert hint is None if words is None else (hint or "").startswith(f"Not in the name or synonym that matched: {words}."), hint


@pytest.mark.parametrize("version", VERSIONS)
def test_a_window_in_another_unit_is_named_and_a_plain_sibling_loses_over_http(version):
    with gateway(_estate((_metric("retention_30d", "30d retention"),))) as gw:
        wire = Wire(gw.client, version)
        for query, uri, word in (
            ("retention 30h", "retention%2030h", "30h"), ("30w retention", "30w%20retention", "30w"),
            ("30mo retention", "30mo%20retention", "30mo"), ("retention ٣٠h", "retention%20%D9%A3%D9%A0h", "٣٠h"),
        ):
            tool = _structured(wire.call("get_metric", {"query": query}))
            resource = wire.result("resources/read", {"uri": f"metric://{uri}"})["contents"][0]["text"]
            assert tool["clarification"].startswith(f"Not in the name or synonym that matched: `{word}`."), query
            assert resource.startswith(
                f"# 30d retention (`metric:acme/retention_30d`)\n\n> Not in the name or synonym that matched: `{word}`."
            ), query
    with gateway(_estate((_metric("retention", "Retention"), _metric("retention_7d", "7d retention")))) as gw:
        wire = Wire(gw.client, version)
        tool = _structured(wire.call("get_metric", {"query": "7 day retention"}))
        resource = wire.result("resources/read", {"uri": "metric://7%20day%20retention"})["contents"][0]["text"]
        assert (tool["metric_id"], tool["ambiguous"], tool.get("clarification")) == ("metric:acme/retention_7d", False, None)
        assert resource.startswith("# 7d retention (`metric:acme/retention_7d`)\n\n") and "Not in the name" not in resource


def test_a_request_verb_is_named_unless_it_asks_us():
    email = _metric("email_cost", "Email cost")
    assert (_hint("email send cost", email) or "").startswith("Not in the name or synonym that matched: `send`.")
    assert (_hint("see email cost", email) or "").startswith("Not in the name or synonym that matched: `see`.")
    for query in ("tell us email cost", "send us email cost", "let us see email cost"):
        assert _hint(query, email) is None, query


@pytest.mark.parametrize("query", ["revenueの推移", "revenue의 추이", "revenue趋势"])
def test_a_name_written_against_cjk_text_is_a_word_of_its_own(query):
    assert _first(query, _metric("revenue", "Revenue"), _metric("clicks", "Clicks")) == "revenue"


# --- round 4: a window is one whole term, a number alone is no match, `Day 30`, years, a window between equals ---

def _answer(query: str, *labels: str) -> tuple[str, bool] | None:
    """The display name marketing's `get_metric_detail` answers with among metrics so named, and whether it tied."""
    cfg = _estate(tuple(_metric(f"m{n}", label) for n, label in enumerate(labels)))
    detail = SemanticEngine(cfg, PolicyEngine(cfg)).get_metric_detail(query, MARKETING)
    return (detail["display_name"], detail["ambiguous"]) if detail else None


def _answers(version: str, labels: tuple[str, ...], queries: tuple[str, ...]) -> dict[str, tuple[str | None, str]]:
    """For each query over HTTP at `version`: the display name `get_metric` answers with (None on an error) and the
    first line of `metric://`."""
    out = {}
    with gateway(_estate(tuple(_metric(f"m{n}", label) for n, label in enumerate(labels)))) as gw:
        wire = Wire(gw.client, version)
        for query in queries:
            result = wire.call("get_metric", {"query": query}).message["result"]
            tool = None if result.get("isError") else result["structuredContent"]["display_name"]
            text = wire.result("resources/read", {"uri": f"metric://{quote(query)}"})["contents"][0]["text"]
            out[query] = (tool, text.split("\n", 1)[0].split(" (`")[0])
    return out


def _all(queries: tuple[str, ...], label: str | None) -> dict[str, tuple[str | None, str]]:
    """`_answers` when each of `queries` finds `label`, or misses everywhere for None."""
    return {query: (label, f"# {label}") if label else (None, f"Metric `{query}` not found.") for query in queries}


REPORTING_WINDOWS = (
    "revenue last 7 days", "revenue last 7d", "what is our revenue in the past 30 days", "revenue afgelopen 30 dagen",
)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_reporting_window_is_one_whole_term_and_its_unit_never_picks_a_rate(version):
    labels = ("Revenue", "Revenue per day")
    for query in REPORTING_WINDOWS:
        assert _answer(query, *labels) == ("Revenue", False), query
    assert _answer("revenue per day", *labels) == ("Revenue per day", False)
    assert _answers(version, labels, REPORTING_WINDOWS) == _all(REPORTING_WINDOWS, "Revenue")
    assert _answers(version, labels, ("revenue per day",)) == _all(("revenue per day",), "Revenue per day")
    # Spelled out or compact, the window behind `last` ranks the two retention windows alike.
    retention = ("7 day retention", "30d retention")
    assert _answer("retention last 14 days", *retention) == _answer("retention last 14d", *retention)
    spelled, compact = _answers(version, retention, ("retention last 14 days", "retention last 14d")).values()
    assert spelled == compact


@pytest.mark.parametrize("version", VERSIONS)
def test_a_number_or_duration_alone_in_common_does_not_answer_a_question_about_something_else(version):
    questions = ("what is our 7 day churn", "what is our 7 day revenue")
    for query in questions:
        assert _answer(query, "7d retention") is None, query
    assert _answers(version, ("7d retention",), questions) == _all(questions, None)
    churn = ("7d retention", "30d customer churn")
    assert _answer("what is our 7 day churn", *churn) == ("30d customer churn", False)
    assert _answers(version, churn, questions[:1]) == _all(questions[:1], "30d customer churn")
    # A window alone still finds a name that is a window too, or a question that is only a window.
    assert _answer("7 day churn", "D7") == ("D7", False)
    assert _answer("7 days", "7d retention") == ("7d retention", False)


DAY_30_QUESTIONS = (
    "30 day retention", "what is our 30 day retention", "30-day retention", "D30 retention", "30d retention",
)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_window_named_unit_first_is_the_same_window(version):
    for query in DAY_30_QUESTIONS:
        assert _answer(query, "Retention", "Day 30 retention") == ("Day 30 retention", False), query
    expected = _all(DAY_30_QUESTIONS, "Day 30 retention")
    assert _answers(version, ("Retention", "Day 30 retention"), DAY_30_QUESTIONS) == expected
    # Hidden, it is a denial, not the plain metric.
    hidden = _metric("day_30", "Day 30 retention", table=FINANCE_TABLE)
    sem, _ = _finance_only(_metric("retention", "Retention"), hidden)
    assert sem.get_metric_detail("30 day retention", MARKETING) is None
    assert sem.get_metric_detail("30 day retention", FINANCE)["name"] == "day_30"
    with gateway(sem.config) as gw:
        result = Wire(gw.client, version).call("get_metric", {"query": "30 day retention"}).message["result"]
        assert result["isError"] is True and "your access group may not query" in result["content"][0]["text"]
        assert "Day 30" not in result["content"][0]["text"]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query,labels,expected", [
    ("30 day retention", ("Retention rate", "Day 30 retention rate", "Day 7 retention rate"), "Day 30 retention rate"),
    ("7 day retention", ("Day 7 retention", "Day 30 retention"), "Day 7 retention"),
    ("12 month ltv", ("Month 6 LTV", "Month 12 LTV"), "Month 12 LTV"),
    ("30 dagen retentie", ("Retentie", "Dag 30 retentie"), "Dag 30 retentie"),
    ("day 30 retention", ("Retention", "30d retention"), "30d retention"),
    ("revenue 2025 week 12", ("Revenue", "Revenue 2025"), "Revenue 2025"),
    ("revenue 2025 month to date", ("Revenue", "Revenue 2025"), "Revenue 2025"),
    ("revenue 2025 year to date", ("Revenue", "Revenue 2025"), "Revenue 2025"),
    ("budget 2025 week 3", ("Budget 2024", "Budget 2025"), "Budget 2025"),
])
def test_a_window_unit_first_finds_its_number_and_a_year_before_a_unit_stays_a_year(version, query, labels, expected):
    assert _answer(query, *labels) == (expected, False)
    assert _answers(version, labels, (query,)) == _all((query,), expected)


@pytest.mark.parametrize("query,labels,expected", [
    ("active users in the last 7 days", ("Active users (last 7 days)", "Active users (last 30 days)"),
     "Active users (last 7 days)"),
    ("active users last 7 days", ("7 day active users", "30 day active users"), "7 day active users"),
    ("active users last 7 days", ("Active users", "7 day active users"), "Active users"),
    ("revenue last 7 days", ("Revenue", "Revenue per day"), "Revenue"),
])
def test_a_reporting_window_only_picks_between_names_that_tie_without_it(query, labels, expected):
    assert _answer(query, *labels) == (expected, False)


@pytest.mark.parametrize("query,label", [
    ("売上", "売上・利益"), ("売上", "売上･利益"), ("売上", "売上゠利益"), ("売上・利益", "売上"),
])
def test_kana_punctuation_parts_words(query, label):
    assert _answer(query, label, "Clicks") == (label, False)


def _clarified(version: str, labels: tuple[str, ...], queries: tuple[str, ...]) -> dict[str, tuple[list[str], ...]]:
    """For each query over HTTP at `version`: the words `get_metric`'s `clarification` names, and those `metric://`
    quotes."""
    out = {}
    with gateway(_estate(tuple(_metric(f"m{n}", label) for n, label in enumerate(labels)))) as gw:
        wire = Wire(gw.client, version)
        for query in queries:
            tool = wire.call("get_metric", {"query": query}).message["result"]["structuredContent"].get("clarification")
            text = wire.result("resources/read", {"uri": f"metric://{quote(query)}"})["contents"][0]["text"]
            quoted = "".join(line for line in text.splitlines() if line.startswith("> "))
            out[query] = (re.findall(r"`([^`]+)`", tool or ""), re.findall(r"`([^`]+)`", quoted))
    return out


WINDOWED = ("Active users (last 7 days)", "Active users (last 30 days)")


@pytest.mark.parametrize("version", VERSIONS)
def test_last_before_a_window_names_nothing_in_a_question_or_a_name(version):
    """`last` that introduces a window says when, so a question about revenue shares nothing with `Active users (last 7
    days)`; the window still picks between names that tie without it, and `last` names elsewhere (`last purchase`)."""
    unrelated = ("what is our revenue in the last 7 days", "what is our churn in the last 7 days")
    for query in unrelated:
        assert _answer(query, *WINDOWED) is None, query
    assert _answers(version, WINDOWED, unrelated) == _all(unrelated, None)
    mixed = ("Active users (last 30 days)", "7 day active users")
    for query, labels, expected in (
        ("active users in the last 7 days", WINDOWED, "Active users (last 7 days)"),
        ("active users in the last 7 days", mixed, "7 day active users"),
        ("active users in the past 7 days", mixed, "7 day active users"),
        ("last purchase", ("Last purchase", "Purchases"), "Last purchase"),
    ):
        assert _answer(query, *labels) == (expected, False), (query, labels)
        assert _answers(version, labels, (query,)) == _all((query,), expected), (query, labels)


RATE_WINDOWS = (
    "revenue per week, 30 days", "revenue per week, 30d", "revenue per week, 12 months", "revenue per week, 12mo",
    "revenue per week, 30-day rolling average",
)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_unit_after_per_is_the_rate_and_never_the_unit_of_the_next_number(version):
    """`per week, 30 days` is a weekly rate over 30 days, not 30 weeks: it finds `Revenue per week`, or names the
    missing `week` beside `Revenue` alone, however the window is spelled."""
    labels = ("Revenue", "Revenue per week")
    for query in RATE_WINDOWS:
        assert _answer(query, *labels) == ("Revenue per week", False), query
    assert _answers(version, labels, RATE_WINDOWS) == _all(RATE_WINDOWS, "Revenue per week")
    alone = RATE_WINDOWS[:4]
    assert _clarified(version, ("Revenue",), alone) == dict.fromkeys(alone, (["week"], ["week"]))
    signups, query = ("Signups", "Signups per week"), "signups per week 4 regions"
    assert _answer(query, *signups) == ("Signups per week", False)
    assert _answers(version, signups, (query,)) == _all((query,), "Signups per week")
    query = "orders per month 3 months"
    assert _answer(query, "Orders", "Week 3 orders") == ("Orders", False)
    assert _clarified(version, ("Orders", "Week 3 orders"), (query,)) == {query: (["month"], ["month"])}


@pytest.mark.parametrize("version", VERSIONS)
def test_a_word_that_says_when_is_no_other_subject_beside_a_shared_duration(version):
    query = "what is our D7 this week"
    assert _answer(query, "D7 retention") == ("D7 retention", False)
    assert _answers(version, ("D7 retention",), (query,)) == _all((query,), "D7 retention")
    misses = ("what is our 7 day churn", "7 day churn")
    for query in misses:
        assert _answer(query, "7d retention") is None, query
    assert _answers(version, ("7d retention",), misses) == _all(misses, None)


RATE_QUESTIONS = ("what is our revenue per week, 30 days", "what is our revenue per week, 12 months")


@pytest.mark.parametrize("version", VERSIONS)
def test_a_shared_rate_unit_never_outweighs_the_subject_asked_about(version):
    """`per week` says what a rate counts by: revenue per week shares nothing that matters with "Signups per week",
    which is no answer alone and never comes before a metric of revenue."""
    for labels, expected in (
        (("Signups per week",), None),
        (("Net revenue", "Signups per week"), "Net revenue"),
        (("Net revenue", "Signups per week", "Revenue per week"), "Revenue per week"),
    ):
        for query in RATE_QUESTIONS:
            assert _answer(query, *labels) == ((expected, False) if expected else None), (query, labels)
        assert _answers(version, labels, RATE_QUESTIONS) == _all(RATE_QUESTIONS, expected), labels


@pytest.mark.parametrize("version", VERSIONS)
def test_words_that_say_when_never_outweigh_what_a_question_names(version):
    """`this week` in common is no match for a question that names more (`D7`, `revenue`), nor is a duration beside it
    when both name something else; `days` that names something still matches (`shipping days`)."""
    for query, labels, expected in (
        ("what is our D7 this week", ("D7 retention", "Orders this week"), "D7 retention"),
        ("what is our D7 this week", ("Orders this week",), None),
        ("what is our 7 day churn this week", ("7d retention this week",), None),
        ("what is our revenue this week", ("Net revenue", "Signups this week"), "Net revenue"),
        ("shipping days", ("Days to ship", "Clicks"), "Days to ship"),
    ):
        assert _answer(query, *labels) == ((expected, False) if expected else None), (query, labels)
        assert _answers(version, labels, (query,)) == _all((query,), expected), (query, labels)


RATIO_LABELS = (("Current ratio",), ("Current ratio", "Budget 2025"), ("Budget 2025", "Current ratio"))
HELD_WHOLE = [
    *[(query, labels, "Current ratio")
      for query in ("what is our current ratio in 2025", "current ratio 2025") for labels in RATIO_LABELS],
    ("what are our average hours in 2025", ("Average hours", "Revenue 2025"), "Average hours"),
    ("what are our total hours by team", ("Total hours", "Team size", "Client count"), "Total hours"),
    ("what are our total hours by client", ("Total hours", "Team size", "Client count"), "Total hours"),
    ("what is our current ratio excluding inventory", ("Current ratio", "Quick ratio", "Inventory turnover"),
     "Current ratio"),
    ("what is our weekend share of orders", ("Weekend share", "Orders"), "Weekend share"),
    ("what is our current ratio for germany", ("Current ratio",), "Current ratio"),
    # Controls: the budget asked for, and a name the question breaks up (`total revenue per hour`).
    *[("what is our current budget in 2025", labels, "Budget 2025") for labels in RATIO_LABELS[1:]],
    ("what is our total revenue per hour", ("Net revenue", "Total hours"), "Net revenue"),
]


@pytest.mark.parametrize("version", VERSIONS)
def test_a_name_held_whole_counts_its_words_that_say_when(version):
    """A name with a generic word that the question writes out unbroken counts in full, though its other word says when
    (`current`, `hour`, `weekend`): `current ratio 2025` is "Current ratio", never "Budget 2025" on the year alone."""
    for query, labels, expected in HELD_WHOLE:
        assert _answer(query, *labels) == (expected, False), (query, labels)
        assert _answers(version, labels, (query,)) == _all((query,), expected), (query, labels)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_hidden_name_held_whole_is_a_denial_not_a_visible_one(version):
    sem, _ = _finance_only(_metric("total_hours", "Total hours", table=FINANCE_TABLE), _metric("team_size", "Team size"))
    query = "what are our total hours by team"
    assert sem.get_metric_detail(query, MARKETING) is None
    assert sem.get_metric_detail(query, FINANCE)["name"] == "total_hours"
    with gateway(sem.config) as gw:
        wire = Wire(gw.client, version)
        result = wire.call("get_metric", {"query": query}).message["result"]
        assert result["isError"] is True and "your access group may not query" in result["content"][0]["text"]
        text = wire.result("resources/read", {"uri": f"metric://{quote(query)}"})["contents"][0]["text"]
        assert text == f"Metric `{query}` not found."


# A window counted in hours says when, however its number is written.
HOURS_WINDOWS = (
    "what is our revenue in the last two hours", "what is our revenue in the last twenty four hours",
    "what is our revenue in the last few hours", "what was our revenue over the past few hours",
    "how much revenue did we make in recent hours",
    "what is our revenue in the last 2 hours", "what is our revenue in the last 24 hours",
)
# Controls: `hours` asked for on its own, and in a name with a generic word that the question writes out whole.
HOURS_ASKED = [
    ("hours", ("Hours", "Net revenue"), "Hours"),
    ("what are our total hours by team", ("Total hours", "Team size", "Client count"), "Total hours"),
    ("what are our average hours in 2025", ("Average hours", "Revenue 2025"), "Average hours"),
]


@pytest.mark.parametrize("version", VERSIONS)
def test_hours_in_a_reporting_window_never_outweighs_what_the_question_asks_for(version):
    """`hours` says when, as `hour` does: `revenue in the last two hours`, `last few hours` or `in recent hours` is "Net
    revenue", never "Hours", "Total hours" or "Hours worked" on the window, however its number is written. `hours` alone
    still finds "Hours", and a name that the question writes out whole holds it ("Total hours" in `total hours by team`)."""
    for rival in ("Hours", "Total hours", "Hours worked"):
        for order in (("Net revenue", rival), (rival, "Net revenue")):
            for query in HOURS_WINDOWS:
                assert _answer(query, *order) == ("Net revenue", False), (query, order)
            assert _answers(version, order, HOURS_WINDOWS) == _all(HOURS_WINDOWS, "Net revenue"), order
    for query, labels, expected in HOURS_ASKED:
        for order in (labels, labels[::-1]):
            assert _answer(query, *order) == (expected, False), (query, order)
            assert _answers(version, order, (query,)) == _all((query,), expected), (query, order)
    assert _clarified(version, ("Revenue",), ("revenue per hour",)) == {"revenue per hour": (["hour"], ["hour"])}
    assert _clarified(version, ("30d retention",), ("retention 30 hours",)) == {"retention 30 hours": (["hours"], ["hours"])}
