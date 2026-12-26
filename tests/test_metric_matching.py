"""Tests for `get_metric` generic-word rejection, nearest-candidate hints, and singular/plural matching."""
from __future__ import annotations

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient

from refdesk.config import ColumnSpec, GatewayConfig, MetricSpec, PolicyRule, TableSpec
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.server import GatewayRuntime, build_asgi_app
from refdesk.telemetry import current_actor_groups
from test_mcp_contract import GATEWAY_KEYS_JSON, VERSIONS, HttpWire, _call, _success
from test_mcp_scoping import Wire, gateway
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
