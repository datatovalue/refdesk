"""Adversarial tests for the scope-based query guard (Layers 1-4).

`page_events_dedup` lives in `obs_telemetry`, not the default dataset (`obs_curated`),
so queries name it as `obs_telemetry.page_events_dedup`.
"""
from __future__ import annotations

import dataclasses
import datetime
import re
from pathlib import Path

import pytest

from refdesk.config import (
    ColumnSpec,
    GatewayConfig,
    PolicyRule,
    QueryLimits,
    TableSpec,
    load_gateway_config,
)
from refdesk.policy import PolicyEngine
from refdesk.query_guard import (
    DryRunFacts,
    QueryRejected,
    analyze_sql_ast,
    check_ast_and_policies,
    check_dry_run,
    check_sql_text,
    check_table_name,
    pin_current_date,
)

ROOT = Path(__file__).resolve().parents[1]
OBS_CONFIG = ROOT / "tests" / "fixtures" / "acme-observatory" / "gateway.yaml"
ACME_CONFIG = ROOT / "examples" / "acme-commerce" / "gateway.yaml"  # max_partition_span_days: 90 on orders_daily

ANALYTICS = ["group:default/analytics"]
EDITORIAL = ["group:default/editorial"]
EVENTS = "obs_telemetry.page_events_dedup"
RECENT = "observation_date >= '2026-11-01'"
REQUEST_COLUMNS = "observation_date, path, claimed_crawler_family, provider_category, status, request_count, cache_hit_count"


@pytest.fixture(scope="module")
def cfg() -> GatewayConfig:
    return load_gateway_config(OBS_CONFIG)


def guard(cfg: GatewayConfig, sql: str, groups=ANALYTICS):
    """Layers 1-3, as `run_query` runs them before the dry run."""
    check_sql_text(sql, max_chars=cfg.limits.max_sql_chars)
    facts = analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
    check_ast_and_policies(facts, cfg, PolicyEngine(cfg), groups)
    return facts


def rejected(cfg: GatewayConfig, sql: str, groups=ANALYTICS) -> QueryRejected:
    with pytest.raises(QueryRejected) as exc_info:
        guard(cfg, sql, groups)
    return exc_info.value


# --- CTE scope shadowing ---------------------------------------------------------------


def test_cte_cannot_shadow_a_real_table_in_another_scope(cfg):
    sql = (
        "SELECT path FROM request_activity_daily WHERE observation_date >= '2026-01-01' "
        "UNION ALL SELECT * FROM (WITH request_activity_daily AS (SELECT 'x' AS path) SELECT path FROM request_activity_daily)"
    )
    facts = analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
    assert facts.direct_tables == (("acme-observatory", "obs_curated", "request_activity_daily"),)

    exc = rejected(cfg, sql, EDITORIAL)
    assert exc.error_class == "policy_denied"
    assert exc.denied_resource == "dataset:observatory/request_activity_daily"


@pytest.mark.parametrize(
    "sql",
    [
        f"WITH foo AS (SELECT page_path FROM {EVENTS}) SELECT page_path FROM FOO",
        f"WITH Foo AS (SELECT page_path FROM {EVENTS}) SELECT FOO.page_path FROM fOO",
    ],
)
def test_cte_names_are_case_insensitive(cfg, sql):
    facts = guard(cfg, sql)
    assert facts.direct_tables == (("acme-observatory", "obs_telemetry", "page_events_dedup"),)


def test_cte_names_differing_only_in_case_are_rejected(cfg):
    exc = rejected(cfg, f"WITH foo AS (SELECT page_path FROM {EVENTS}), FOO AS (SELECT 'x' AS page_path) SELECT page_path FROM foo")
    assert exc.error_class == "unsupported_construct"


def test_non_shadowing_cte_is_allowed(cfg):
    guard(
        cfg,
        f"WITH pv AS (SELECT page_path, granted_page_view_count FROM granted_page_views_daily WHERE {RECENT}) "
        "SELECT page_path, SUM(granted_page_view_count) AS views FROM pv GROUP BY page_path",
        EDITORIAL,
    )
    # A CTE that only shadows inside its own scope reads no real table at all.
    facts = guard(cfg, "WITH request_activity_daily AS (SELECT 'x' AS path) SELECT path FROM request_activity_daily", EDITORIAL)
    assert facts.direct_tables == ()


# --- Whole-row references -----------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT t FROM {EVENTS} AS t",
        f"SELECT TO_JSON_STRING(t) FROM {EVENTS} AS t",
        f"SELECT TO_JSON_STRING(page_events_dedup) FROM {EVENTS}",
        f"SELECT FORMAT('%t', t) FROM {EVENTS} t",
        f"SELECT ARRAY_AGG(t) FROM {EVENTS} t",
        f"SELECT (SELECT TO_JSON_STRING(t)) FROM {EVENTS} t",
        # The inner FROM does not hide the outer range variable `t`.
        f"SELECT (SELECT TO_JSON_STRING(t) FROM request_activity_daily WHERE {RECENT}) FROM {EVENTS} t",
        # A CTE named `t` is not a value; `t` is still the outer table's row.
        f"WITH t AS (SELECT 1 AS x) SELECT (SELECT TO_JSON_STRING(t)) FROM {EVENTS} t",
        f"SELECT x.client_id FROM {EVENTS} t, UNNEST([t]) AS x",
        f"SELECT (SELECT AS STRUCT t.*) FROM {EVENTS} t",
    ],
)
def test_whole_row_references_count_as_select_star(cfg, sql):
    exc = rejected(cfg, sql)
    assert exc.error_class == "select_star_restricted"
    assert exc.policy_rule == "global.personal_data_restricted"
    assert exc.denied_resource == "dataset:telemetry/page_events_dedup.*"
    assert "page_path" in str(exc) and "client_id" in str(exc)


def test_whole_row_of_a_derived_table_is_allowed(cfg):
    guard(cfg, f"SELECT TO_JSON_STRING(d) FROM (SELECT page_path FROM {EVENTS}) d")


# --- Columns: USING, COUNT(*), contract allowlist, qualification -------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT a.page_path FROM {EVENTS} a JOIN {EVENTS} b USING (client_id)",
        # The left side of a USING join is everything joined before it, including a CROSS JOIN.
        f"SELECT e.page_path FROM {EVENTS} e CROSS JOIN {EVENTS} f JOIN {EVENTS} g USING (client_id)",
        f"SELECT client_id FROM {EVENTS} e CROSS JOIN ({EVENTS} f JOIN {EVENTS} g USING (client_id))",
    ],
)
def test_join_using_restricted_column_is_denied(cfg, sql):
    exc = rejected(cfg, sql)
    assert exc.error_class == "policy_denied"
    assert exc.policy_rule == "global.personal_data_restricted"
    assert exc.denied_resource == "dataset:telemetry/page_events_dedup.client_id"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT a.path FROM request_activity_daily a JOIN request_activity_daily b USING(path) "
        f"CROSS JOIN {EVENTS} e WHERE a.observation_date = CURRENT_DATE() AND b.observation_date = CURRENT_DATE()",
        "SELECT path FROM request_activity_daily a JOIN request_activity_daily b USING(path) "
        f"CROSS JOIN {EVENTS} e WHERE a.observation_date = CURRENT_DATE() AND b.observation_date = CURRENT_DATE()",
        f"SELECT a.path FROM request_activity_daily a CROSS JOIN ({EVENTS} e JOIN {EVENTS} f USING (page_path)) WHERE a.{RECENT}",
    ],
)
def test_join_using_key_is_read_only_on_the_joined_tables(cfg, sql):
    facts = guard(cfg, sql)
    assert "path" not in facts.table_columns.get(("acme-observatory", "obs_telemetry", "page_events_dedup"), ())


ACTIVITY_TODAY = "a.observation_date = CURRENT_DATE() AND b.observation_date = CURRENT_DATE()"


@pytest.mark.parametrize(
    "sql",
    [
        # `a` declares `path` and `e` does not, so the key comes from `a` (a contracted `e.path` would be ambiguous).
        f"SELECT a.path FROM {EVENTS} e CROSS JOIN request_activity_daily a JOIN request_activity_daily b USING(path) "
        f"WHERE {ACTIVITY_TODAY}",
        f"SELECT path FROM {EVENTS} e CROSS JOIN request_activity_daily a JOIN request_activity_daily b USING(path) "
        f"WHERE {ACTIVITY_TODAY}",
        # The same rule on the right side of the join.
        f"SELECT a.path FROM request_activity_daily a JOIN ({EVENTS} e CROSS JOIN request_activity_daily b) USING(path) "
        f"WHERE {ACTIVITY_TODAY}",
    ],
)
def test_using_key_is_charged_to_the_side_table_whose_contract_declares_it(cfg, sql):
    guard(cfg, sql)


@pytest.mark.parametrize(
    "sql,error_class,denied",
    [
        # `e` declares the restricted `client_id`, so it may supply the key: denied.
        (f"SELECT a.path FROM {EVENTS} e CROSS JOIN request_activity_daily a JOIN request_activity_daily b "
         f"USING(client_id) WHERE {ACTIVITY_TODAY}", "policy_denied", "dataset:telemetry/page_events_dedup.client_id"),
        # No table on the left declares `edge_colo`: either may hold it as an uncontracted column.
        (f"SELECT a.path FROM {EVENTS} e CROSS JOIN request_activity_daily a JOIN request_activity_daily b "
         f"USING(edge_colo) WHERE {ACTIVITY_TODAY}", "uncontracted_column", "obs_telemetry.page_events_dedup.edge_colo"),
        # A one-table side always supplies the key, so `a` is charged `client_id` outside its contract.
        (f"SELECT a.path FROM request_activity_daily a JOIN ({EVENTS} e CROSS JOIN request_activity_daily b) "
         f"USING(client_id) WHERE {ACTIVITY_TODAY}", "uncontracted_column", "obs_curated.request_activity_daily.client_id"),
    ],
)
def test_using_key_stays_conservative_when_restricted_or_undeclared(cfg, sql, error_class, denied):
    exc = rejected(cfg, sql)
    assert (exc.error_class, exc.denied_resource) == (error_class, denied)


def test_using_key_on_a_schema_less_side_table_is_not_trusted_alone():
    """Only a contract that declares the key rules a contracted table out; a schema-less table alone does not."""
    contracted = TableSpec("ds.c", "p-roject", "ds", "c", columns=(ColumnSpec("k", personal_data="none"), ColumnSpec("v", personal_data="none")))
    other = TableSpec("ds.o", "p-roject", "ds", "o", columns=(ColumnSpec("v", personal_data="none"),))
    loose = TableSpec("ds.s", "p-roject", "ds", "s")
    config = GatewayConfig("t", "p-roject", "p-roject", "EU", "ds", allowed_datasets=(("p-roject", "ds"),),
                           tables=(contracted, other, loose))
    pe = PolicyEngine(config)

    def check(sql):
        check_ast_and_policies(analyze_sql_ast(sql, "p-roject", "ds"), config, pe, ANALYTICS)

    check("SELECT k FROM o CROSS JOIN c JOIN c AS c2 USING (k)")   # `c` declares k
    with pytest.raises(QueryRejected) as exc_info:  # only schema-less `s` might hold k besides contracted `o`
        check("SELECT o.v FROM o CROSS JOIN s JOIN c USING (k)")
    assert exc_info.value.error_class == "uncontracted_column" and exc_info.value.denied_resource == "ds.o.k"


# --- PIVOT / UNPIVOT -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT x, field FROM {EVENTS} UNPIVOT(x FOR field IN (page_path, page_title))",
        f"SELECT u.x, u.field FROM {EVENTS} UNPIVOT(x FOR field IN (page_path AS 'p', page_title AS 't')) AS u",
        f"SELECT x_a FROM {EVENTS} PIVOT(COUNT(page_path) AS x FOR page_title IN ('a'))",
        f"SELECT x FROM (SELECT page_path, page_title FROM {EVENTS}) UNPIVOT(x FOR f IN (page_path, page_title)) u",
    ],
)
def test_pivot_and_unpivot_outputs_are_not_input_columns(cfg, sql):
    guard(cfg, sql)


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT x, field FROM {EVENTS} UNPIVOT(x FOR field IN (page_path, client_id))",  # restricted input
        f"SELECT x, client_id FROM {EVENTS} UNPIVOT(x FOR field IN (page_path, page_title))",  # restricted pass-through
        f"SELECT client_id FROM {EVENTS} UNPIVOT(client_id FOR field IN (page_path, page_title))",  # output named like one
        f"SELECT x_a FROM {EVENTS} PIVOT(COUNT(client_id) AS x FOR page_title IN ('a'))",
        # UNPIVOT consumes its inputs, so `client_id` resolves to the joined table, not to the derived table.
        f"SELECT client_id FROM (SELECT 'a' AS client_id, 'b' AS q) UNPIVOT(x FOR f IN (client_id, q)) u, {EVENTS} e",
    ],
)
def test_pivot_and_unpivot_restricted_columns_are_denied(cfg, sql):
    exc = rejected(cfg, sql)
    assert exc.error_class == "policy_denied"
    assert exc.denied_resource == "dataset:telemetry/page_events_dedup.client_id"


def test_pivot_and_unpivot_input_columns_stay_contract_checked(cfg):
    exc = rejected(cfg, f"SELECT x FROM {EVENTS} UNPIVOT(x FOR field IN (page_path, bogus))")
    assert (exc.error_class, exc.denied_resource) == ("uncontracted_column", "obs_telemetry.page_events_dedup.bogus")
    # An input is a stored column even when an output shares its name.
    exc = rejected(cfg, f"SELECT f FROM {EVENTS} UNPIVOT(bogus FOR f IN (page_path, bogus))")
    assert (exc.error_class, exc.denied_resource) == ("uncontracted_column", "obs_telemetry.page_events_dedup.bogus")
    # `x` is not an output of this PIVOT (`x_a` is), so it is read as a column.
    exc = rejected(cfg, f"SELECT x FROM {EVENTS} PIVOT(COUNT(page_path) AS x FOR page_title IN ('a'))")
    assert (exc.error_class, exc.denied_resource) == ("uncontracted_column", "obs_telemetry.page_events_dedup.x")
    exc = rejected(cfg, f"SELECT TO_JSON_STRING(u) FROM {EVENTS} UNPIVOT(x FOR f IN (page_path, page_title)) u")
    assert exc.error_class == "select_star_restricted"


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT x FROM ({EVENTS} e JOIN {EVENTS} f ON TRUE) UNPIVOT(x FOR g IN (page_path, page_title))",
        f"SELECT x FROM {EVENTS} UNPIVOT(x FOR g IN (page_path, (SELECT 'a')))",
    ],
)
def test_pivot_and_unpivot_constructs_the_guard_cannot_resolve_fail_closed(cfg, sql):
    assert rejected(cfg, sql).error_class == "unsupported_construct"


def test_count_star_is_not_a_projection_star(cfg):
    facts = guard(cfg, f"SELECT COUNT(*) FROM {EVENTS}")
    assert facts.has_select_star is False
    assert facts.star_tables == ()


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT * FROM request_activity_daily WHERE {RECENT}",
        f"SELECT t.* FROM request_activity_daily t WHERE t.{RECENT}",
    ],
)
def test_select_star_on_contracted_table_lists_permitted_columns(cfg, sql):
    exc = rejected(cfg, sql)
    assert exc.error_class == "uncontracted_column"
    assert exc.policy_rule == "contract.uncontracted_column"
    assert exc.denied_resource == "dataset:observatory/request_activity_daily.*"
    assert f"[{REQUEST_COLUMNS}]" in str(exc)


def test_select_star_over_a_validated_derived_table_is_allowed(cfg):
    facts = guard(cfg, f"SELECT * FROM (SELECT path FROM request_activity_daily WHERE {RECENT})")
    key = ("acme-observatory", "obs_curated", "request_activity_daily")
    assert facts.star_tables == ()
    assert facts.table_columns == {key: ("path", "observation_date")}
    assert [read.filtered_columns for read in facts.table_reads] == [("observation_date",)]


def test_uncontracted_column_is_rejected(cfg):
    exc = rejected(cfg, "SELECT edge_colo FROM request_activity_daily WHERE observation_date >= '2026-12-01'")
    assert exc.error_class == "uncontracted_column"
    assert exc.policy_rule == "contract.uncontracted_column"
    assert exc.denied_resource == "obs_curated.request_activity_daily.edge_colo"
    assert f"[{REQUEST_COLUMNS}]" in str(exc)
    assert "report_feedback(kind='data_gap'" in str(exc)


def test_unqualified_column_across_two_real_tables_is_rejected(cfg):
    exc = rejected(
        cfg,
        "SELECT page_path FROM granted_page_views_daily g JOIN gsc_site_impressions_daily s ON g.observation_date = s.data_date",
    )
    assert exc.error_class == "unqualified_column"
    assert "Qualify column names with table aliases" in str(exc)


def test_select_aliases_in_group_by_and_order_by_are_allowed(cfg):
    guard(
        cfg,
        "SELECT g.page_path AS p, SUM(s.clicks) AS c FROM granted_page_views_daily g "
        "JOIN gsc_site_impressions_daily s ON g.observation_date = s.data_date GROUP BY p ORDER BY c DESC",
    )
    guard(
        cfg,
        "SELECT provider_category AS cat, SUM(request_count) AS total FROM request_activity_daily "
        f"WHERE {RECENT} GROUP BY cat ORDER BY total DESC",
    )


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT (SELECT client_id) FROM {EVENTS}",  # correlated unqualified reference
        f"SELECT page_path FROM {EVENTS} ORDER BY client_id",
        f"SELECT 'x' AS client_id FROM {EVENTS} ORDER BY client_id",  # alias named like a restricted column
        f"SELECT d.c FROM (SELECT client_id AS c FROM {EVENTS}) d",
        f"SELECT T.client_id FROM {EVENTS} t",  # aliases are case-insensitive
        f"SELECT `t.client_id` FROM {EVENTS} t",
    ],
)
def test_restricted_column_reached_indirectly_is_denied(cfg, sql):
    exc = rejected(cfg, sql)
    assert exc.error_class == "policy_denied"
    assert exc.denied_resource == "dataset:telemetry/page_events_dedup.client_id"


def _curated_cfg(outer: str, *columns: ColumnSpec) -> GatewayConfig:
    """Contracted `curated.<outer>` next to the schema-less `curated.events`, personal data forbidden."""

    def table(name: str, cols: tuple[ColumnSpec, ...] = ()) -> TableSpec:
        return TableSpec(dataset_id=f"curated.{name}", project="acme-dwh", dataset="curated", table=name, columns=cols)

    return GatewayConfig(
        server_name="test",
        billing_project="acme-dwh",
        data_project="acme-dwh",
        location="EU",
        default_dataset="curated",
        allowed_datasets=(("acme-dwh", "curated"),),
        tables=(table(outer, columns), table("events")),
        policies=(PolicyRule(rule_id="yaml.block_personal_data", effect="forbid", resource_kind="column", personal_data_ne_none=True),),
    )


def test_correlated_names_through_schema_less_tables_are_checked():
    """A name a schema-less inner table cannot be shown to hold may resolve to the outer table."""
    cfg = _curated_cfg("customers", ColumnSpec("customer_id", personal_data="none"), ColumnSpec("email", personal_data="direct"))
    exc = rejected(cfg, "SELECT (SELECT email FROM events LIMIT 1) FROM customers")
    assert (exc.error_class, exc.denied_resource) == ("policy_denied", "curated.customers.email")

    exc = rejected(cfg, "SELECT (SELECT TO_JSON_STRING(c) FROM events LIMIT 1) FROM customers c")
    assert (exc.error_class, exc.denied_resource) == ("select_star_restricted", "curated.customers.*")

    guard(cfg, "SELECT c.customer_id, (SELECT COUNT(*) FROM events) AS n FROM customers c")


def test_correlated_names_through_schema_less_tables_must_be_in_the_outer_contract():
    cfg = _curated_cfg("outer_tbl", ColumnSpec("id", personal_data="none"))
    exc = rejected(cfg, "SELECT (SELECT extra FROM events LIMIT 1) FROM outer_tbl")
    assert (exc.error_class, exc.policy_rule, exc.denied_resource) == (
        "uncontracted_column",
        "contract.uncontracted_column",
        "curated.outer_tbl.extra",
    )

    guard(cfg, "SELECT (SELECT id FROM events LIMIT 1) FROM outer_tbl")
    guard(cfg, "SELECT (SELECT COUNT(*) FROM events) FROM outer_tbl")
    guard(cfg, "SELECT (SELECT e.extra FROM events e LIMIT 1) FROM outer_tbl")  # qualified: provably the inner table's
    guard(cfg, "SELECT id AS extra FROM outer_tbl ORDER BY extra")  # a SELECT alias, not a column


# --- Partition filters -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "where",
    [
        "observation_date >= DATE_SUB(CURRENT_DATE(), INTERVAL 30 DAY)",
        "observation_date BETWEEN '2026-11-01' AND '2026-11-30'",
        "DATE(observation_date) = DATE '2026-11-01'",
        "observation_date IN (DATE '2026-11-01')",
        "DATE '2026-11-01' <= observation_date AND (path = '/' OR TRUE)",
        "observation_date >= DATE_TRUNC(DATE_SUB(CURRENT_DATE('UTC'), INTERVAL 1 MONTH), MONTH)",
        "observation_date = LAST_DAY(DATE '2026-11-01')",
        "observation_date >= PARSE_DATE('%Y%m%d', '20261101')",
        "observation_date >= SAFE_CAST('2026-11-01' AS DATE)",
        "observation_date >= CURRENT_DATE() - 7",
    ],
)
def test_partition_filter_accepted(cfg, where):
    facts = guard(cfg, f"SELECT path, request_count FROM request_activity_daily WHERE {where}")
    assert facts.has_date_filter is True


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT path FROM request_activity_daily WHERE provider_category >= 'a'",
        "SELECT path FROM request_activity_daily WHERE observation_date >= '2026-11-01' OR TRUE",
        "SELECT path FROM request_activity_daily WHERE NOT (observation_date < '2026-11-01')",
        f"SELECT path FROM request_activity_daily WHERE path IN (SELECT path FROM request_activity_daily WHERE {RECENT})",
        "SELECT path FROM request_activity_daily WHERE observation_date >= observation_date",
        "SELECT path FROM request_activity_daily",
        f"SELECT path FROM (SELECT path, observation_date FROM request_activity_daily) WHERE {RECENT}",
        f"SELECT a.path FROM request_activity_daily a, request_activity_daily b WHERE a.{RECENT}",
        # Data-dependent, volatile or parameterized bounds are not constants.
        "SELECT path FROM request_activity_daily WHERE observation_date >= (SELECT MAX(observation_date) FROM request_activity_daily)",
        "SELECT path FROM request_activity_daily WHERE observation_date >= "
        f"(SELECT DATE_SUB(CURRENT_DATE(), INTERVAL COUNT(*) DAY) FROM {EVENTS})",
        "SELECT path FROM request_activity_daily WHERE observation_date IN (SELECT DATE '2026-11-01')",
        "SELECT path FROM request_activity_daily WHERE observation_date >= DATE_ADD(CURRENT_DATE(), INTERVAL CAST(RAND()*10 AS INT64) DAY)",
        "SELECT path FROM request_activity_daily WHERE observation_date >= DATE_ADD(DATE '2026-11-01', INTERVAL LENGTH(GENERATE_UUID()) DAY)",
        "SELECT path FROM request_activity_daily WHERE observation_date = ERROR('x')",
        # A PIVOT/UNPIVOT output that shares the partition column's name does not bound the partition.
        f"SELECT path FROM request_activity_daily UNPIVOT(observation_date FOR f IN (path, status)) WHERE {RECENT}",
    ],
)
def test_partition_filter_missing(cfg, sql):
    assert rejected(cfg, sql).error_class == "missing_partition_filter"


@pytest.mark.parametrize("sql", [
    "SELECT path FROM request_activity_daily WHERE observation_date >= @start_date",
    "SELECT path FROM request_activity_daily WHERE observation_date >= @ start_date",
    "SELECT path FROM request_activity_daily WHERE path IN UNNEST(@paths) AND observation_date >= '2026-11-01'",
    "SELECT path FROM request_activity_daily WHERE observation_date >= ?",
])
def test_run_query_refuses_query_parameters(cfg, sql):
    # A run_query call cannot bind a parameter; only run_metric's compiled queries carry any (`allow_parameters`).
    error = rejected(cfg, sql)
    assert error.error_class == "unsupported_construct" and "Query parameters" in str(error)
    if "?" not in sql:
        with pytest.raises(QueryRejected, match="Query parameters"):
            check_sql_text(sql)
    analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset, allow_parameters=True)  # the compiled metric path


# --- Partition span (`limits.max_partition_span_days`) ------------------------------------------

TODAY = datetime.datetime.now(datetime.UTC).date()


def _span_cfg(cfg: GatewayConfig, days: int = 30, require_filter_on: tuple[str, ...] = ()) -> GatewayConfig:
    tables = tuple(dataclasses.replace(t, require_partition_filter=True) if t.table in require_filter_on else t for t in cfg.tables)
    return dataclasses.replace(cfg, tables=tables, limits=dataclasses.replace(cfg.limits, max_partition_span_days=days))


@pytest.mark.parametrize(
    "where",
    [
        "observation_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 29 DAY) AND CURRENT_DATE()",
        "observation_date >= CURRENT_DATE() - 29 AND observation_date <= CURRENT_DATE()",
        "observation_date >= CURRENT_DATE('UTC') - INTERVAL 4 WEEK AND observation_date <= CURRENT_DATE('UTC')",
        "observation_date BETWEEN DATE '2026-11-01' AND DATE '2026-11-30'",
        "observation_date >= DATE '2026-11-01' AND observation_date < DATE '2026-11-20'",
        "DATE '2026-11-20' > observation_date AND DATE '2026-11-01' <= observation_date",
        "observation_date = DATE '2026-12-01'",
        "observation_date IN (DATE '2026-11-01', '2026-11-15')",
        f"observation_date >= DATE '{TODAY - datetime.timedelta(days=10)}' AND observation_date <= CURRENT_DATE()",
        f"observation_date >= '{TODAY - datetime.timedelta(days=29)}' AND observation_date < CURRENT_DATE() + 1",
        "observation_date BETWEEN DATE '2999-01-01' AND DATE '2999-01-30'",  # future partitions, bounded on both sides
        "observation_date >= DATE '2026-12-10' AND observation_date <= DATE '2026-12-01'",  # an empty range reads nothing
        # An unevaluable predicate can only narrow a range other predicates already bound.
        "observation_date >= PARSE_DATE('%Y%m%d', '20261101') AND observation_date BETWEEN CURRENT_DATE() - 7 AND CURRENT_DATE()",
    ],
)
def test_partition_span_within_limit_is_accepted(cfg, where):
    guard(_span_cfg(cfg), f"SELECT path FROM request_activity_daily WHERE {where}")


@pytest.mark.parametrize(
    "where, days",
    [
        ("observation_date >= DATE '2026-12-01' AND observation_date < DATE '2026-12-02'", 1),  # `<` excludes 12-02
        ("observation_date >= DATE '2026-12-01' AND observation_date <= DATE '2026-12-02'", 2),
        ("observation_date BETWEEN DATE '2026-12-01' AND DATE '2026-12-07'", 7),
        ("observation_date = DATE '2026-12-01'", 1),
        ("observation_date IN (DATE '2026-12-01', DATE '2026-12-03')", 3),
        ("DATE '2026-12-08' > observation_date AND DATE '2026-12-01' <= observation_date", 7),
        ("observation_date >= DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND observation_date <= CURRENT_DATE()", 7),
        ("observation_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE()", 7),
        # The column may be a TIMESTAMP, so a strict lower bound still counts its own date.
        ("observation_date > DATE '2026-12-01' AND observation_date <= DATE '2026-12-07'", 7),
    ],
)
def test_partition_span_counts_inclusive_partition_dates(cfg, where, days):
    sql = f"SELECT path FROM request_activity_daily WHERE {where}"
    guard(_span_cfg(cfg, days=days), sql)
    if days > 1:
        exc = rejected(_span_cfg(cfg, days=days - 1), sql)
        assert exc.error_class == "partition_span_exceeded"
        assert f"this filter covers {days} partition days" in str(exc), str(exc)


@pytest.mark.parametrize(
    "where",
    [
        "observation_date >= CURRENT_DATE()",
        "observation_date >= DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)",
        "observation_date > DATE '2999-01-01'",  # a table can hold future-dated partitions (bookings, forecasts)
    ],
)
def test_partition_span_requires_an_explicit_upper_bound(cfg, where):
    exc = rejected(_span_cfg(cfg, days=7), f"SELECT path FROM request_activity_daily WHERE {where}")
    assert exc.error_class == "partition_span_exceeded"
    assert "this filter has no upper bound refdesk can evaluate" in str(exc), str(exc)


@pytest.mark.parametrize("days", [1, 7, 30])
def test_partition_span_rejections_suggest_a_filter_that_passes(cfg, days):
    span_cfg = _span_cfg(cfg, days=days)
    for sql, error_class in (
        ("SELECT path FROM request_activity_daily WHERE observation_date >= CURRENT_DATE()", "partition_span_exceeded"),
        ("SELECT path FROM request_activity_daily", "missing_partition_filter"),
    ):
        exc = rejected(span_cfg, sql)
        assert exc.error_class == error_class
        (example,) = re.findall(r"e\.g\. `([^`]+)`", str(exc))
        assert example == f"observation_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL {days - 1} DAY) AND CURRENT_DATE()"
        guard(span_cfg, f"SELECT path FROM request_activity_daily WHERE {example}")


@pytest.mark.parametrize(
    "where, found",
    [
        ("observation_date >= DATE '2000-01-01'", "has no upper bound"),
        ("observation_date >= DATE '2999-01-01'", "has no upper bound"),  # future-dated partitions run arbitrarily far
        ("observation_date BETWEEN DATE '2026-11-01' AND DATE '2026-12-01'", "covers 31 partition days"),
        ("observation_date BETWEEN DATE '2026-01-01' AND DATE '2026-11-30'", "covers 334 partition days"),
        ("observation_date IN (DATE '2026-01-01', DATE '2026-11-15')", "covers 319 partition days"),
        ("observation_date >= DATE '2026-11-01' AND observation_date <= DATE '2099-01-01'", "covers 26,360 partition days"),
        ("observation_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 30 DAY) AND CURRENT_DATE()", "covers 31 partition days"),
        ("observation_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 400 DAY) AND CURRENT_DATE()", "covers 401 partition days"),
        # On a DATETIME a calendar unit takes the length that widens the range: the longest month or year.
        ("observation_date BETWEEN CURRENT_DATETIME() - INTERVAL 1 MONTH AND CURRENT_DATE()", "covers 32 partition days"),
        ("observation_date BETWEEN CURRENT_DATETIME() - INTERVAL 1 YEAR AND CURRENT_DATE()", "covers 367 partition days"),
        ("observation_date BETWEEN CURRENT_DATE() AND CURRENT_DATETIME() + INTERVAL 1 MONTH", "covers 32 partition days"),
        # On a lower bound it takes its shortest length: 1500 months may be only 42,000 days.
        ("observation_date BETWEEN DATETIME '1900-01-01 00:00:00' + INTERVAL 1500 MONTH AND DATE '2026-12-01'", r"covers 4,\d{3} partition days"),
        # On one exact DATE it is calendar arithmetic: 1900-01-01 + 1500 months is 2025-01-01.
        ("observation_date BETWEEN DATE_ADD(DATE '1900-01-01', INTERVAL 1500 MONTH) AND DATE '2026-12-01'", "covers 700 partition days"),
        ("observation_date BETWEEN DATE_SUB(DATE '2026-12-01', INTERVAL 99999 YEAR) AND DATE '2026-12-01'", "has no lower bound"),
        ("observation_date <= DATE '2026-12-01'", "has no lower bound"),
        ("observation_date <= CURRENT_DATE()", "has no lower bound"),
        ("observation_date >= PARSE_DATE('%Y%m%d', '20261101') AND observation_date <= CURRENT_DATE()", "has no lower bound"),
        ("observation_date >= DATE_TRUNC(CURRENT_DATE(), MONTH) AND observation_date <= CURRENT_DATE()", "has no lower bound"),
        ("observation_date >= DATE_SUB(CURRENT_DATE('Europe/Amsterdam'), INTERVAL 3 DAY) AND observation_date <= CURRENT_DATE()", "has no lower bound"),
        ("observation_date >= DATE_SUB(CURRENT_DATE(), INTERVAL 99999999999 DAY) AND observation_date <= CURRENT_DATE()", "has no lower bound"),
        # FORMAT can reorder the parts of an ISO-looking string, so it is not evaluated.
        ("observation_date >= CAST('2026-11-01' AS DATE FORMAT 'YYYY-DD-MM') AND observation_date <= DATE '2026-11-20'", "has no lower bound"),
        ("observation_date >= DATE '2026-12-01' AND observation_date <= DATE_TRUNC(CURRENT_DATE(), MONTH)", "has no upper bound"),
        ("observation_date >= DATE '2026-12-01' AND observation_date < CURRENT_DATE() + 99999999999", "has no upper bound"),
        ("observation_date >= PARSE_DATE('%Y%m%d', '20261101')", "has no lower or upper bound"),
    ],
)
def test_partition_span_over_limit_or_unprovable_fails_closed(cfg, where, found):
    exc = rejected(_span_cfg(cfg), f"SELECT path FROM request_activity_daily WHERE {where}")
    assert exc.error_class == "partition_span_exceeded"
    assert re.search(f"this filter {found}", str(exc)), str(exc)
    assert "at most 30 days of partition column `observation_date`" in str(exc)
    assert "`observation_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 29 DAY) AND CURRENT_DATE()`" in str(exc)


@pytest.mark.parametrize(
    "sql, found",
    [
        ("SELECT path FROM request_activity_daily WHERE observation_date BETWEEN CURRENT_DATE() - 7 AND CURRENT_DATE() "
         "UNION ALL SELECT path FROM request_activity_daily WHERE observation_date BETWEEN CURRENT_DATE() - 400 AND CURRENT_DATE()",
         "covers 401 partition days"),
        ("SELECT a.path FROM request_activity_daily a JOIN request_activity_daily b ON a.path = b.path "
         "WHERE a.observation_date BETWEEN CURRENT_DATE() - 7 AND CURRENT_DATE() AND b.observation_date <= CURRENT_DATE()",
         "has no lower bound"),
        ("SELECT path FROM request_activity_daily WHERE observation_date BETWEEN CURRENT_DATE() - 7 AND CURRENT_DATE() AND path IN "
         "(SELECT path FROM request_activity_daily WHERE observation_date BETWEEN DATE '2000-01-01' AND DATE '2000-12-31')",
         "covers 366 partition days"),
        ("SELECT path FROM request_activity_daily WHERE observation_date BETWEEN CURRENT_DATE() - 7 AND CURRENT_DATE() AND path IN "
         "(SELECT path FROM request_activity_daily WHERE observation_date >= CURRENT_DATE() - 7)",
         "has no upper bound"),
    ],
)
def test_partition_span_applies_to_every_select_that_reads_the_table(cfg, sql, found):
    exc = rejected(_span_cfg(cfg), sql)
    assert exc.error_class == "partition_span_exceeded"
    assert f"this filter {found}" in str(exc), str(exc)


def test_partition_span_on_timestamp_partitions_counts_partition_dates(cfg):
    ts = _span_cfg(cfg, days=2, require_filter_on=("page_events_dedup",))
    sql = f"SELECT page_path FROM {EVENTS} WHERE "
    guard(ts, sql + "event_time BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 24 HOUR) AND CURRENT_TIMESTAMP()")
    guard(ts, sql + "event_time BETWEEN TIMESTAMP '2026-12-01 23:00:00' AND TIMESTAMP '2026-12-02 01:00:00'")
    guard(ts, sql + "event_time >= TIMESTAMP '2026-12-01 00:00:00' AND event_time < TIMESTAMP '2026-12-03 00:00:00'")
    guard(ts, sql + "DATE(event_time, 'UTC') BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY) AND CURRENT_DATE()")
    for where, found in (
        ("event_time BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 48 HOUR) AND CURRENT_TIMESTAMP()", "covers 3 partition days"),
        ("event_time BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 3 DAY) AND CURRENT_TIMESTAMP()", "covers 4 partition days"),
        ("event_time BETWEEN TIMESTAMP '2026-12-01 00:00:00' AND TIMESTAMP '2026-12-04 00:00:00'", "covers 4 partition days"),
        # A strict upper bound one second past midnight still reads that date's partition.
        ("event_time >= TIMESTAMP '2026-12-01 00:00:00' AND event_time < TIMESTAMP '2026-12-03 00:00:01'", "covers 3 partition days"),
        ("event_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)", "has no upper bound"),
        # A time zone can move the partition date, so a zoned bound proves nothing.
        ("DATE(event_time, 'Pacific/Kiritimati') >= DATE '2026-12-01' AND event_time <= TIMESTAMP '2026-12-02 00:00:00'",
         "has no lower bound"),
    ):
        exc = rejected(ts, sql + where)
        assert exc.error_class == "partition_span_exceeded", where
        assert f"this filter {found}" in str(exc), (where, str(exc))

    # Offsets are converted to UTC partition dates: 01:00+05:00 on 12-02 is 20:00 UTC on 12-01.
    one_day = _span_cfg(cfg, days=1, require_filter_on=("page_events_dedup",))
    exc = rejected(one_day, sql + "event_time >= TIMESTAMP '2026-12-02 01:00:00+05:00' AND event_time < TIMESTAMP '2026-12-03 00:00:00'")
    assert "covers 2 partition days" in str(exc)


def test_partition_span_evaluates_utc_date_and_timestamp_constructors(cfg):
    one_day = _span_cfg(cfg, days=1, require_filter_on=("page_events_dedup",))
    sql = f"SELECT page_path FROM {EVENTS} WHERE "
    for where in (
        "event_time = TIMESTAMP('2026-12-01T00:00:00Z')",
        "event_time = TIMESTAMP('2026-12-01 12:00:00+00:00')",
        "event_time = TIMESTAMP('2026-12-01 12:00:00')",
        "event_time = TIMESTAMP('2026-12-01 12:00:00', 'UTC')",
        "event_time >= TIMESTAMP('2026-12-01T00:00:00Z') AND event_time < TIMESTAMP('2026-12-02T00:00:00Z')",
    ):
        guard(one_day, sql + where)
    week = "SELECT path FROM request_activity_daily WHERE observation_date BETWEEN DATE('2026-12-01') AND DATE('2026-12-07')"
    guard(_span_cfg(cfg, days=7), week)
    assert "this filter covers 7 partition days" in str(rejected(_span_cfg(cfg, days=6), week))

    # A non-UTC offset or zone can move the date BigQuery derives from the string, so it bounds nothing.
    for where in (
        "event_time = TIMESTAMP('2026-12-01T00:00:00+05:00')",
        "event_time = TIMESTAMP('2026-12-01 00:00:00', 'America/New_York')",
        "event_time = TIMESTAMP('not a timestamp')",
    ):
        assert "this filter has no lower or upper bound" in str(rejected(one_day, sql + where)), where
    zoned = "SELECT path FROM request_activity_daily WHERE observation_date = DATE('2026-12-01T01:00:00+05:00')"
    assert "this filter has no lower or upper bound" in str(rejected(_span_cfg(cfg, days=1), zoned))


def test_partition_span_is_unchecked_when_unset_or_without_a_required_partition_filter(cfg):
    assert cfg.limits.max_partition_span_days is None
    for where in ("observation_date >= DATE '2000-01-01'", "observation_date <= DATE '2026-12-01'"):
        guard(cfg, f"SELECT path FROM request_activity_daily WHERE {where}")
    # Only tables that require a partition filter are span-checked, and a missing filter keeps its own error.
    guard(_span_cfg(cfg), "SELECT page_path FROM granted_page_views_daily WHERE observation_date >= DATE '2000-01-01'")
    assert rejected(_span_cfg(cfg), "SELECT path FROM request_activity_daily").error_class == "missing_partition_filter"


# --- Calendar arithmetic on one exact DATE -------------------------------------------------------


@pytest.mark.parametrize(
    "where, days",
    [
        # Month ends clamp to the target month's last day, in both directions, leap years included.
        ("observation_date BETWEEN DATE '2024-02-01' AND DATE '2024-03-31' - INTERVAL 1 MONTH", 29),
        ("observation_date BETWEEN DATE '2024-02-01' AND DATE_SUB(DATE '2024-03-31', INTERVAL 1 MONTH)", 29),
        ("observation_date BETWEEN DATE '2024-02-01' AND DATE_ADD(DATE '2024-03-31', INTERVAL -1 MONTH)", 29),
        ("observation_date BETWEEN DATE_SUB(DATE '2024-03-31', INTERVAL 1 MONTH) AND DATE '2024-03-31'", 32),
        ("observation_date BETWEEN DATE '2023-02-01' AND DATE_SUB(DATE '2024-02-29', INTERVAL 1 YEAR)", 28),
        ("observation_date BETWEEN DATE '2023-02-01' AND DATE_ADD(DATE '2023-01-31', INTERVAL 1 MONTH)", 28),
        ("observation_date BETWEEN DATE '2023-02-01' AND DATE '2023-01-31' + INTERVAL 1 MONTH", 28),
        ("observation_date BETWEEN DATE_ADD(DATE '2024-01-31', INTERVAL 1 MONTH) AND DATE '2024-03-01'", 2),
        ("observation_date BETWEEN DATE '2025-02-01' AND DATE_ADD(DATE '2024-02-29', INTERVAL 1 YEAR)", 28),
        ("observation_date BETWEEN DATE '2024-02-01' AND DATE_SUB(DATE '2024-05-31', INTERVAL 1 QUARTER)", 29),
        # DATE_SUB and `DATE - n` keep a DATE, so the steps chain exactly.
        ("observation_date BETWEEN DATE '2024-01-01' AND DATE_SUB(DATE_SUB(DATE '2024-03-31', INTERVAL 1 MONTH), INTERVAL 1 MONTH)", 29),
        ("observation_date BETWEEN DATE '2024-02-01' AND DATE '2024-04-01' - 1 - INTERVAL 1 MONTH", 29),
    ],
)
def test_calendar_units_on_one_exact_date_use_bigquery_calendar_arithmetic(cfg, where, days):
    sql = f"SELECT path FROM request_activity_daily WHERE {where}"
    guard(_span_cfg(cfg, days=days), sql)
    if days > 1:
        exc = rejected(_span_cfg(cfg, days=days - 1), sql)
        assert f"this filter covers {days} partition days" in str(exc), str(exc)


@pytest.mark.parametrize(
    "where, found",
    [
        # A DATETIME operand keeps the extremes: the upper bound moves back only the shortest month, to 2024-03-03.
        ("observation_date BETWEEN DATE '2024-02-01' AND DATETIME '2024-03-31 00:00:00' - INTERVAL 1 MONTH", "covers 32 partition days"),
        # `DATE - INTERVAL` is a DATETIME in BigQuery, so a further calendar step keeps the extremes too.
        ("observation_date BETWEEN DATE '2024-02-01' AND (DATE '2024-03-31' - INTERVAL 1 DAY) - INTERVAL 1 MONTH", "covers 31 partition days"),
        # A DATE known only as a range (here 2024-03-30 .. 2024-04-02) keeps the extremes: 2024-04-02 - 28 days.
        ("observation_date BETWEEN DATE '2024-01-01' AND "
         "DATE_SUB(CAST(TIMESTAMP '2024-04-30 00:00:00' - INTERVAL 1 MONTH AS DATE), INTERVAL 1 MONTH)", "covers 65 partition days"),
    ],
)
def test_calendar_units_keep_their_extremes_off_an_exact_date(cfg, where, found):
    exc = rejected(_span_cfg(cfg, days=7), f"SELECT path FROM request_activity_daily WHERE {where}")
    assert f"this filter {found}" in str(exc), str(exc)


def test_calendar_units_keep_their_extremes_on_timestamps(cfg):
    ts = _span_cfg(cfg, days=7, require_filter_on=("page_events_dedup",))
    where = "event_time BETWEEN TIMESTAMP '2024-02-01 00:00:00' AND TIMESTAMP '2024-03-31 00:00:00' - INTERVAL 1 MONTH"
    assert "this filter covers 32 partition days" in str(rejected(ts, f"SELECT page_path FROM {EVENTS} WHERE {where}"))


# --- Year-over-year on max_partition_span_days: 90 ----------------------------------------------

MARKETING = ["group:default/marketing"]
NOW = datetime.datetime(2026, 12, 17, 3, 0, tzinfo=datetime.UTC)  # still 2026-12-16 in Los Angeles
CURRENT_90 = "order_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 89 DAY) AND CURRENT_DATE()"
PRIOR_YEAR = "DATE_SUB(CURRENT_DATE(), INTERVAL 1 YEAR)"


@pytest.fixture(scope="module")
def acme() -> GatewayConfig:
    return load_gateway_config(ACME_CONFIG)


def _yoy(prior_where: str) -> str:
    return (
        f"WITH current_period AS (SELECT SUM(orders) AS orders FROM orders_daily WHERE {CURRENT_90}), "
        f"prior_period AS (SELECT SUM(orders) AS orders FROM orders_daily WHERE {prior_where}) "
        "SELECT c.orders, p.orders AS prior_orders FROM current_period c CROSS JOIN prior_period p"
    )


def _guard_at(cfg: GatewayConfig, sql: str, now: datetime.datetime, groups=MARKETING) -> None:
    check_sql_text(sql)
    check_ast_and_policies(analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset), cfg, PolicyEngine(cfg), groups, now_utc=now)


def test_ninety_day_year_over_year_ctes_pass(acme):
    # Year first, then 89 days: exactly 90 partition dates on every date (refdesk used to count 91 and reject it).
    guard(acme, _yoy(f"order_date BETWEEN DATE_SUB({PRIOR_YEAR}, INTERVAL 89 DAY) AND {PRIOR_YEAR}"), MARKETING)
    # 89 days first, then a year: 90 dates unless the prior-year window gains a 29 February.
    _guard_at(acme, _yoy(f"order_date BETWEEN DATE_SUB(DATE_SUB(CURRENT_DATE(), INTERVAL 89 DAY), INTERVAL 1 YEAR) AND {PRIOR_YEAR}"), NOW)
    _guard_at(acme, _yoy("order_date BETWEEN CURRENT_DATE() - 89 - INTERVAL 1 YEAR AND CURRENT_DATE() - INTERVAL 1 YEAR"), NOW)


def test_year_over_year_windows_are_counted_exactly(acme):
    exc = rejected(acme, _yoy(f"order_date BETWEEN DATE_SUB({PRIOR_YEAR}, INTERVAL 90 DAY) AND {PRIOR_YEAR}"), MARKETING)
    assert exc.error_class == "partition_span_exceeded"
    assert "this filter covers 91 partition days" in str(exc)
    # On 2025-03-15 the prior-year window of the 89-days-first form, 2023-12-16 .. 2024-03-15, holds 29 February: 91 dates.
    leap = _yoy(f"order_date BETWEEN DATE_SUB(DATE_SUB(CURRENT_DATE(), INTERVAL 89 DAY), INTERVAL 1 YEAR) AND {PRIOR_YEAR}")
    with pytest.raises(QueryRejected, match="this filter covers 91 partition days"):
        _guard_at(acme, leap, datetime.datetime(2025, 3, 15, 12, 0, tzinfo=datetime.UTC))
    _guard_at(acme, _yoy(f"order_date BETWEEN DATE_SUB({PRIOR_YEAR}, INTERVAL 89 DAY) AND {PRIOR_YEAR}"),
              datetime.datetime(2025, 3, 15, 12, 0, tzinfo=datetime.UTC))


def test_partition_span_rejection_points_multi_period_reads_at_ctes(acme):
    exc = rejected(acme, f"SELECT SUM(orders) FROM orders_daily WHERE order_date BETWEEN DATE_SUB({PRIOR_YEAR}, INTERVAL 89 DAY) "
                         "AND CURRENT_DATE()", MARKETING)
    assert exc.error_class == "partition_span_exceeded"
    assert str(exc).endswith(
        " For year-over-year or multi-period comparisons, read each period in its own CTE with its own bounded partition filter."
    )


def test_year_over_year_as_an_or_of_periods_stays_rejected(acme):
    prior = f"order_date BETWEEN DATE_SUB({PRIOR_YEAR}, INTERVAL 89 DAY) AND {PRIOR_YEAR}"
    exc = rejected(acme, f"SELECT SUM(orders) FROM orders_daily WHERE {CURRENT_90} OR {prior}", MARKETING)
    assert exc.error_class == "missing_partition_filter"


def test_check_ast_and_policies_rejects_a_naive_now(acme):
    facts = analyze_sql_ast(f"SELECT orders FROM orders_daily WHERE {CURRENT_90}", acme.data_project, acme.default_dataset)
    with pytest.raises(ValueError, match="timezone-aware"):
        check_ast_and_policies(facts, acme, PolicyEngine(acme), MARKETING, now_utc=datetime.datetime(2026, 12, 17))


# --- CURRENT_DATE pinning ------------------------------------------------------------------------

UTC_DAY, LA_DAY = "2026-12-17", "2026-12-16"
LA = "CURRENT_DATE('America/Los_Angeles')"


@pytest.mark.parametrize(
    "sql, pinned_sql, pinned",
    [
        ("SELECT CURRENT_DATE AS today", f"SELECT DATE '{UTC_DAY}' AS today", {"CURRENT_DATE()": UTC_DAY}),
        ("SELECT CURRENT_DATE() AS today", f"SELECT DATE '{UTC_DAY}' AS today", {"CURRENT_DATE()": UTC_DAY}),
        ("SELECT current_date ( ) - 7", f"SELECT DATE '{UTC_DAY}' - 7", {"CURRENT_DATE()": UTC_DAY}),
        (f"SELECT {LA} AS d", f"SELECT DATE '{LA_DAY}' AS d", {LA: LA_DAY}),
        ('SELECT CURRENT_DATE("America/Los_Angeles") AS d', f"SELECT DATE '{LA_DAY}' AS d", {LA: LA_DAY}),
        ("SELECT CURRENT_DATE ( 'UTC' ) AS d", f"SELECT DATE '{UTC_DAY}' AS d", {"CURRENT_DATE('UTC')": UTC_DAY}),
        (
            f"SELECT path FROM t WHERE d BETWEEN {LA} - 7 AND CURRENT_DATE() AND e < CURRENT_DATE() + 1",
            f"SELECT path FROM t WHERE d BETWEEN DATE '{LA_DAY}' - 7 AND DATE '{UTC_DAY}' AND e < DATE '{UTC_DAY}' + 1",
            {LA: LA_DAY, "CURRENT_DATE()": UTC_DAY},
        ),
        # A call is pinned even where a bare `current_date` (possibly t's column) is not.
        ("SELECT current_date, CURRENT_DATE() AS today FROM t", f"SELECT current_date, DATE '{UTC_DAY}' AS today FROM t",
         {"CURRENT_DATE()": UTC_DAY}),
        # No column can be named current_date inside a CTE without FROM or one reading it.
        ("WITH d AS (SELECT CURRENT_DATE AS today) SELECT today FROM d",
         f"WITH d AS (SELECT DATE '{UTC_DAY}' AS today) SELECT today FROM d", {"CURRENT_DATE()": UTC_DAY}),
        # Strings, comments, backticked names and the layout around the call stay byte-identical.
        (
            "SELECT 'CURRENT_DATE()' AS s, \"CURRENT_DATE\" AS t, `CURRENT_DATE` -- CURRENT_DATE()\n"
            "  FROM x  # CURRENT_DATE\n  WHERE /* CURRENT_DATE() */ d >=\tCURRENT_DATE()\n",
            "SELECT 'CURRENT_DATE()' AS s, \"CURRENT_DATE\" AS t, `CURRENT_DATE` -- CURRENT_DATE()\n"
            f"  FROM x  # CURRENT_DATE\n  WHERE /* CURRENT_DATE() */ d >=\tDATE '{UTC_DAY}'\n",
            {"CURRENT_DATE()": UTC_DAY},
        ),
    ],
)
def test_pin_current_date_rewrites_current_date_calls(sql, pinned_sql, pinned):
    assert pin_current_date(sql, NOW) == (pinned_sql, pinned)


@pytest.mark.parametrize(
    "sql",
    [
        # BigQuery resolves a bare `current_date` to a column, range variable or SELECT alias of that name first.
        "SELECT current_date FROM t",
        "SELECT x FROM t WHERE d >= CURRENT_DATE - 7",
        "SELECT (SELECT CURRENT_DATE) AS d FROM t",  # correlated: may be t's column
        "SELECT t.current_date FROM t",
        "SELECT 1 AS current_date",
        "SELECT 1 AS current_date ORDER BY current_date",
        "SELECT `current_date` FROM t",
        "SELECT x FROM t AS current_date",
        "SELECT x FROM t current_date",
        # Strings and comments.
        "SELECT 'CURRENT_DATE()', \"CURRENT_DATE('UTC')\", r'CURRENT_DATE' -- CURRENT_DATE()\n# CURRENT_DATE\n/* CURRENT_DATE() */",
        # Only literal, exactly spelled IANA zones; never dynamic, NULL or unknown ones.
        "SELECT CURRENT_DATE(tz_col) FROM t",
        "SELECT CURRENT_DATE(NULL)",
        "SELECT CURRENT_DATE('Mars/Phobos')",
        "SELECT CURRENT_DATE('america/los_angeles')",
        "SELECT CURRENT_DATE('+05:00')",
        "SELECT CURRENT_DATE(CONCAT('America/', 'Los_Angeles'))",
        "SELECT CURRENT_DATE(/* zone */ 'UTC')",  # never drops a comment inside the call
        "SELECT SAFE.CURRENT_DATE()",
        "SELECT CURRENT_TIMESTAMP(), CURRENT_DATETIME(), CURRENT_TIME(), CURRENT_TIMESTAMP",
        # Unparseable or multi-statement SQL is left for the guard layers to reject.
        "SELECT CURRENT_DATE( FROM t",
        "SELECT 'unterminated CURRENT_DATE()",
        "SELECT CURRENT_DATE(); SELECT CURRENT_DATE()",
        "",
    ],
)
def test_pin_current_date_leaves_everything_else_byte_identical(sql):
    assert pin_current_date(sql, NOW) == (sql, {})


@pytest.mark.parametrize(
    "sql, error_class",
    [
        ("SELECT CURRENT_DATE( FROM request_activity_daily", "syntax_error"),
        ("SELECT path FROM request_activity_daily WHERE observation_date = 'CURRENT_DATE()", "syntax_error"),
        ("SELECT CURRENT_DATE(); DROP TABLE request_activity_daily", "non_select"),
    ],
)
def test_unparseable_sql_passes_through_pinning_to_the_guards_typed_error(cfg, sql, error_class):
    assert pin_current_date(sql, NOW) == (sql, {})
    assert rejected(cfg, sql).error_class == error_class


def test_pin_current_date_uses_one_aware_instant():
    before = datetime.datetime.now(datetime.UTC).date().isoformat()
    _, pinned = pin_current_date("SELECT CURRENT_DATE()")
    assert pinned["CURRENT_DATE()"] in {before, datetime.datetime.now(datetime.UTC).date().isoformat()}
    amsterdam = datetime.datetime(2026, 12, 17, 0, 30, tzinfo=datetime.timezone(datetime.timedelta(hours=1)))
    assert pin_current_date("SELECT CURRENT_DATE()", amsterdam)[1] == {"CURRENT_DATE()": "2026-12-16"}  # 23:30 UTC
    with pytest.raises(ValueError, match="timezone-aware"):
        pin_current_date("SELECT CURRENT_DATE()", datetime.datetime(2026, 12, 17))


def test_pinned_named_time_zone_bounds_are_span_checked(acme):
    window = f"order_date BETWEEN DATE_SUB({LA}, INTERVAL {{}} DAY) AND {LA}"
    sql = f"SELECT SUM(orders) AS orders FROM orders_daily WHERE {window.format(89)}"
    # Unpinned, the zone can move the date, so the bound proves nothing.
    assert "this filter has no lower or upper bound" in str(rejected(acme, sql, MARKETING))

    pinned_sql, pinned = pin_current_date(sql, NOW)
    assert pinned == {LA: LA_DAY}
    assert pinned_sql == f"SELECT SUM(orders) AS orders FROM orders_daily WHERE order_date BETWEEN DATE_SUB(DATE '{LA_DAY}', INTERVAL 89 DAY) AND DATE '{LA_DAY}'"
    _guard_at(acme, pinned_sql, NOW)

    too_long, _ = pin_current_date(f"SELECT SUM(orders) AS orders FROM orders_daily WHERE {window.format(90)}", NOW)
    exc = rejected(acme, too_long, MARKETING)
    assert exc.error_class == "partition_span_exceeded"
    assert "this filter covers 91 partition days" in str(exc)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT CURRENT_DATE() = CAST(CURRENT_TIMESTAMP() AS DATE) FROM t",
        "SELECT CURRENT_DATE AS today, CURRENT_TIMESTAMP AS now",
        f"SELECT {LA} AS d, CURRENT_DATETIME('America/Los_Angeles') AS ts",
        "SELECT CURRENT_DATE() AS d, CURRENT_TIME() AS t",
        "SELECT x FROM t WHERE d BETWEEN CURRENT_DATE() - 7 AND CURRENT_DATE() AND ts < SAFE.CURRENT_TIMESTAMP()",
        "SELECT CURRENT_DATE() AS d, `current_timestamp`() AS ts",
    ],
)
def test_pin_current_date_never_pins_apart_from_other_clocks(sql):
    # BigQuery reads every clock of a statement at one instant: a pinned date could disagree with it across midnight.
    assert pin_current_date(sql, NOW) == (sql, {})


@pytest.mark.parametrize(
    "select, volatile",
    [
        ("path", False),
        (f"DATE '{UTC_DAY}' AS today, path", False),  # what a pinned CURRENT_DATE() becomes
        ("'RAND() GENERATE_UUID()' AS s, path -- CURRENT_TIMESTAMP()\n", False),  # strings and comments are not calls
        ("GENERATE_UUID() AS id", True),
        ("RAND() AS r", True),
        ("SAFE.RAND() AS r", True),
        ("CURRENT_TIMESTAMP() AS ts", True),
        ("UNIX_SECONDS(CURRENT_TIMESTAMP) AS s", True),
        ("CURRENT_DATETIME() AS ts", True),
        ("CURRENT_TIME() AS t", True),
        (f"{LA} AS d", True),  # an unpinned CURRENT_DATE
        ("CURRENT_DATE(path) AS d", True),
    ],
)
def test_ast_facts_flag_volatile_expressions(cfg, select, volatile):
    facts = guard(cfg, f"SELECT {select} FROM request_activity_daily WHERE {RECENT}")
    assert facts.has_volatile_expression is volatile


def test_volatile_expressions_in_filters_and_nested_scopes_are_flagged(cfg):
    bare = guard(cfg, f"SELECT path FROM request_activity_daily WHERE {RECENT} AND observation_date <= CURRENT_DATE")
    assert bare.has_volatile_expression  # with a real table in scope, pinning leaves a bare CURRENT_DATE alone
    assert pin_current_date(f"SELECT path FROM request_activity_daily WHERE {RECENT} AND observation_date <= CURRENT_DATE", NOW)[1] == {}
    nested = guard(cfg, f"WITH s AS (SELECT path FROM request_activity_daily WHERE {RECENT} AND RAND() < 0.1) SELECT path FROM s")
    assert nested.has_volatile_expression


# --- Layer 1 lexer and Layer 2 AST function checks ------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT 'ML.PREDICT(' AS note, path FROM request_activity_daily WHERE {RECENT}",
        f"SELECT ai.path FROM request_activity_daily AS ai WHERE ai.{RECENT}",
        f"SELECT obj.path FROM request_activity_daily obj WHERE obj.{RECENT} AND obj.path IN ('/')",
    ],
)
def test_lexer_does_not_flag_literals_or_aliases(cfg, sql):
    guard(cfg, sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT ML.PREDICT(MODEL m, TABLE granted_page_views_daily)",
        "SELECT AI.FORECAST(TABLE granted_page_views_daily)",
        "SELECT AI/*c*/.GENERATE('x')",
        "SELECT EXTERNAL_QUERY('conn', 'SELECT 1')",
    ],
)
def test_lexer_blocks_function_families(sql):
    with pytest.raises(QueryRejected) as exc_info:
        check_sql_text(sql)
    assert exc_info.value.error_class == "blocked_function"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT ML.PREDICT(MODEL m, TABLE t)",
        "SELECT * FROM ML.PREDICT(MODEL m, TABLE t)",
        "SELECT AI.GENERATE('x')",
        "SELECT KEYS.NEW_KEYSET('AEAD_AES_GCM_256')",
        "SELECT AEAD.ENCRYPT(k, p, a) FROM request_activity_daily",
        "SELECT OBJ.MAKE_REF('gs://bucket/x', 'conn')",
        "SELECT * FROM VECTOR_SEARCH(TABLE t, 'embedding', TABLE q)",
        "SELECT * FROM EXTERNAL_QUERY('conn', 'SELECT 1')",
        "SELECT * FROM EXTERNAL_OBJECT_TRANSFORM(TABLE t, ['SIGNED_URL'])",
        "SELECT `ML.PREDICT`(1)",
        "SELECT SAFE.EXTERNAL_QUERY('conn', 'SELECT 1')",
        "SELECT * FROM mydataset.my_table_function(1)",
    ],
)
def test_ast_blocks_functions_without_the_lexer(cfg, sql):
    with pytest.raises(QueryRejected) as exc_info:
        analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
    assert exc_info.value.error_class == "blocked_function"


IDENTITY_PROBES = [
    f"SELECT SESSION_USER() AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT session_user() AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT Session_User ( ) AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT SESSION_USER/* c */() AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT `SESSION_USER`() AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT SAFE.SESSION_USER() AS who FROM request_activity_daily WHERE {RECENT}",
    f"WITH w AS (SELECT SESSION_USER() AS who FROM request_activity_daily WHERE {RECENT}) SELECT who FROM w",
    f"SELECT path FROM (SELECT path, SESSION_USER() AS who FROM request_activity_daily WHERE {RECENT})",
    f"SELECT (SELECT SESSION_USER()) AS who, path FROM request_activity_daily WHERE {RECENT}",
    f"SELECT CASE WHEN request_count > 0 THEN SESSION_USER() ELSE path END AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT path FROM request_activity_daily WHERE {RECENT} AND STARTS_WITH(SESSION_USER(), 'a')",
    f"SELECT CONCAT(path, SESSION_USER()) AS who FROM request_activity_daily WHERE {RECENT}",
    "SELECT path FROM request_activity_daily WHERE observation_date >= DATE(SESSION_USER())",  # as a partition bound
    f"SELECT SECURE_CONTEXT() AS ctx FROM request_activity_daily WHERE {RECENT}",
    f"SELECT CURRENT_USER() AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT current_user ( ) AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT CURRENT_USER/* c */() AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT `CURRENT_USER`() AS who FROM request_activity_daily WHERE {RECENT}",
    f"SELECT SAFE.CURRENT_USER() AS who FROM request_activity_daily WHERE {RECENT}",
    # A bare column of the same name beside the call must not hide the call.
    f"SELECT current_user, CURRENT_USER() AS who FROM request_activity_daily WHERE {RECENT}",
    "SELECT CURRENT_USER()",
    "SELECT SESSION_USER()",
    "SELECT `SESSION_USER`()",
    "SELECT SAFE.SESSION_USER()",
]
SYSTEM_VARIABLE_PROBES = [
    f"SELECT @@project_id AS p FROM request_activity_daily WHERE {RECENT}",
    f"SELECT @@session_id AS p FROM request_activity_daily WHERE {RECENT}",
    f"SELECT @@current_job_id AS p FROM request_activity_daily WHERE {RECENT}",
    f"SELECT @@script.job_id AS p FROM request_activity_daily WHERE {RECENT}",
    f"SELECT path FROM request_activity_daily WHERE {RECENT} AND @@dataset_id IS NOT NULL",
]


@pytest.mark.parametrize("sql", IDENTITY_PROBES + SYSTEM_VARIABLE_PROBES)
def test_identity_functions_and_system_variables_never_reach_bigquery(cfg, sql):
    # Each would return the gateway's service-account email or job environment, not warehouse data. Layer 1 and
    # Layer 2 each refuse it on its own, before any dry run.
    with pytest.raises(QueryRejected) as text_exc:
        check_sql_text(sql)
    with pytest.raises(QueryRejected) as ast_exc:
        analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
    assert text_exc.value.error_class == ast_exc.value.error_class == rejected(cfg, sql).error_class == "blocked_function"


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT 'SESSION_USER()' AS note, path FROM request_activity_daily WHERE {RECENT}",
        f"SELECT '@@project_id' AS note, path FROM request_activity_daily WHERE {RECENT}",
        f"SELECT path AS session_user FROM request_activity_daily WHERE {RECENT}",
        f"SELECT path FROM request_activity_daily WHERE {RECENT} -- SESSION_USER() @@project_id",
    ],
)
def test_identity_checks_ignore_literals_comments_and_aliases(cfg, sql):
    guard(cfg, sql)


@pytest.mark.parametrize("sql", [
    "SELECT current_user FROM t",
    "SELECT COUNT(DISTINCT current_user) FROM t",
    "SELECT Current_User, COUNT(*) AS n FROM t WHERE current_user != '' GROUP BY current_user",
])
def test_a_bare_current_user_is_a_column_not_the_identity_function(cfg, sql):
    # GoogleSQL has no niladic CURRENT_USER: without parentheses it names a column (sqlglot reads it as the call).
    check_sql_text(sql)
    facts = analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
    assert facts.referenced_columns == ("current_user",)


def test_a_bare_current_user_column_meets_the_data_contract_like_any_other(cfg):
    sql = f"SELECT current_user, COUNT(*) AS n FROM request_activity_daily WHERE {RECENT} GROUP BY current_user"
    # request_activity_daily's contract has no such column, so Layer 3 refuses it as a column...
    assert rejected(cfg, sql).error_class == "uncontracted_column"
    # ...and once the contract lists it, the query passes Layers 1-3, as a column of that table.
    tables = tuple(
        dataclasses.replace(t, columns=(*t.columns, ColumnSpec("current_user", personal_data="none"))) if t.table == "request_activity_daily" else t
        for t in cfg.tables
    )
    facts = guard(dataclasses.replace(cfg, tables=tables), sql)
    assert facts.table_columns[("acme-observatory", "obs_curated", "request_activity_daily")] == ("current_user", "observation_date")


def test_table_outside_from_clause_fails_closed(cfg):
    with pytest.raises(QueryRejected) as exc_info:
        analyze_sql_ast("SELECT some_function(TABLE request_activity_daily)", cfg.data_project, cfg.default_dataset)
    assert exc_info.value.error_class == "unsupported_construct"


# --- Table names, dry-run formatting, canonical metrics --------------------------------------------


def test_check_table_name_accepts_hyphenated_project_and_rejects_metadata():
    name = "acme-observatory.obs_curated.gsc_site_impressions_daily"
    assert check_table_name(name) == name
    assert check_table_name(f"`{name}`") == name
    for bad in (
        "acme-observatory.obs_curated.INFORMATION_SCHEMA",
        "acme-observatory.INFORMATION_SCHEMA.TABLES",
        "obs_curated.__TABLES__",
    ):
        with pytest.raises(QueryRejected) as exc_info:
            check_table_name(bad)
        assert exc_info.value.error_class == "wildcard_or_metadata"
    for bad in ("obs-curated.gsc_site_impressions_daily", "acme-observatory.obs-curated.t", "a.b.c.d", "-bad-.ds.t"):
        with pytest.raises(QueryRejected) as exc_info:
            check_table_name(bad)
        assert exc_info.value.error_class == "syntax_error"


def _dry_run(bytes_processed: int) -> DryRunFacts:
    return DryRunFacts(
        statement_type="SELECT",
        referenced_tables=[("acme-observatory", "obs_curated", "request_activity_daily")],
        referenced_routines=[],
        bytes_processed=bytes_processed,
    )


def test_bytes_cap_message_uses_readable_units_below_one_mib(cfg):
    small = dataclasses.replace(cfg, limits=QueryLimits(max_dry_run_bytes=512 * 2**10))
    with pytest.raises(QueryRejected) as exc_info:
        check_dry_run(_dry_run(3 * 2**20), small)
    message = str(exc_info.value)
    assert exc_info.value.error_class == "bytes_cap"
    assert "would scan 3.00 MiB; the hard limit is 512.00 KiB" in message
    assert "0.00 GiB" not in message


def test_dry_run_cap_is_max_dry_run_bytes_when_set_else_max_bytes_billed(cfg):
    billed_only = dataclasses.replace(cfg, limits=QueryLimits(max_bytes_billed=10 * 2**20))
    check_dry_run(_dry_run(10 * 2**20), billed_only)
    with pytest.raises(QueryRejected, match="hard limit is 10.00 MiB"):
        check_dry_run(_dry_run(10 * 2**20 + 1), billed_only)

    tighter = dataclasses.replace(cfg, limits=QueryLimits(max_bytes_billed=10 * 2**20, max_dry_run_bytes=2**20))
    check_dry_run(_dry_run(2**20), tighter)
    with pytest.raises(QueryRejected, match="hard limit is 1.00 MiB"):
        check_dry_run(_dry_run(2**20 + 1), tighter)

    with pytest.raises(ValueError, match="10 MiB"):  # BigQuery fails every job capped below 10 MiB
        QueryLimits(max_bytes_billed=10 * 2**20 - 1)


def test_every_example_metric_builds_a_query_that_passes_layers_1_to_3(cfg):
    assert cfg.metrics
    for metric in cfg.metrics:
        spec = cfg.find_table(metric.source_tables[0])
        assert spec is not None and spec.partition_field, metric.metric_id
        sql = (
            f"SELECT {spec.partition_field}, {metric.sql_expression} AS value FROM `{spec.fq_name}` "
            f"WHERE {spec.partition_field} >= DATE_SUB(CURRENT_DATE(), INTERVAL 30 DAY) GROUP BY 1 ORDER BY 1"
        )
        check_sql_text(sql)
        facts = analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
        resolved = check_ast_and_policies(facts, cfg, PolicyEngine(cfg), ANALYTICS)
        assert [t.fq_name for t in resolved.tables] == [spec.fq_name], metric.metric_id


# --- Gate 4 discloses only the names the query itself typed --------------------------------------------------------

VIEW = ("acme-observatory", "obs_curated", "gsc_site_impressions_daily")       # an approved view
UPSTREAM = ("acme-observatory", "obs_searchconsole", "searchdata_site_impression")  # a permitted upstream base table
HIDDEN = ("acme-observatory", "obs_secret_raw", "hidden_base_tbl")           # outside every dataset, behind a view
TYPED = ("other-proj", "archive", "orders_old")                              # outside, typed by the caller
META = ("acme-observatory", "obs_curated", "INFORMATION_SCHEMA.TABLES")


def _gate4(cfg, referenced, direct):
    facts = DryRunFacts(statement_type="SELECT", referenced_tables=list(referenced), referenced_routines=[],
                        bytes_processed=1024)
    ast_facts = None if direct is None else dataclasses.replace(
        analyze_sql_ast("SELECT 1 AS x FROM request_activity_daily", cfg.data_project, cfg.default_dataset),
        direct_tables=tuple(direct))
    with pytest.raises(QueryRejected) as exc_info:
        check_dry_run(facts, cfg, ast_facts=ast_facts)
    return exc_info.value


def _names_none(exc: QueryRejected, *tables) -> None:
    for text in (str(exc), exc.denied_resource or "", exc.telemetry_reason):
        for _, dataset, table in tables:
            assert dataset not in text and table not in text


def test_gate4_names_outside_tables_the_query_typed(cfg):
    exc = _gate4(cfg, [TYPED], [TYPED])
    assert exc.error_class == "outside_dataset"
    assert exc.denied_resource == "other-proj.archive.orders_old" and "other-proj.archive.orders_old" in str(exc)
    project = _gate4(cfg, [TYPED], [(TYPED[0].upper(), *TYPED[1:])])  # project ids are case-insensitive
    assert project.denied_resource == "other-proj.archive.orders_old"
    # Dataset and table names are not: a table typed in another case is another table, which the query never named.
    other_case = _gate4(cfg, [TYPED], [tuple(part.upper() for part in TYPED)])
    assert other_case.denied_resource == "upstream_outside_allowed_datasets"
    _names_none(other_case, TYPED)


def test_gate4_never_names_an_upstream_that_differs_from_the_typed_view_only_in_letter_case(cfg):
    shadow = (VIEW[0], VIEW[1].upper(), VIEW[2])  # outside every allowed dataset, behind the approved view
    exc = _gate4(cfg, [shadow], [VIEW])
    assert (exc.error_class, exc.denied_resource) == ("outside_dataset", "upstream_outside_allowed_datasets")
    _names_none(exc, shadow)


@pytest.mark.parametrize(("referenced", "direct"), [
    pytest.param([HIDDEN], [VIEW], id="allowed-view-outside-base"),
    pytest.param([UPSTREAM, HIDDEN], [VIEW], id="permitted-and-hidden-upstream"),
    pytest.param([TYPED, HIDDEN], [VIEW, TYPED], id="mixed-typed-and-hidden"),
    pytest.param([HIDDEN], None, id="no-ast-facts"),
    pytest.param([HIDDEN], [], id="empty-ast-facts"),
    pytest.param([TYPED], None, id="typed-but-unproven"),
])
def test_gate4_names_nothing_it_cannot_prove_the_query_typed(cfg, referenced, direct):
    exc = _gate4(cfg, referenced, direct)
    assert (exc.error_class, exc.denied_resource) == ("outside_dataset", "upstream_outside_allowed_datasets")
    _names_none(exc, HIDDEN, TYPED, UPSTREAM)


def test_gate4_metadata_names_follow_the_same_rule(cfg):
    typed = _gate4(cfg, [META], [META])
    assert typed.error_class == "wildcard_or_metadata" and "INFORMATION_SCHEMA.TABLES" in str(typed)
    for direct in ([VIEW], None):
        hidden = _gate4(cfg, [META], direct)
        assert (hidden.error_class, hidden.denied_resource) == ("wildcard_or_metadata", "upstream_wildcard_or_metadata")
        assert "INFORMATION_SCHEMA" not in str(hidden)


def test_gate4_still_admits_a_permitted_upstream_behind_an_approved_view(cfg):
    ast_facts = dataclasses.replace(
        analyze_sql_ast("SELECT 1 AS x FROM request_activity_daily", cfg.data_project, cfg.default_dataset),
        direct_tables=(VIEW,))
    check_dry_run(DryRunFacts(statement_type="SELECT", referenced_tables=[UPSTREAM], referenced_routines=[],
                              bytes_processed=1024), cfg, ast_facts=ast_facts)
