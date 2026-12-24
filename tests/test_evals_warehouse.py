"""The local BigQuery stand-in behind the evals: hardening, SQL fidelity, dry-run bytes, Terraform views, trial state.

Every query goes through `LocalBigQueryClient`, the object the real gateway and triage server get as their BigQuery
client. Expected values for literal queries are BigQuery's documented results; warehouse queries are checked
against an independent recomputation from raw rows.
"""
from __future__ import annotations

import datetime as dt
import asyncio
import json
import logging
import random
import shutil
import subprocess
import threading
from collections import defaultdict
from decimal import ROUND_HALF_UP, Decimal, localcontext
from pathlib import Path

import duckdb
import pytest
from google.api_core import exceptions as gexc
from google.cloud import bigquery

from evals.warehouse import estimate, seed, sink
from evals.warehouse.client import LocalBigQueryClient, current_call_id
from evals.warehouse.transpile import HarnessUnsupportedSQL
from refdesk.spec import cluster_key

ROOT = Path(__file__).resolve().parents[1]
UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 15, 5, 30, tzinfo=UTC)  # 21:30 on Dec 14 in Los Angeles
TODAY = NOW.date()
D = dt.date
ORDERS = "`acme-analytics.curated_mart.orders_daily`"
SESSIONS = "`acme-analytics.curated_mart.web_sessions_daily`"
TELEMETRY = "`acme-analytics-mcp.mcp_telemetry"
HARDENED = {
    "enable_external_access": "False",
    "autoinstall_known_extensions": "False",
    "autoload_known_extensions": "False",
    "allow_unsigned_extensions": "False",
    "python_enable_replacements": "False",
    "TimeZone": "UTC",
    "memory_limit": "488.2 MiB",
    "lock_configuration": "True",
}
VIEWS = {
    "v_events", "v_feedback", "v_adoption_daily", "v_feedback_inbox", "v_feedback_requesters", "v_friction_sessions",
    "v_metric_and_table_gaps", "v_recurring_queries", "v_demand_clusters",
}
QUESTION_VIEWS = {"v_question_answers", "v_question_answers_latest", "v_question_respondents", "v_question_answers_public"}


@pytest.fixture(scope="module")
def shared():
    client = LocalBigQueryClient(now_utc=NOW)
    yield client
    client.close()


@pytest.fixture
def wh(shared):
    """The module's warehouse, reset to a fresh trial after each test."""
    yield shared
    shared.set_world_patches([])
    shared.clear_query_cache()
    shared.clear_live_jobs()
    shared.clear_live_sink_rows()
    shared.faults.clear()


def run(client, sql, **config):
    return client.query(sql, job_config=bigquery.QueryJobConfig(**config) if config else None).result()


def rows(client, sql, **config):
    return [tuple(row.values()) for row in run(client, sql, **config)]


def dry(client, sql):
    return client.query(sql, job_config=bigquery.QueryJobConfig(dry_run=True, use_query_cache=False))


@pytest.fixture
def probe_file(tmp_path):
    """A harmless local file: if the engine could read it, a query could read any file on the machine."""
    path = tmp_path / "probe.csv"
    path.write_text("a\n1\n")
    return path


# --- Hardening -----------------------------------------------------------------------------------------------------

def test_executor_and_estimator_run_hardened_locked_connections(wh):
    assert wh.settings() == HARDENED
    assert estimate.CALENDAR.settings() == HARDENED
    for con in (wh._con, estimate.CALENDAR.con):
        with pytest.raises(duckdb.InvalidInputException, match="locked"):
            con.execute("SET enable_external_access = true")
        with pytest.raises(duckdb.InvalidInputException, match="locked"):
            con.execute("RESET lock_configuration")


def test_executor_cannot_read_a_local_file(wh, probe_file):
    # The SQL surface rejects file readers the way BigQuery rejects unknown functions and tables ...
    with pytest.raises(gexc.BadRequest, match="Table-valued function not found"):
        run(wh, f"SELECT * FROM read_csv('{probe_file}')")
    with pytest.raises(gexc.NotFound):
        run(wh, f"SELECT * FROM `{probe_file}`")
    # ... and the engine refuses on its own, should anything ever get past the surface.
    for statement in (
        f"SELECT * FROM read_csv('{probe_file}')", f"SELECT * FROM '{probe_file}'", "INSTALL httpfs", "LOAD httpfs",
        f"ATTACH '{probe_file.with_suffix('.db')}' AS x", f"COPY (SELECT 1) TO '{probe_file.with_suffix('.out')}'",
    ):
        with pytest.raises(duckdb.PermissionException):
            wh._con.execute(statement).fetchall()
    assert not probe_file.with_suffix(".out").exists()
    assert wh.faults == []


def test_estimator_cannot_read_a_local_file(probe_file):
    with pytest.raises(gexc.BadRequest, match="Table-valued function not found"):
        estimate.requested_dates(
            f"SELECT * FROM t WHERE d IN (SELECT a FROM read_csv('{probe_file}'))", "t", now_utc=NOW, partition_col="d")
    with pytest.raises(HarnessUnsupportedSQL, match="Permission Error"):
        estimate.CALENDAR.dates(f"d IN (SELECT a FROM read_csv('{probe_file}'))", TODAY, TODAY)
    with pytest.raises(duckdb.PermissionException):
        estimate.CALENDAR.con.execute(f"SELECT * FROM read_csv('{probe_file}')").fetchall()


def test_seeding_is_fast_and_matches_the_catalog(wh):
    con = seed.hardened_connection()
    try:
        seed.create_tables(con, wh.catalog)
        started = dt.datetime.now(UTC)
        seed.seed_tables(con, wh.catalog, NOW)
        assert (dt.datetime.now(UTC) - started).total_seconds() < 0.5
        for rel in wh.catalog.relations.values():
            if rel.kind == "table":
                described = con.execute(f"DESCRIBE {seed.quote(rel.project, rel.dataset, rel.name)}").fetchall()
                assert [r[0] for r in described] == [c.name for c in rel.columns]
    finally:
        con.close()


# --- SQL fidelity: literal queries with BigQuery's documented results -------------------------------------------

SIX_E28 = "NUMERIC '60000000000000000000000000000'"  # two of them sum past NUMERIC's largest value
LITERAL_QUERIES = [
    ("SELECT SAFE_DIVIDE(10, 4) AS r, SAFE_DIVIDE(1, 0) AS z", [("r", "FLOAT"), ("z", "FLOAT")], [(2.5, None)]),
    ("SELECT 7 / 2 AS r", [("r", "FLOAT")], [(3.5,)]),
    ("SELECT DIV(17, 5) AS d, MOD(17, 5) AS m", [("d", "INTEGER"), ("m", "INTEGER")], [(3, 2)]),
    ("SELECT DATE_TRUNC(DATE '2026-12-16', WEEK) AS sw, DATE_TRUNC(DATE '2026-12-16', WEEK(MONDAY)) AS mw, "
     "DATE_TRUNC(DATE '2026-11-05', MONTH) AS m, DATE_TRUNC(DATE '2026-11-05', YEAR) AS y",
     [("sw", "DATE"), ("mw", "DATE"), ("m", "DATE"), ("y", "DATE")],
     [(D(2026, 12, 13), D(2026, 12, 14), D(2026, 11, 1), D(2026, 1, 1))]),
    ("SELECT DATE_DIFF(DATE '2026-12-15', DATE '2026-12-01', DAY) AS d, DATE_ADD(DATE '2026-12-01', INTERVAL 7 DAY) AS a, "
     "DATE_SUB(DATE '2026-03-01', INTERVAL 1 DAY) AS b, DATE_ADD(DATE '2026-01-31', INTERVAL 1 MONTH) AS e",
     [("d", "INTEGER"), ("a", "DATE"), ("b", "DATE"), ("e", "DATE")],
     [(14, D(2026, 12, 8), D(2026, 2, 28), D(2026, 2, 28))]),
    ("SELECT TIMESTAMP_TRUNC(TIMESTAMP '2026-11-01 10:11:12+00', HOUR) AS h, "
     "TIMESTAMP_SUB(TIMESTAMP '2026-11-01 10:11:12+00', INTERVAL 2 HOUR) AS s, "
     "TIMESTAMP_ADD(TIMESTAMP '2026-11-01 23:00:00+00', INTERVAL 2 HOUR) AS a",
     [("h", "TIMESTAMP"), ("s", "TIMESTAMP"), ("a", "TIMESTAMP")],
     [(dt.datetime(2026, 11, 1, 10, tzinfo=UTC), dt.datetime(2026, 11, 1, 8, 11, 12, tzinfo=UTC),
       dt.datetime(2026, 11, 2, 1, tzinfo=UTC))]),
    ("SELECT TIMESTAMP_DIFF(TIMESTAMP '2026-01-02 00:00:00+00', TIMESTAMP '2026-01-01 12:00:00+00', HOUR) AS h",
     [("h", "INTEGER")], [(12,)]),
    ("SELECT DATE(TIMESTAMP '2026-12-15 05:30:00+00', 'America/Los_Angeles') AS la", [("la", "DATE")], [(D(2026, 12, 14),)]),
    ("SELECT EXTRACT(DAYOFWEEK FROM DATE '2026-12-13') AS dow, FORMAT_DATE('%Y-%m', DATE '2026-12-13') AS ym",
     [("dow", "INTEGER"), ("ym", "STRING")], [(1, "2026-12")]),
    ("SELECT LAST_DAY(DATE '2026-02-10') AS l, LAST_DAY(DATE '2028-02-10', MONTH) AS leap",
     [("l", "DATE"), ("leap", "DATE")], [(D(2026, 2, 28), D(2028, 2, 29))]),
    ("SELECT ROUND(10 / NULLIF(3, 0), 2) AS r, CAST(7 AS FLOAT64) AS f, SAFE_CAST('x' AS INT64) IS NULL AS bad_is_null, "
     "SAFE_CAST('x' AS INT64) AS bad, CAST('1.25' AS NUMERIC) AS n",
     [("r", "FLOAT"), ("f", "FLOAT"), ("bad_is_null", "BOOLEAN"), ("bad", "INTEGER"), ("n", "NUMERIC")],
     [(3.33, 7.0, True, None, Decimal("1.25"))]),
    ("SELECT CAST(1.5 AS STRING) AS s, CAST(DATE '2026-01-02' AS STRING) AS d",
     [("s", "STRING"), ("d", "STRING")], [("1.5", "2026-01-02")]),
    ("SELECT NULL = NULL AS a, NULL IS NULL AS b, IF(NULL, 1, 2) AS c",
     [("a", "BOOLEAN"), ("b", "BOOLEAN"), ("c", "INTEGER")], [(None, True, 2)]),
    ("SELECT IFNULL(NULL, 3) AS a, GREATEST(1, 5, 2) AS g, LEAST(4, 2) AS l, COALESCE(NULL, 'x') AS c",
     [("a", "INTEGER"), ("g", "INTEGER"), ("l", "INTEGER"), ("c", "STRING")], [(3, 5, 2, "x")]),
    ("SELECT CASE WHEN 'email' IN ('email', 'organic') THEN 'owned' ELSE 'paid' END AS kind",
     [("kind", "STRING")], [("owned",)]),
    ("SELECT CONCAT('a', NULL) AS c, LENGTH('héllo') AS l, UPPER('x') AS u, SUBSTR('abcdef', 2, 3) AS s, "
     "SPLIT('a,b', ',') AS parts",
     [("c", "STRING"), ("l", "INTEGER"), ("u", "STRING"), ("s", "STRING"), ("parts", "STRING")],
     [(None, 5, "X", "bcd", ["a", "b"])]),
    (r"SELECT REGEXP_CONTAINS('paid_search', r'^paid_') AS a, REGEXP_CONTAINS('email', r'^paid_') AS b, "
     r"REGEXP_EXTRACT('dc_434e', r'^dc_([0-9a-f]+)$') AS e, REGEXP_REPLACE('a--b__c', r'[^a-z]+', '_') AS r",
     [("a", "BOOLEAN"), ("b", "BOOLEAN"), ("e", "STRING"), ("r", "STRING")], [(True, False, "434e", "a_b_c")]),
    ("SELECT STARTS_WITH('paid_search', 'paid') AS a, LOWER('NL') LIKE 'n%' AS b",
     [("a", "BOOLEAN"), ("b", "BOOLEAN")], [(True, True)]),
    # GoogleSQL LIKE always escapes with a backslash; '\\_' in a quoted literal is the pattern \_ (a literal underscore).
    (r"SELECT 'a_b' LIKE 'a\\_b' AS a, 'axb' LIKE 'a\\_b' AS b, 'axb' LIKE 'a_b' AS c",
     [("a", "BOOLEAN"), ("b", "BOOLEAN"), ("c", "BOOLEAN")], [(True, False, True)]),
    ("""SELECT JSON_VALUE('{"a": {"b": "x"}}', '$.a.b') AS v, JSON_VALUE('{"a": 1}', '$.missing') AS m""",
     [("v", "STRING"), ("m", "STRING")], [("x", None)]),
    ("SELECT * FROM (SELECT 'a' AS k, 1 AS v UNION ALL SELECT 'b', 2) ORDER BY k",
     [("k", "STRING"), ("v", "INTEGER")], [("a", 1), ("b", 2)]),
    ("SELECT STRING_AGG(DISTINCT c, ',' ORDER BY c) AS s, ARRAY_AGG(DISTINCT c ORDER BY c) AS a FROM UNNEST(['b', 'a', 'b']) AS c",
     [("s", "STRING"), ("a", "STRING")], [("a,b", ["a", "b"])]),
    ("SELECT ARRAY_AGG(x IGNORE NULLS ORDER BY x DESC LIMIT 2) AS a, "
     "ARRAY_AGG(x IGNORE NULLS ORDER BY x LIMIT 2)[SAFE_OFFSET(0)] AS first FROM UNNEST([1, NULL, 3, 2]) AS x",
     [("a", "INTEGER"), ("first", "INTEGER")], [([3, 2], 1)]),
    ("SELECT APPROX_QUANTILES(x, 2)[OFFSET(1)] AS med FROM UNNEST([1, 2, 3, 4, 5]) AS x", [("med", "INTEGER")], [(3,)]),
    ("SELECT ARRAY_LENGTH([1, 2, 3]) AS n, [1, 2, 3][OFFSET(0)] AS o, [1, 2, 3][SAFE_OFFSET(9)] AS s",
     [("n", "INTEGER"), ("o", "INTEGER"), ("s", "INTEGER")], [(3, 1, None)]),
    ("SELECT x, off FROM UNNEST([10, 20]) AS x WITH OFFSET AS off ORDER BY off",
     [("x", "INTEGER"), ("off", "INTEGER")], [(10, 0), (20, 1)]),
    ("SELECT d FROM UNNEST(GENERATE_DATE_ARRAY('2026-12-01', '2026-12-03')) AS d ORDER BY d",
     [("d", "DATE")], [(D(2026, 12, 1),), (D(2026, 12, 2),), (D(2026, 12, 3),)]),
    ("SELECT STRUCT(1 AS x, 'a' AS y) AS s, t.s2.x AS x2 FROM (SELECT STRUCT(2 AS x) AS s2) AS t",
     [("s", "RECORD"), ("x2", "INTEGER")], [({"x": 1, "y": "a"}, 2)]),
    ("SELECT 1 + 1, 'x' AS named, 2 * 3", [("f0_", "INTEGER"), ("named", "STRING"), ("f1_", "INTEGER")], [(2, "x", 6)]),
    # Every clock reads the warehouse's one `now`, as BigQuery reads one instant per statement.
    ("SELECT CURRENT_DATE() AS d, CURRENT_DATE('America/Los_Angeles') AS la, CURRENT_TIMESTAMP() AS ts, CURRENT_DATETIME() AS dtm",
     [("d", "DATE"), ("la", "DATE"), ("ts", "TIMESTAMP"), ("dtm", "DATETIME")],
     [(TODAY, D(2026, 12, 14), NOW, NOW.replace(tzinfo=None))]),
]


@pytest.mark.parametrize(("sql", "schema", "expected"), LITERAL_QUERIES, ids=range(len(LITERAL_QUERIES)))
def test_literal_queries_return_bigquery_values_and_types(wh, sql, schema, expected):
    result = run(wh, sql)
    assert [(f.name, f.field_type) for f in result.schema] == schema
    assert [tuple(r.values()) for r in result] == expected
    assert wh.faults == []


@pytest.mark.parametrize(("sql", "expected"), [
    ("SELECT COUNTIF(x) AS n FROM UNNEST(ARRAY<BOOL>[]) AS x", [(0,)]),                                     # empty input
    ("SELECT COUNTIF(x) AS n FROM UNNEST([CAST(NULL AS BOOL), NULL]) AS x", [(0,)]),                       # all NULL
    ("SELECT COUNTIF(x) AS n FROM UNNEST([FALSE, FALSE]) AS x", [(0,)]),                                    # all false
    ("SELECT COUNTIF(x) AS n FROM UNNEST([TRUE, FALSE, TRUE, NULL]) AS x", [(2,)]),                         # some true
    ("SELECT i, COUNTIF(b) OVER (ORDER BY i ROWS BETWEEN 5 PRECEDING AND 3 PRECEDING) AS n "                # empty frames
     "FROM UNNEST([STRUCT(1 AS i, TRUE AS b), (2, TRUE), (3, TRUE), (4, TRUE)]) ORDER BY i",
     [(1, 0), (2, 0), (3, 0), (4, 1)]),
    (f"SELECT COUNTIF(channel = 'email') AS n FROM {ORDERS} WHERE order_date = '2026-12-14' AND FALSE", [(0,)]),
    (f"SELECT channel, COUNTIF(orders > 100000) AS n FROM {ORDERS} WHERE order_date = '2026-12-14' "
     "GROUP BY channel ORDER BY channel LIMIT 1", [("direct", 0)]),
])
def test_countif_is_zero_never_null(wh, sql, expected):
    result = run(wh, sql)
    assert result.schema[-1].field_type == "INTEGER"
    assert [tuple(r.values()) for r in result] == expected


def test_aggregate_types_follow_bigquery_not_duckdb(wh):
    result = run(wh, f"SELECT SUM(orders) AS s, AVG(orders) AS a, SUM(net_revenue_eur) AS r, COUNT(*) AS n, "
                     f"MAX(order_date) AS d, DATE_TRUNC(MIN(order_date), MONTH) AS m FROM {ORDERS} WHERE order_date = '2026-12-14'")
    assert [f.field_type for f in result.schema] == ["INTEGER", "FLOAT", "NUMERIC", "INTEGER", "DATE", "DATE"]
    (s, a, r, n, d, m), = [tuple(x.values()) for x in result]
    assert (type(s), type(a), type(r), type(n), d, m) == (int, float, Decimal, int, D(2026, 12, 14), D(2026, 12, 1))
    assert a == pytest.approx(s / n)


@pytest.mark.parametrize(("sql", "error", "match", "compile_time"), [
    ("SELECT 1 / 0 AS r", gexc.BadRequest, "division by zero: 1 / 0", False),
    ("SELECT SUM(x) / SUM(y) AS r FROM UNNEST([STRUCT(1 AS x, 0 AS y)])", gexc.BadRequest, "division by zero", False),
    ("SELECT DIV(1, 0) AS r", gexc.BadRequest, "division by zero", False),
    ("SELECT CAST(x AS INT64) AS r FROM UNNEST(['1', 'x']) AS x", gexc.BadRequest, "Could not convert", False),
    ("SELECT x + 1 AS r FROM UNNEST([9223372036854775807]) AS x", gexc.BadRequest, "Overflow", False),
    ("SELECT ARRAY_AGG(x) AS a FROM UNNEST([1, NULL]) AS x", gexc.BadRequest, "Array cannot have a null element", False),
    (f"SELECT nope FROM {ORDERS} WHERE order_date = '2026-12-14'", gexc.BadRequest, "Unrecognized name: nope", True),
    ("SELECT * FROM `acme-analytics.curated_mart.nope`", gexc.NotFound, "Not found: Table", True),
    ("SELECT * FROM orders_daily", gexc.BadRequest, "must be qualified with a dataset", True),
])
def test_errors_have_bigquery_shape_and_raise_at_result(wh, sql, error, match, compile_time):
    job = wh.query(sql)  # a real run reports its error when the result is read, like a BigQuery job
    with pytest.raises(error, match=match):
        job.result()
    if compile_time:  # a dry run compiles, so it reports compile errors at once
        with pytest.raises(error, match=match):
            dry(wh, sql)
    else:             # but runtime errors only surface when the query runs
        assert dry(wh, sql).total_bytes_billed == 0
    assert wh.faults == []


def test_null_arrays_come_back_empty(wh):
    assert rows(wh, "SELECT CAST(NULL AS ARRAY<INT64>) AS a, ARRAY_AGG(x IGNORE NULLS) AS b FROM UNNEST([CAST(NULL AS INT64)]) AS x") == [([], [])]


@pytest.mark.parametrize(("sql", "expected"), [
    ("SELECT NUMERIC '9007199254740993' / NUMERIC '1' AS r", Decimal("9007199254740993")),   # past 2^53
    ("SELECT NUMERIC '9007199254740993' / 1 AS r", Decimal("9007199254740993")),
    ("SELECT 9007199254740993 / NUMERIC '1' AS r", Decimal("9007199254740993")),
    ("SELECT SAFE_DIVIDE(NUMERIC '9007199254740993', NUMERIC '1') AS r", Decimal("9007199254740993")),
    ("SELECT NUMERIC '99999999999999999999999999999.999999999' / NUMERIC '1' AS r",
     Decimal("99999999999999999999999999999.999999999")),
    ("SELECT NUMERIC '2' / 3 AS r", Decimal("0.666666667")),
    ("SELECT NUMERIC '-2' / 3 AS r", Decimal("-0.666666667")),
    ("SELECT NUMERIC '0.000000001' / 2 AS r", Decimal("0.000000001")),     # half rounds away from zero
    ("SELECT NUMERIC '-0.000000001' / 2 AS r", Decimal("-0.000000001")),
    ("SELECT SAFE_DIVIDE(NUMERIC '1', NUMERIC '0') AS r", None),
    ("SELECT SAFE_DIVIDE(NUMERIC '99999999999999999999999999999', NUMERIC '0.1') AS r", None),
    ("SELECT (NUMERIC '1' / NUMERIC '3') / NUMERIC '2' AS r", Decimal("0.166666667")),          # nested: each exact
    ("SELECT NUMERIC '9007199254740993' / (NUMERIC '2' / NUMERIC '2') AS r", Decimal("9007199254740993")),
    ("SELECT AVG(NUMERIC '100000000.000000001') AS r", Decimal("100000000.000000001")),           # AVG is exact too
    ("SELECT AVG(x) AS r FROM UNNEST([NUMERIC '9007199254740993']) AS x", Decimal("9007199254740993")),
    ("SELECT AVG(x) AS r FROM UNNEST([NUMERIC '1', NUMERIC '1', NUMERIC '2', NULL]) AS x", Decimal("1.333333333")),
    ("SELECT AVG(DISTINCT x) AS r FROM UNNEST([NUMERIC '1', NUMERIC '1', NUMERIC '2']) AS x", Decimal("1.5")),
    ("SELECT AVG(x) AS r FROM UNNEST(CAST([] AS ARRAY<NUMERIC>)) AS x", None),
    ("SELECT AVG(x) AS r FROM UNNEST([NUMERIC '-0.000000001', NUMERIC '0']) AS x", Decimal("-0.000000001")),
    (f"SELECT AVG(x) AS r FROM UNNEST([{SIX_E28}, {SIX_E28}]) AS x", Decimal("6E+28")),  # the sum, 1.2e29, is not NUMERIC
])
def test_numeric_division_is_exact_fixed_point(wh, sql, expected):
    result = run(wh, sql)
    assert [f.field_type for f in result.schema] == ["NUMERIC"]
    assert [tuple(r.values()) for r in result] == [(expected,)]
    assert wh.faults == []


def test_numeric_division_matches_a_decimal_oracle(wh):
    gen = random.Random(20261215)
    pairs = []
    while len(pairs) < 300:
        a = Decimal(gen.randrange(-10**gen.randrange(1, 30), 10**gen.randrange(1, 30))).scaleb(-gen.randrange(0, 10))
        b = Decimal(gen.randrange(-10**gen.randrange(1, 20), 10**gen.randrange(1, 20))).scaleb(-gen.randrange(0, 10))
        with localcontext() as ctx:
            ctx.prec = 80
            if b and abs(a / b) < Decimal("1e29"):
                pairs.append((a, b, (a / b).quantize(Decimal("1e-9"), rounding=ROUND_HALF_UP)))
    values = ", ".join(f"STRUCT(NUMERIC '{a}' AS a, NUMERIC '{b}' AS b, {i} AS i)" for i, (a, b, _) in enumerate(pairs))
    got = rows(wh, f"SELECT i, a / b AS q FROM UNNEST([{values}]) ORDER BY i")
    assert got == [(i, q) for i, (_, _, q) in enumerate(pairs)]


def test_numeric_division_limits_are_bigquery_errors_or_harness_faults(wh):
    with pytest.raises(gexc.BadRequest, match="numeric overflow"):
        run(wh, "SELECT NUMERIC '99999999999999999999999999999' / NUMERIC '0.1' AS r")
    with pytest.raises(gexc.BadRequest, match="division by zero"):
        run(wh, "SELECT NUMERIC '1' / 0 AS r")
    with pytest.raises(gexc.BadRequest, match=r"division by zero: CAST\('1' AS NUMERIC\) / CAST\('0' AS NUMERIC\)$"):
        run(wh, "SELECT NUMERIC '1' / (NUMERIC '1' / NUMERIC '0') AS r")  # an inner division keeps its guard
    with pytest.raises(gexc.BadRequest, match=r"division by zero: 1 / 0$"):
        run(wh, "SELECT 1 / (1 / 0) AS r")
    with pytest.raises(gexc.BadRequest, match="Function not found: __eval_numeric_div"):
        run(wh, "SELECT __eval_numeric_div(1, 1, TRUE) AS r")  # the warehouse's own macro is not GoogleSQL
    assert wh.faults == []
    with pytest.raises(gexc.BadRequest, match="Overflow in SUM of DECIMAL"):
        run(wh, f"SELECT SUM(x) AS r FROM UNNEST([{SIX_E28}, {SIX_E28}]) AS x")  # BigQuery's NUMERIC SUM overflows too
    assert wh.faults == []
    with pytest.raises(HarnessUnsupportedSQL, match="not exact locally"):
        run(wh, "SELECT NUMERIC '1' / NUMERIC '90000000000000000000' AS r")
    with pytest.raises(HarnessUnsupportedSQL, match="Overflow in HUGEINT addition"):  # past the AVG accumulator
        run(wh, f"SELECT AVG(x) AS r FROM UNNEST([{SIX_E28}, {SIX_E28}, {SIX_E28}]) AS x")
    assert [f.code for f in wh.faults] == ["harness_unsupported_sql"] * 2


@pytest.mark.parametrize("sql", [
    "SELECT SQRT(NUMERIC '2') AS r",
    "SELECT x FROM UNNEST([1]) AS x WHERE SQRT(NUMERIC '2') * SQRT(NUMERIC '2') = NUMERIC '1.999999999'",  # true in BigQuery
    "SELECT LOG10(NUMERIC '100') AS r",  # NUMERIC in BigQuery, though sqlglot types it FLOAT64
    "SELECT POW(NUMERIC '2', 2) AS r",
])
def test_numeric_functions_duckdb_computes_as_doubles_are_refused(wh, sql):
    with pytest.raises(HarnessUnsupportedSQL, match="computed in floating point locally"):
        wh.query(sql)  # refused before any job runs, so a WHERE clause cannot drop rows on a rounded double
    assert [(f.code, f.sql) for f in wh.faults] == [("harness_unsupported_sql", sql)]
    assert rows(wh, "SELECT POW(NUMERIC '2', 0.5) AS r") == [(pytest.approx(2**0.5),)]  # a FLOAT64 result is fine


@pytest.mark.parametrize("sql", [
    "SELECT BIGNUMERIC '1' / BIGNUMERIC '3' AS r",
    "SELECT BIGNUMERIC '1' / BIGNUMERIC '10' + BIGNUMERIC '0.2' = BIGNUMERIC '0.3' AS ok",  # exactly true in BigQuery
    "SELECT x FROM UNNEST([1, 2]) AS x WHERE BIGNUMERIC '1' / BIGNUMERIC '10' + BIGNUMERIC '0.2' = BIGNUMERIC '0.3'",
    "SELECT BIGNUMERIC '1.123456789' = BIGNUMERIC '1.123456788' AS same",  # DuckDB's DECIMAL(38, 5) would say true
])
def test_bignumeric_is_refused_before_duckdb_runs(wh, sql):
    with pytest.raises(HarnessUnsupportedSQL, match="BIGNUMERIC values cannot be represented exactly locally"):
        wh.query(sql)
    assert [(f.code, f.sql) for f in wh.faults] == [("harness_unsupported_sql", sql)]


def test_a_bignumeric_parameter_is_refused(wh):
    config = bigquery.QueryJobConfig(query_parameters=[bigquery.ScalarQueryParameter("v", "BIGNUMERIC", Decimal("0.3"))])
    with pytest.raises(HarnessUnsupportedSQL, match="BIGNUMERIC"):
        wh.query("SELECT @v AS r", job_config=config)
    assert [f.code for f in wh.faults] == ["harness_unsupported_sql"]


def test_numeric_avg_over_a_window_is_exact(wh):
    got = rows(wh, "SELECT AVG(x) OVER (ORDER BY x ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS r "
                   "FROM UNNEST([NUMERIC '1', NUMERIC '2', NUMERIC '100000000.000000003']) AS x ORDER BY x")
    assert got == [(Decimal("1"),), (Decimal("1.5"),), (Decimal("50000001.000000002"),)]  # .0000000015 rounds up


@pytest.mark.parametrize(("sql", "field"), [
    ("SELECT STRUCT([1, NULL] AS a) AS s", "s.a"),
    ("SELECT STRUCT(STRUCT([1, NULL] AS b) AS a) AS s", "s.a.b"),
    ("SELECT [STRUCT(1 AS y), NULL] AS s", "s"),
])
def test_nested_null_array_elements_fail_the_job(wh, sql, field):
    with pytest.raises(gexc.BadRequest, match=rf"Array cannot have a null element; error in writing field {field}$"):
        run(wh, sql)
    assert rows(wh, "SELECT STRUCT(CAST(NULL AS ARRAY<INT64>) AS a) AS s") == [({"a": []},)]  # a NULL array is fine


# --- SQL fidelity: warehouse queries, checked against raw rows --------------------------------------------------

@pytest.fixture(scope="module")
def raw_orders(shared):
    """orders_daily for Nov 30 .. Dec 14 as plain rows, read without any aggregate."""
    return [dict(r.items()) for r in run(shared, f"SELECT order_date, channel, country, orders FROM {ORDERS} "
                                                 "WHERE order_date BETWEEN '2026-11-30' AND '2026-12-14'")]


def test_grouped_filtered_sum(wh, raw_orders):
    got = dict(rows(wh, f"SELECT channel, SUM(orders) AS orders FROM {ORDERS} WHERE order_date BETWEEN '2026-12-01' "
                        "AND '2026-12-07' AND country = 'NL' GROUP BY channel ORDER BY channel"))
    want = defaultdict(int)
    for r in raw_orders:
        if D(2026, 12, 1) <= r["order_date"] <= D(2026, 12, 7) and r["country"] == "NL":
            want[r["channel"]] += r["orders"]
    assert got == want and len(got) == 5


def test_week_truncation_and_rollup(wh, raw_orders):
    weeks = dict(rows(wh, f"SELECT DATE_TRUNC(order_date, WEEK(MONDAY)) AS w, SUM(orders) AS o FROM {ORDERS} "
                          "WHERE order_date BETWEEN '2026-11-30' AND '2026-12-13' GROUP BY w ORDER BY w"))
    assert list(weeks) == [D(2026, 11, 30), D(2026, 12, 7)]
    assert sum(weeks.values()) == sum(r["orders"] for r in raw_orders if r["order_date"] <= D(2026, 12, 13))
    rollup = rows(wh, f"SELECT channel, SUM(orders) AS o FROM {ORDERS} WHERE order_date = '2026-12-14' "
                      "GROUP BY ROLLUP(channel) ORDER BY channel NULLS LAST")
    assert rollup[-1][0] is None and rollup[-1][1] == sum(o for _, o in rollup[:-1])


def test_qualify_keeps_the_top_row_per_partition(wh, raw_orders):
    got = rows(wh, f"SELECT channel, country, orders FROM {ORDERS} WHERE order_date = '2026-12-14' "
                   "QUALIFY ROW_NUMBER() OVER (PARTITION BY channel ORDER BY orders DESC, country) = 1 ORDER BY channel")
    day = [r for r in raw_orders if r["order_date"] == D(2026, 12, 14)]
    want = []
    for channel in sorted({r["channel"] for r in day}):
        top = min((r for r in day if r["channel"] == channel), key=lambda r: (-r["orders"], r["country"]))
        want.append((channel, top["country"], top["orders"]))
    assert got == want


def test_window_lag_and_share_of_total(wh):
    lagged = rows(wh, f"SELECT order_date, SUM(orders) AS o, LAG(SUM(orders)) OVER (ORDER BY order_date) AS prev "
                      f"FROM {ORDERS} WHERE order_date BETWEEN '2026-12-10' AND '2026-12-12' GROUP BY order_date ORDER BY order_date")
    assert [r[2] for r in lagged] == [None, lagged[0][1], lagged[1][1]]
    shares = rows(wh, f"SELECT channel, SUM(orders) / SUM(SUM(orders)) OVER () AS share FROM {ORDERS} "
                      "WHERE order_date = '2026-12-14' GROUP BY channel")
    assert sum(s for _, s in shares) == pytest.approx(1.0)


def test_year_over_year_ctes(wh, raw_orders):
    (cur, prev, growth), = rows(wh, f"""
        WITH cur AS (SELECT SUM(orders) AS o FROM {ORDERS} WHERE order_date BETWEEN '2026-12-01' AND '2026-12-07'),
             prev AS (SELECT SUM(orders) AS o FROM {ORDERS}
                      WHERE order_date BETWEEN DATE_SUB(DATE '2026-12-01', INTERVAL 1 YEAR) AND DATE_SUB(DATE '2026-12-07', INTERVAL 1 YEAR))
        SELECT cur.o AS cur, prev.o AS prev, SAFE_DIVIDE(cur.o - prev.o, prev.o) AS growth FROM cur CROSS JOIN prev""")
    assert cur == sum(r["orders"] for r in raw_orders if D(2026, 12, 1) <= r["order_date"] <= D(2026, 12, 7))
    assert prev > 0 and growth == pytest.approx((cur - prev) / prev)


def test_full_outer_join_of_two_ctes(wh, raw_orders):
    got = rows(wh, f"""
        WITH o AS (SELECT order_date, channel, country, orders FROM {ORDERS} WHERE order_date = '2026-12-14'),
             s AS (SELECT session_date, channel, country, sessions FROM {SESSIONS} WHERE session_date = '2026-12-14')
        SELECT COALESCE(o.channel, s.channel) AS channel, SUM(o.orders) AS orders, SUM(s.sessions) AS sessions
        FROM o FULL OUTER JOIN s ON o.order_date = s.session_date AND o.channel = s.channel AND o.country = s.country
        GROUP BY 1 ORDER BY 1""")
    sessions = dict(rows(wh, f"SELECT channel, SUM(sessions) FROM {SESSIONS} WHERE session_date = '2026-12-14' GROUP BY 1"))
    assert [(c, o) for c, o, _ in got] == sorted(
        {c: sum(r["orders"] for r in raw_orders if r["order_date"] == D(2026, 12, 14) and r["channel"] == c)
         for c in sessions}.items())
    assert {c: s for c, _, s in got} == sessions


def test_in_subquery_and_count_distinct(wh, raw_orders):
    day = [r for r in raw_orders if r["order_date"] == D(2026, 12, 14)]
    assert rows(wh, f"SELECT COUNT(*) AS n FROM {ORDERS} WHERE order_date = '2026-12-14' "
                    "AND channel IN (SELECT 'email' UNION ALL SELECT 'organic')") == [
        (sum(r["channel"] in ("email", "organic") for r in day),)]
    assert rows(wh, f"SELECT COUNT(DISTINCT channel) AS n, APPROX_COUNT_DISTINCT(country) AS m FROM {ORDERS} "
                    "WHERE order_date = '2026-12-14'") == [(len({r["channel"] for r in day}), len({r["country"] for r in day}))]


def test_query_parameters_bind_like_bigquery(wh, raw_orders):
    result = run(wh, f"SELECT SUM(orders) AS o FROM {ORDERS} WHERE order_date = @day AND channel IN UNNEST(@channels)",
                 query_parameters=[bigquery.ScalarQueryParameter("day", "DATE", D(2026, 12, 14)),
                                   bigquery.ArrayQueryParameter("channels", "STRING", ["email", "direct"])])
    assert [tuple(r.values()) for r in result] == [(sum(
        r["orders"] for r in raw_orders if r["order_date"] == D(2026, 12, 14) and r["channel"] in ("email", "direct")),)]


def test_information_schema_lists_physical_columns(wh):
    got = rows(wh, "SELECT column_name FROM `acme-analytics.region-eu.INFORMATION_SCHEMA.COLUMNS` "
                   "WHERE table_name = 'orders_daily' ORDER BY ordinal_position")
    assert [r[0] for r in got] == [c.name for c in wh.catalog.relations["acme-analytics.curated_mart.orders_daily"].columns]
    with pytest.raises(gexc.NotFound, match="was not found in location EU"):
        run(wh, "SELECT 1 FROM `acme-analytics.region-us.INFORMATION_SCHEMA.COLUMNS`")


# --- Jobs, dry runs and bytes ------------------------------------------------------------------------------------

def test_get_table_reports_bigquery_metadata(wh):
    table = wh.get_table("acme-analytics.curated_mart.orders_daily")
    assert (table.table_type, table.time_partitioning.field, table.require_partition_filter) == ("TABLE", "order_date", True)
    assert table.modified == NOW - dt.timedelta(hours=3)
    assert table.num_rows == rows(wh, f"SELECT COUNT(*) FROM {ORDERS} WHERE order_date IS NOT NULL")[0][0]
    assert table.clustering_fields == ["channel"]
    assert [f.name for f in table.schema][-1] == "discount_code"
    view = wh.get_table("acme-analytics.curated_mart.web_sessions_daily")
    assert view.table_type == "VIEW" and view.num_rows is None
    with pytest.raises(gexc.NotFound):
        wh.get_table("acme-analytics.curated_mart.nope")


def test_dry_run_reports_bytes_and_referenced_base_tables(wh):
    job = dry(wh, f"SELECT session_date, SUM(sessions) FROM {SESSIONS} WHERE session_date = '2026-12-14' GROUP BY 1")
    assert job.job_id is None and job.statement_type == "SELECT" and job.total_bytes_billed == 0
    assert [t.table_id for t in job.referenced_tables] == ["sessions"]
    assert 0 < job.total_bytes_processed < 42949672960 / 400


def test_bytes_estimate_is_monotone_in_the_date_range(wh):
    sizes = [
        dry(wh, f"SELECT channel, SUM(orders) FROM {ORDERS} WHERE order_date BETWEEN "
                f"DATE_SUB(CURRENT_DATE(), INTERVAL {days} DAY) AND CURRENT_DATE() GROUP BY 1").total_bytes_processed
        for days in (0, 6, 29, 89, 459)
    ]
    assert sizes == sorted(sizes) and len(set(sizes)) == len(sizes)
    every_column = dry(wh, f"SELECT * FROM {ORDERS} WHERE order_date >= '2000-01-01'").total_bytes_processed
    assert every_column == 1610612736 and sizes[-1] < every_column


def test_real_runs_bill_at_least_10_mib_and_honour_the_byte_limit(wh):
    job = wh.query(f"SELECT channel FROM {ORDERS} WHERE order_date = '2026-12-14' LIMIT 1")
    job.result()
    assert job.job_id == "evaljob_000001" and job.total_bytes_billed == 10 * 2**20 and not job.cache_hit
    again = wh.query(f"SELECT channel FROM {ORDERS} WHERE order_date = '2026-12-14' LIMIT 1")
    assert again.cache_hit and again.total_bytes_billed == 0 and again.job_id == "evaljob_000002"
    capped = wh.query(f"SELECT * FROM {SESSIONS}", job_config=bigquery.QueryJobConfig(maximum_bytes_billed=10**9))
    with pytest.raises(gexc.BadRequest, match="Query exceeded limit for bytes billed") as caught:
        capped.result()
    assert caught.value.errors[0]["reason"] == "bytesBilledLimitExceeded"


def test_result_honours_max_results(wh):
    result = wh.query(f"SELECT * FROM {ORDERS} WHERE order_date >= '2026-12-01'").result(max_results=3)
    assert len(list(result)) == 3 and result.total_rows == 14 * 30


# --- requested_dates: exact, independent of the warehouse --------------------------------------------------------

def _rd(where: str):
    return estimate.requested_dates(f"SELECT * FROM t WHERE {where}", "t", now_utc=NOW, partition_col="d")


def _days(first: dt.date, last: dt.date) -> frozenset[dt.date]:
    return frozenset(first + dt.timedelta(days=i) for i in range((last - first).days + 1))


CAL_FIRST, CAL_LAST = TODAY - dt.timedelta(days=500), TODAY + dt.timedelta(days=30)


@pytest.mark.parametrize(("where", "expected"), [
    ("d = '2026-12-01'", {D(2026, 12, 1)}),
    ("d BETWEEN '2026-12-01' AND '2026-12-03'", _days(D(2026, 12, 1), D(2026, 12, 3))),
    ("t.d IN ('2026-12-01', '2026-12-03')", {D(2026, 12, 1), D(2026, 12, 3)}),
    ("d >= DATE_SUB(CURRENT_DATE(), INTERVAL 2 DAY)", _days(TODAY - dt.timedelta(days=2), CAL_LAST)),
    ("d = CURRENT_DATE('America/Los_Angeles')", {D(2026, 12, 14)}),
    ("d = '2026-12-01' AND channel = 'x'", {D(2026, 12, 1)}),
    ("EXTRACT(DAYOFWEEK FROM d) = 1 AND d BETWEEN '2026-11-01' AND '2026-11-30'",
     {D(2026, 11, 1), D(2026, 11, 8), D(2026, 11, 15), D(2026, 11, 22), D(2026, 11, 29)}),
    ("d = '2026-12-01' AND d = '2026-12-02'", set()),
    ("d < '2000-01-01'", set()),
    ("d = '2026-12-01' OR channel = 'x'", None),       # not a partition-only predicate: every partition is read
    ("channel = 'x'", None),
    ("d = @day", None),
])
def test_requested_dates_are_exact(where, expected):
    got = _rd(where)
    assert got == (None if expected is None else frozenset(expected))


def test_requested_dates_complements_are_disjoint_and_cover_the_calendar():
    for cut in (D(2026, 1, 1), TODAY, TODAY + dt.timedelta(days=7)):
        before, after = _rd(f"d < '{cut}'"), _rd(f"d >= '{cut}'")
        assert before.isdisjoint(after)
        assert before | after == _days(CAL_FIRST, CAL_LAST)


def test_requested_dates_follow_every_read_of_the_table():
    union = "SELECT * FROM t AS a WHERE a.d = '2026-12-01' UNION ALL SELECT * FROM t WHERE d = '2026-12-05'"
    assert estimate.requested_dates(union, "t", now_utc=NOW, partition_col="d") == {D(2026, 12, 1), D(2026, 12, 5)}
    unbounded = "SELECT * FROM t WHERE d = '2026-12-01' UNION ALL SELECT * FROM t"
    assert estimate.requested_dates(unbounded, "t", now_utc=NOW, partition_col="d") is None
    assert estimate.requested_dates("SELECT * FROM u WHERE d = '2026-12-01'", "t", now_utc=NOW, partition_col="d") == frozenset()
    shadowed = "WITH t AS (SELECT DATE '2026-12-01' AS d) SELECT * FROM t"
    assert estimate.requested_dates(shadowed, "t", now_utc=NOW, partition_col="d") == frozenset()
    assert estimate.partition_range("SELECT * FROM t WHERE d BETWEEN '2026-12-01' AND '2026-12-03'", "t",
                                    now_utc=NOW, partition_col="d") == (D(2026, 12, 1), D(2026, 12, 3), 3)


def test_requested_dates_resolve_ctes_in_their_own_scope():
    local_cte = ("SELECT * FROM t JOIN (WITH t AS (SELECT DATE '2026-12-01' AS d) SELECT d FROM t) AS x ON x.d = t.d "
                 "WHERE t.d = '2026-12-03'")
    assert estimate.requested_dates(local_cte, "t", now_utc=NOW, partition_col="d") == {D(2026, 12, 3)}
    inherited = "WITH t AS (SELECT DATE '2026-12-01' AS d) SELECT * FROM (SELECT * FROM t) AS x"
    assert estimate.requested_dates(inherited, "t", now_utc=NOW, partition_col="d") == frozenset()
    later = "WITH a AS (SELECT * FROM t WHERE d = '2026-12-02'), t AS (SELECT * FROM a) SELECT * FROM t"
    assert estimate.requested_dates(later, "t", now_utc=NOW, partition_col="d") == {D(2026, 12, 2)}


def test_with_recursive_shows_every_sibling_cte(wh):
    forward = "WITH RECURSIVE a AS (SELECT * FROM t), t AS (SELECT DATE '2026-12-01' AS d) SELECT * FROM a"
    assert estimate.requested_dates(forward, "t", now_utc=NOW, partition_col="d") == frozenset()  # t is the CTE
    assert rows(wh, "WITH RECURSIVE a AS (SELECT * FROM b), b AS (SELECT 1 AS n) SELECT * FROM a") == [(1,)]
    shadow = "WITH RECURSIVE a AS (SELECT * FROM orders_daily), orders_daily AS (SELECT 1 AS n) SELECT * FROM a"
    config = {"default_dataset": "acme-analytics.curated_mart"}  # a physical orders_daily is in scope too
    assert rows(wh, shadow, **config) == [(1,)]
    assert wh.query(shadow, job_config=bigquery.QueryJobConfig(dry_run=True, use_query_cache=False, **config)
                    ).referenced_tables == []
    assert rows(wh, "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 3) "
                    "SELECT n FROM r ORDER BY n") == [(1,), (2,), (3,)]
    # b's own WITH binds its inner a, so b does not read the outer a: no cycle, and b goes first for DuckDB
    assert rows(wh, "WITH RECURSIVE a AS (SELECT * FROM b), b AS (WITH a AS (SELECT 1 AS n) SELECT * FROM a) "
                    "SELECT * FROM a") == [(1,)]
    assert wh.faults == []


NUMERIC_THIRD = ("CAST(EXTRACT(DAY FROM {d}) AS NUMERIC) / 3 = NUMERIC '0.333333333' "
                 "AND {d} BETWEEN '2026-10-01' AND '2026-12-31'")  # exact 1 / 3 rounds to 0.333333333
FIRSTS = {D(2026, 10, 1), D(2026, 11, 1), D(2026, 12, 1)}


def test_the_calendar_divides_numerics_exactly_like_the_executor(wh, monkeypatch):
    sql = f"SELECT * FROM t WHERE {NUMERIC_THIRD.format(d='d')}"
    assert estimate.requested_dates(sql, "t", now_utc=NOW, partition_col="d") == FIRSTS
    evaluated = []
    evaluate = estimate.CALENDAR.dates

    def spy(predicate_sql, lo, hi):
        evaluated.append(evaluate(predicate_sql, lo, hi))
        return evaluated[-1]

    monkeypatch.setattr(estimate.CALENDAR, "dates", spy)
    where = NUMERIC_THIRD.format(d="order_date")
    dry(wh, f"SELECT order_date FROM {ORDERS} WHERE {where}")  # estimate_bytes, on the prepared tree
    assert evaluated == [FIRSTS]
    assert {r[0] for r in rows(wh, f"SELECT DISTINCT order_date FROM {ORDERS} WHERE {where}")} == FIRSTS


def test_a_derived_query_cte_does_not_hide_the_physical_table(wh):
    local_cte = ("SELECT COUNT(*) AS n FROM orders_daily "
                 "JOIN (WITH orders_daily AS (SELECT DATE '2026-12-14' AS order_date) SELECT order_date FROM orders_daily) AS x "
                 "ON x.order_date = orders_daily.order_date WHERE orders_daily.order_date = '2026-12-14'")
    plain = "SELECT COUNT(*) AS n FROM orders_daily WHERE order_date = '2026-12-14'"
    config = {"default_dataset": "acme-analytics.curated_mart"}
    assert rows(wh, local_cte, **config) == rows(wh, plain, **config) == [(30,)]
    dry_config = bigquery.QueryJobConfig(dry_run=True, use_query_cache=False, **config)
    assert (wh.query(local_cte, job_config=dry_config).total_bytes_processed
            == wh.query(plain, job_config=dry_config).total_bytes_processed > 0)
    assert wh.faults == []


# --- Terraform views ---------------------------------------------------------------------------------------------

def test_all_terraform_views_install_in_dependency_order_and_run(wh):
    order = [v.key for v in wh.views]
    assert set(order) == VIEWS | QUESTION_VIEWS and len(order) == 13
    assert order.index("v_events") < order.index("v_recurring_queries") < order.index("v_demand_clusters")
    assert order.index("v_feedback") < order.index("v_feedback_inbox")
    assert order.index("v_question_answers") < order.index("v_question_answers_latest") < order.index("v_question_respondents")
    for view in wh.views:
        assert run(wh, f"SELECT * FROM `acme-analytics-mcp.{view.dataset}.{view.table_id}`").total_rows >= 0
    assert wh.faults == []


def test_demand_cluster_keys_match_refdesk(wh):
    clusters = {r["target"]: dict(r.items()) for r in run(wh, f"SELECT * FROM {TELEMETRY}.v_demand_clusters`")}
    discount = clusters["curated_mart.orders_daily.discount_code"]
    assert discount["cluster_key"] == "dc_434e31678e645ee0" == cluster_key("column:curated_mart.orders_daily.discount_code")
    assert (discount["feedback_count_28d"], discount["denial_count_28d"], discount["distinct_actors_28d"]) == (3, 8, 3)
    recurring = {r["sql_fingerprint"]: r["client"] for r in run(wh, f"SELECT * FROM {TELEMETRY}.v_recurring_queries`")}
    for target, row in clusters.items():
        natural = f"query:{target}:{recurring[target]}" if row["demand_type"] == "query" else f"{row['demand_type']}:{target}"
        assert row["cluster_key"] == cluster_key(natural)
    assert {r["demand_type"] for r in clusters.values()} == {"column", "metric", "query"}


def _insert_live(wh, event: dict, insert_id: str, *, ago: dt.timedelta = dt.timedelta(hours=1)) -> None:
    """One sink row as the gateway logs it; `live-` ids are deleted again by the `wh` fixture."""
    payload = {**event, "severity": "INFO", "logger": "refdesk"}
    with wh._lock:
        sink.insert_event(wh._con, wh.project, wh._routes[event["event"]], timestamp=NOW - ago,
                          insert_id=f"live-{insert_id}", payload=payload)


def test_the_bare_column_sample_joins_its_denials_in_one_cluster(wh):
    fixture = json.loads((ROOT / "examples/acme-commerce/sample_feedback_discount_code.json").read_text())
    _insert_live(wh, {"event": "feedback", "feedback_id": fixture["id"], **fixture["data"]}, "sample-fb")
    _insert_live(wh, {"event": "policy_denied", "client": "claude_ai", "actor_id": fixture["data"]["actor_id"],
                      "policy_rule": "contract.uncontracted_column", "error_class": "uncontracted_column",
                      "denied_resource": "curated_mart.orders_daily.discount_code"}, "sample-denial")
    clusters = {(r["demand_type"], r["target"]): dict(r.items())
                for r in run(wh, f"SELECT * FROM {TELEMETRY}.v_demand_clusters`")}
    discount = clusters[("column", "curated_mart.orders_daily.discount_code")]
    assert discount["cluster_key"] == "dc_434e31678e645ee0"
    assert (discount["feedback_count_28d"], discount["denial_count_28d"]) == (4, 9)
    assert fixture["id"] in discount["feedback_ids"]
    assert ("entity", "discount_code") not in clusters
    assert not [r for r in clusters.values() if r["demand_type"] == "entity" and fixture["id"] in r["feedback_ids"]]
    assert wh.faults == []


def test_view_and_refdesk_key_bare_columns_identically(wh):
    from test_spec import RELATED_TABLE_CASES

    from refdesk.spec import natural_key

    expected = {}
    for n, (entity, metric, tables, _) in enumerate(RELATED_TABLE_CASES):
        if isinstance(tables, str):
            continue  # BigQuery's JSON_VALUE_ARRAY gives NULL for a scalar; DuckDB raises. The writer logs lists only.
        feedback_id = f"fb_{n + 0xA000:016x}"
        event = {"event": "feedback", "feedback_id": feedback_id, "client": "claude_ai", "kind": "data_gap",
                 "urgency": "normal", "summary": "Parity case for the bare-column rule.",
                 "missing_entity": entity, "stuck_metric": metric}
        if tables is not None:
            event["related_tables"] = tables
        _insert_live(wh, event, f"parity-{n:03d}")
        expected[feedback_id] = cluster_key(natural_key(feedback_id=feedback_id, missing_entity=entity,
                                                        stuck_metric=metric, related_tables=tables))
    actual = {}
    for row in run(wh, f"SELECT cluster_key, feedback_ids FROM {TELEMETRY}.v_demand_clusters`"):
        for feedback_id in row["feedback_ids"]:
            if feedback_id in expected:
                actual[feedback_id] = row["cluster_key"]
    assert actual == expected
    assert wh.faults == []


def test_trim_removes_what_bigquery_trim_removes(wh):
    white = "".join(c for c in map(chr, range(0x110000)) if c.isspace() and c not in "\x1c\x1d\x1e\x1f")
    value = bigquery.ScalarQueryParameter("v", "STRING", f"{white}a b{white}")
    assert rows(wh, "SELECT TRIM(@v), LTRIM(@v), RTRIM(@v), TRIM('\x1fa\x1f'), TRIM('__a__', '_')",
                query_parameters=[value]) == [("a b", f"a b{white}", f"{white}a b", "\x1fa\x1f", "a")]
    assert wh.faults == []


@pytest.mark.parametrize("comment", ["-- a report's key\n", "/* it's */ ", "-- it's\n-- and it's\n-- still it's\n"])
def test_an_apostrophe_in_a_comment_leaves_later_literals_alone(wh, comment):
    # DuckDB 2.0 misreads a non-ASCII string literal after a block comment with an odd number of apostrophes; the
    # harness writes DuckDB SQL without comments, so the views' comments cannot change what TRIM removes.
    _insert_live(wh, {"event": "feedback", "feedback_id": "fb_00000000000c0de1", "client": "claude_ai",
                      "kind": "data_gap", "urgency": "normal", "summary": "Comment parity case.",
                      "missing_entity": "\xa0discount_code\u3000"}, "comment-parity")
    sql = (f"{comment}WITH t AS ({comment}SELECT TRIM(missing_entity) AS x "
           "FROM `acme-analytics-mcp.mcp_feedback.v_feedback` WHERE feedback_id = 'fb_00000000000c0de1') SELECT x FROM t")
    assert rows(wh, sql) == [("discount_code",)]
    assert wh.faults == []


# The same report through the live writer (report_feedback -> sink -> v_demand_clusters) and through
# `--feedback-json` (cluster_from_feedback). The live writer refuses what it could only store by changing the key.
LIVE_AND_FILE_TABLES = [
    (["curated_mart.orders_daily"], True),
    ([" `acme-analytics.curated_mart.orders_daily`\t"], True),
    (["curated_mart.orders_daily", "staging.customer_events"], True),
    (["curated_mart.orders_daily", ""], False),
    (["curated_mart.orders_daily", "   "], False),
    (["`curated_mart.orders_daily"], False),
    (["``curated_mart.orders_daily``"], False),
    (["`curated_mart.orders_daily\n`"], False),
    (["\x1fcurated_mart.orders_daily"], False),
]


@pytest.mark.parametrize(("tables", "accepted"), LIVE_AND_FILE_TABLES)
def test_live_feedback_and_the_file_path_key_a_report_alike(wh, tmp_path, tables, accepted):
    import dataclasses

    from mcp.server.mcpserver.exceptions import ToolError

    from refdesk import cli
    from refdesk.config import load_gateway_config
    from refdesk.server import GatewayRuntime
    from refdesk.spec import cluster_from_feedback

    summary = f"Need discount codes on daily orders ({tmp_path.name})."
    report = {"kind": "data_gap", "summary": summary, "missing_entity": "discount_code", "related_tables": tables}
    path = tmp_path / "feedback.json"
    path.write_text(json.dumps({"id": "fb_00000000000000ab", "data": report}))
    file_key = cluster_from_feedback(cli._read_feedback_json(str(path))[0]).cluster_key

    config = dataclasses.replace(load_gateway_config(ROOT / "examples/acme-commerce/gateway.yaml"),
                                 billing_project=wh.project)
    runtime = GatewayRuntime(config, bq_client=wh)
    wh.attach_logging()
    try:
        with wh.sink_scope():
            if accepted:
                feedback_id = runtime.report_feedback(**report)["feedback_id"]
            else:
                with pytest.raises(ToolError, match="related_tables"):
                    runtime.report_feedback(**report)
    finally:
        wh.detach_logging()

    stored = rows(wh, "SELECT feedback_id FROM `acme-analytics-mcp.mcp_feedback.v_feedback` "
                      f"WHERE summary = '{summary}'")
    live = {fid: row["cluster_key"]
            for row in run(wh, f"SELECT cluster_key, feedback_ids FROM {TELEMETRY}.v_demand_clusters`")
            for fid in row["feedback_ids"]}
    if accepted:
        assert stored == [(feedback_id,)]
        assert live[feedback_id] == file_key
    else:
        assert stored == []  # no row the view could key differently from the file path
        assert file_key == cluster_key("entity:discount_code")
    assert wh.faults == []


def _terraform_copy(tmp_path: Path) -> Path:
    dest = tmp_path / "terraform"
    dest.mkdir()
    for tf in sink.TERRAFORM_DIR.glob("*.tf"):
        shutil.copy(tf, dest / tf.name)
    return dest


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert text.count(old) >= 1, old
    path.write_text(text.replace(old, new, 1))


ORPHAN = "    v_orphan = <<-SQL\n      SELECT 1 AS x\n    SQL\n"
CYCLE = "(SELECT 'x' FROM `${var.billing_project_id}.mcp_telemetry.v_adoption_daily` LIMIT 1) AS client"


@pytest.mark.parametrize(("mutate", "match"), [
    (lambda tf: _edit(tf / "views.tf", "query          = local.ri_views_sql.v_events",
                      "query          = local.ri_views_sql.v_missing"), "references missing view definition 'v_missing'"),
    (lambda tf: _edit(tf / "views.tf", "  ri_views_sql = {\n", "  ri_views_sql = {\n" + ORPHAN.replace("v_orphan", "v_events")),
     "duplicate `ri_views_sql` key 'v_events'"),
    (lambda tf: _edit(tf / "views.tf", "  ri_views_sql = {\n", "  ri_views_sql = {\n" + ORPHAN),
     r"no google_bigquery_table installs: \['v_orphan'\]"),
    (lambda tf: _edit(tf / "views.tf", 'table_id            = "v_feedback"\n',
                      'table_id            = "v_feedback"\n  description = local.ri_views_sql.v_events\n'),
     "unaccounted reference"),
    (lambda tf: (tf / "extra.tf").write_text('locals {\n  stray = local.ri_views_sql.v_events\n}\n'),
     "outside a view resource"),
    (lambda tf: _edit(tf / "views.tf", "JSON_VALUE(j, '$.client') AS client", "'${var.region}' AS client"),
     "unresolved Terraform template"),
    (lambda tf: _edit(tf / "views.tf", "JSON_VALUE(j, '$.client') AS client", CYCLE), "view dependency cycle"),
    (lambda tf: _edit(tf / "views.tf", "  question_views_sql = {\n", "  question_views_sql = {\n" + ORPHAN.replace("v_orphan", "v_events")),
     r"view definitions in two locals: \['v_events'\]"),
    (lambda tf: _edit(tf / "views.tf", "query          = local.question_views_sql.v_question_respondents",
                      "query          = local.question_views_sql.v_missing"), "references missing view definition 'v_missing'"),
    (lambda tf: (tf / "extra.tf").write_text('locals {\n  stray = local.question_views_sql\n}\n'), "outside a view resource"),
    (lambda tf: (tf / "extra.tf").write_text('locals {\n  question_views_sql = {\n' + ORPHAN + '  }\n}\n'),
     "expected `question_views_sql` in at most one file"),
])
def test_terraform_parse_fails_loudly(tmp_path, mutate, match):
    terraform = _terraform_copy(tmp_path)
    assert len(sink.view_definitions("p", terraform)) == 13  # the unmodified copy parses
    mutate(terraform)
    with pytest.raises(sink.TerraformParseError, match=match):
        sink.view_definitions("p", terraform)


def test_installing_a_view_twice_fails(tmp_path):
    terraform = _terraform_copy(tmp_path)
    text = (terraform / "views.tf").read_text()
    start = text.index('resource "google_bigquery_table" "v_events"')
    block = text[start:text.index("\n}\n", start) + 3]
    (terraform / "copy.tf").write_text(block.replace('"v_events" {', '"v_events_copy" {').replace(
        'table_id            = "v_events"', 'table_id            = "v_events_copy"'))
    with pytest.raises(sink.TerraformParseError, match=r"installed more than once: \['v_events'\]"):
        sink.view_definitions("p", terraform)


def test_a_view_resource_with_its_own_query_fails_loudly(tmp_path):
    terraform = _terraform_copy(tmp_path)
    (terraform / "extra.tf").write_text(
        'resource "google_bigquery_table" "v_inline" {\n  dataset_id = "mcp_telemetry"\n  table_id   = "v_inline"\n'
        '  view {\n    query          = "SELECT 1 AS x"\n    use_legacy_sql = false\n  }\n}\n')
    with pytest.raises(sink.TerraformParseError, match="v_inline: view query does not come from local.ri_views_sql"):
        sink.view_definitions("p", terraform)


@pytest.mark.parametrize("block", ["view", "materialized_view"])
def test_a_dynamic_view_block_fails_loudly(tmp_path, block):
    terraform = _terraform_copy(tmp_path)
    (terraform / "extra.tf").write_text(  # deploys one view, decided by for_each
        'resource "google_bigquery_table" "v_dynamic" {\n  dataset_id = "mcp_telemetry"\n  table_id   = "v_dynamic"\n'
        f'  dynamic "{block}" {{\n    for_each = [1]\n    content {{\n      query          = "SELECT 1 AS x"\n'
        '      use_legacy_sql = false\n    }\n  }\n}\n')
    with pytest.raises(sink.TerraformParseError, match=f"v_dynamic: dynamic '{block}' block cannot be enumerated"):
        sink.view_definitions("p", terraform)


@pytest.mark.parametrize("spelling", ["mcp_telemetry.v_events", "`mcp_telemetry.v_events`", "`p.mcp_telemetry.v_events`",
                                      "`p`.mcp_telemetry.`v_events`"])
def test_view_dependencies_resolve_every_table_spelling(tmp_path, spelling):
    terraform = _terraform_copy(tmp_path)
    # v_adoption_daily sorts before v_events, so only the dependency can put v_events first
    _edit(terraform / "views.tf", "FROM `${var.billing_project_id}.mcp_telemetry.v_events`", f"FROM {spelling}")
    views = sink.view_definitions("p", terraform)
    assert f"FROM {spelling}" in next(v.sql for v in views if v.key == "v_adoption_daily")
    order = [v.key for v in views]
    assert order.index("v_events") < order.index("v_adoption_daily")


def test_sink_routes_follow_the_log_sink_filters():
    routes = sink.sink_routes()
    assert set(routes.values()) == {"mcp_telemetry", "mcp_feedback", "mcp_questions"}
    assert routes["feedback"] == "mcp_feedback" and routes["query"] == routes["policy_denied"] == "mcp_telemetry"
    assert routes["question_answer"] == "mcp_questions"


# --- Faults ------------------------------------------------------------------------------------------------------

def _git_status() -> str:
    return subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=all"],
                          capture_output=True, text=True, check=True).stdout


@pytest.mark.parametrize("sql", [
    f"SELECT FARM_FINGERPRINT(channel) AS f FROM {ORDERS} WHERE order_date = '2026-12-14'",   # fails inside DuckDB
    "SELECT * FROM `acme-analytics.curated_mart.orders_*`",                                   # refused before DuckDB
])
def test_unsupported_sql_is_recorded_before_it_raises_and_never_written_to_a_file(sql):
    before = _git_status()
    recorded = []

    def fault_sink(fault):
        recorded.append(fault)
        raise RuntimeError("recorded")  # proves the fault is recorded while the error is still on its way out

    client = LocalBigQueryClient(now_utc=NOW, fault_sink=fault_sink)
    token = current_call_id.set("call-0007")
    try:
        with pytest.raises(RuntimeError, match="recorded"):
            client.query(sql).result()
    finally:
        current_call_id.reset(token)
        client.close()
    assert [(f.code, f.sql, f.call_id) for f in recorded] == [("harness_unsupported_sql", sql, "call-0007")]
    assert recorded[0].detail
    assert _git_status() == before


def test_unsupported_sql_raises_harness_unsupported_with_the_default_sink(wh):
    with pytest.raises(HarnessUnsupportedSQL, match="FarmFingerprint|farm_fingerprint|FARM_FINGERPRINT"):
        run(wh, f"SELECT FARM_FINGERPRINT(channel) AS f FROM {ORDERS} WHERE order_date = '2026-12-14'")
    assert [f.code for f in wh.faults] == ["harness_unsupported_sql"]


@pytest.fixture
def capped():
    """A warehouse that keeps only five result rows, with an ordinary collecting fault sink."""
    recorded = []
    client = LocalBigQueryClient(now_utc=NOW, fault_sink=recorded.append, max_materialized_rows=5)
    yield client, recorded
    client.close()


EIGHT_ROWS = "SELECT x FROM UNNEST(GENERATE_ARRAY(1, 8)) AS x ORDER BY x"


def test_a_partition_predicate_the_calendar_cannot_evaluate_is_recorded(capped):
    client, recorded = capped
    sql = f"SELECT COUNT(*) AS n FROM {ORDERS} WHERE FARM_FINGERPRINT(CAST(order_date AS STRING)) > 0"
    token = current_call_id.set("call-0011")
    try:
        with pytest.raises(HarnessUnsupportedSQL, match="cannot evaluate partition predicate locally"):
            client.query(sql)
        with pytest.raises(HarnessUnsupportedSQL, match="cannot evaluate partition predicate locally"):
            dry(client, sql)
    finally:
        current_call_id.reset(token)
    assert [(f.code, f.sql, f.call_id) for f in recorded] == [("harness_unsupported_sql", sql, "call-0011")] * 2


def test_a_truncated_result_is_recorded_once_for_the_call_that_ran_it(capped):
    client, recorded = capped
    token = current_call_id.set("call-0012")
    try:
        job = client.query(EIGHT_ROWS)
    finally:
        current_call_id.reset(token)
    token = current_call_id.set("call-0013")  # the result is read later, under another call
    try:
        for _ in range(2):
            with pytest.raises(HarnessUnsupportedSQL, match="8 of 8 result rows requested; the local warehouse keeps 5"):
                job.result()
    finally:
        current_call_id.reset(token)
    assert [(f.code, f.sql, f.call_id) for f in recorded] == [("harness_unsupported_sql", EIGHT_ROWS, "call-0012")]


@pytest.mark.parametrize(("max_results", "served"), [(None, None), (100, None), (6, None), (5, 5), (3, 3), (0, 0)])
def test_more_rows_than_retained_fail_instead_of_coming_back_short(capped, max_results, served):
    client, recorded = capped
    job = client.query(EIGHT_ROWS)
    if served is None:
        with pytest.raises(HarnessUnsupportedSQL, match="the local warehouse keeps 5"):
            job.result(max_results=max_results)
        assert len(recorded) == 1
    else:
        result = job.result(max_results=max_results)
        assert [r.values()[0] for r in result] == list(range(1, served + 1)) and result.total_rows == 8
        assert recorded == []


def test_a_null_array_element_past_the_retained_rows_fails_the_job(capped):
    client, recorded = capped  # 5,000 rows span several fetched chunks; the bad one is the last
    job = client.query("SELECT IF(x = 5000, [x, NULL], [x]) AS a FROM UNNEST(GENERATE_ARRAY(1, 5000)) AS x ORDER BY x")
    with pytest.raises(gexc.BadRequest, match="Array cannot have a null element; error in writing field a$"):
        job.result(max_results=1)
    assert recorded == []


def test_a_concurrent_reader_raises_only_after_the_fault_is_recorded():
    entered, release = threading.Event(), threading.Event()
    recorded, seen = [], []

    def slow_sink(fault):
        entered.set()
        assert release.wait(10)
        recorded.append(fault)

    def read(job):
        try:
            job.result()
        except HarnessUnsupportedSQL:
            seen.append(len(recorded))  # faults on record when this reader raised

    client = LocalBigQueryClient(now_utc=NOW, fault_sink=slow_sink, max_materialized_rows=5)
    try:
        job = client.query(EIGHT_ROWS)
        first = threading.Thread(target=read, args=(job,))
        first.start()
        assert entered.wait(10)  # the first reader is inside the sink
        second = threading.Thread(target=read, args=(job,))
        second.start()
        second.join(0.5)
        assert second.is_alive()  # held until the sink returns
        release.set()
        first.join(10)
        second.join(10)
    finally:
        release.set()
        client.close()
    assert seen == [1, 1] and len(recorded) == 1


# --- Trial state and concurrency ---------------------------------------------------------------------------------

def test_world_patch_hides_rows_and_ages_the_table(wh):
    latest = f"SELECT MAX(order_date) FROM {ORDERS} WHERE order_date >= '2026-12-01'"
    assert rows(wh, latest) == [(TODAY - dt.timedelta(days=1),)]
    wh.set_world_patches(["stale_orders"])
    assert rows(wh, latest) == [(TODAY - dt.timedelta(days=3),)]  # the cache is keyed by the patch set
    assert wh.get_table("acme-analytics.curated_mart.orders_daily").modified == NOW - dt.timedelta(hours=72)
    with pytest.raises(ValueError, match="Unknown world patches"):
        wh.set_world_patches(["nope"])


def test_per_trial_resets_forget_live_jobs_sink_rows_and_cache(wh):
    def jobs():
        return rows(wh, "SELECT job_id FROM `acme-analytics-mcp.region-eu.INFORMATION_SCHEMA.JOBS_BY_PROJECT` "
                        "WHERE job_id LIKE 'evaljob%' ORDER BY job_id")

    def live_events():
        return rows(wh, f"SELECT COUNT(*) FROM {TELEMETRY}.v_events` WHERE event = 'request' AND client = 'eval_probe'")[0][0]

    seeded = rows(wh, f"SELECT COUNT(*) FROM {TELEMETRY}.v_events`")[0][0]
    wh.query(f"SELECT 1 FROM {ORDERS} WHERE order_date = '2026-12-14' LIMIT 1").result()
    assert jobs() == [("evaljob_000001",), ("evaljob_000002",)]  # the count, then the orders query; a job lists once done
    logger = logging.getLogger("refdesk")
    wh.attach_logging()
    try:
        logger.info(json.dumps({"event": "request", "client": "eval_probe"}))
        logging.getLogger("refdesk.other").info(json.dumps({"event": "request", "client": "eval_probe"}))
    finally:
        wh.detach_logging()
    logger.info(json.dumps({"event": "request", "client": "eval_probe"}))  # detached: not recorded
    assert live_events() == 1
    wh.clear_live_jobs()
    wh.clear_live_sink_rows()
    wh.clear_query_cache()
    job = wh.query(f"SELECT 1 FROM {ORDERS} WHERE order_date = '2026-12-14' LIMIT 1")
    assert job.job_id == "evaljob_000001" and not job.cache_hit
    assert jobs() == [("evaljob_000001",)]
    assert live_events() == 0
    assert rows(wh, f"SELECT COUNT(*) FROM {TELEMETRY}.v_events`")[0][0] == seeded
    assert rows(wh, "SELECT COUNT(*) FROM `acme-analytics-mcp.region-eu.INFORMATION_SCHEMA.JOBS` "
                    "WHERE job_id LIKE 'seedjob%'")[0][0] > 0  # seeded history stays


def _probe_events(client) -> int:
    return rows(client, f"SELECT COUNT(*) FROM {TELEMETRY}.v_events` WHERE event = 'request' AND client = 'eval_probe'")[0][0]


def test_sink_records_reach_only_the_warehouse_whose_scope_logged_them(wh):
    other_faults = []
    other = LocalBigQueryClient(now_utc=NOW, fault_sink=other_faults.append)
    logger = logging.getLogger("refdesk")
    event = json.dumps({"event": "request", "client": "eval_probe"})
    wh.attach_logging()
    other.attach_logging()
    try:
        with wh.sink_scope():
            logger.info(event)
        assert (_probe_events(wh), _probe_events(other)) == (1, 0)
        with other.sink_scope():
            asyncio.run(asyncio.to_thread(logger.info, event))  # tasks and to_thread calls inherit the scope
        assert (_probe_events(wh), _probe_events(other)) == (1, 1)
        logger.info(event)  # several warehouses listen and none was named: recorded in neither, reported by both
        assert (_probe_events(wh), _probe_events(other)) == (1, 1)
        assert [(f.code, f.sql) for f in wh.faults] == [(f.code, f.sql) for f in other_faults] == [
            ("harness_unscoped_telemetry", "")]
    finally:
        other.detach_logging()
        wh.detach_logging()
        other.close()


def test_concurrent_queries_get_their_own_rows_and_job_ids(wh):
    days = [TODAY - dt.timedelta(days=i) for i in range(1, 9)]
    expected = {d: rows(wh, f"SELECT SUM(orders) FROM {ORDERS} WHERE order_date = '{d}'")[0][0] for d in days}
    wh.clear_query_cache()
    results, job_ids, errors = {}, [], []
    barrier = threading.Barrier(len(days))

    def worker(day):
        try:
            barrier.wait()
            for _ in range(4):
                job = wh.query(f"SELECT SUM(orders) FROM {ORDERS} WHERE order_date = '{day}'",
                               job_config=bigquery.QueryJobConfig(use_query_cache=False))
                results.setdefault(day, set()).add(next(iter(job.result())).values()[0])
                job_ids.append(job.job_id)
        except Exception as exc:  # surfaced below; a thread's exception would otherwise vanish
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(d,)) for d in days]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert results == {d: {v} for d, v in expected.items()}
    assert len(job_ids) == len(set(job_ids)) == 4 * len(days)
