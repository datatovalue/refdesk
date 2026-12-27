"""`run_metric`: deterministic execution of operator-approved aggregate metrics, the `metric_query` toolset,
`server.disable_run_query` and the process-local `limits.actor_requests_per_minute` throttle.

Golden values are computed independently from the seeded eval warehouse's raw rows, never read back from the code under
test. Every module is imported whole and every new name is looked up inside the test, so each test fails on its own on
a gateway without these features.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
import re
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest
import yaml
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient
from test_mcp_scoping import ORDERS_REF, VERSIONS, Wire
from test_server_and_triage import FakeBQClient

import refdesk.mcp_common
import refdesk.server
from evals.warehouse.catalog import materialize_estate
from evals.warehouse.client import LocalBigQueryClient
from refdesk import config as config_mod
from refdesk import query_guard, semantic, stringline_loader, telemetry
from refdesk.auth import current_actor_groups
from refdesk.config import GatewayConfig, MetricSpec, PolicyRule, QueryLimits, load_gateway_config
from refdesk.server import GatewayRuntime, build_asgi_app

ROOT = Path(__file__).resolve().parents[1]
UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 15, 5, 30, tzinfo=UTC)
MARKETING, ANALYTICS = ("group:default/marketing",), ("group:default/analytics",)
FINANCE, PRIVACY = ("group:default/finance",), ("group:default/privacy",)
NOV = ("2026-11-01", "2026-11-30")
SUPPORT = "acme-analytics.curated_mart.support_tickets_daily"
TEL_SCHEMA = json.loads((ROOT / "schemas" / "telemetry.v1.schema.json").read_text(encoding="utf-8"))
ACME = load_gateway_config(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
STANDALONE_YAML = (ROOT / "examples" / "standalone" / "gateway.yaml").read_text(encoding="utf-8")
# A metric on a personal-data column: only the privacy group may read customer_id.
IDENTIFIED = MetricSpec(
    metric_id="metric:staging/identified_customers", name="identified_customers", display_name="Identified customers",
    description="Distinct customers seen in events.", sql_expression="COUNT(DISTINCT customer_id)",
    source_tables=("acme-analytics.staging.customer_events",), executable=True, date_field="event_date",
)


# --- Fixtures ----------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    return load_gateway_config(materialize_estate(tmp_path_factory.mktemp("materialised") / "estate", NOW))


@pytest.fixture(scope="module")
def warehouse():
    client = LocalBigQueryClient(now_utc=NOW)
    yield client
    client.close()


class Counting:
    """The warehouse, recording every SQL text sent to it (dry runs included)."""

    def __init__(self, inner):
        self.inner, self.sql = inner, []

    def query(self, sql, job_config=None):
        self.sql.append(sql)
        return self.inner.query(sql, job_config=job_config)

    def __getattr__(self, name):
        return getattr(self.inner, name)


@pytest.fixture
def wh(warehouse, monkeypatch):
    class Frozen(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)

    monkeypatch.setattr(refdesk.server, "datetime", Frozen)
    warehouse.clear_query_cache()
    yield Counting(warehouse)
    warehouse.clear_query_cache()


@pytest.fixture
def events():
    captured: list[dict] = []

    class _Capture(logging.Handler):
        def emit(self, record):
            message = record.getMessage()
            if message.startswith("{"):
                captured.append(json.loads(message))

    logger = logging.getLogger(telemetry.LOGGER_NAME)
    handler, old_level = _Capture(level=logging.INFO), logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    yield captured
    logger.removeHandler(handler)
    logger.setLevel(old_level)


def executable(cfg: GatewayConfig, extra=(), **date_fields: str) -> GatewayConfig:
    """`cfg` with the named metrics marked executable on the given date fields, plus `extra` metrics."""
    metrics = tuple(
        dataclasses.replace(m, executable=True, date_field=date_fields[m.name]) if m.name in date_fields else m
        for m in cfg.metrics
    )
    return dataclasses.replace(
        cfg, metrics=metrics + tuple(extra), telemetry=dataclasses.replace(cfg.telemetry, enabled=True),
    )


def as_groups(groups, fn, *args, **kwargs):
    token = current_actor_groups.set(groups)
    try:
        return fn(*args, **kwargs)
    finally:
        current_actor_groups.reset(token)


def refusal(fn, *args, groups=MARKETING, **kwargs) -> str:
    with pytest.raises(ToolError) as caught:
        as_groups(groups, fn, *args, **kwargs)
    return str(caught.value)


def raw(client, sql: str) -> list[tuple]:
    return [tuple(row.values()) for row in client.query(sql).result()]


def valid_telemetry(events: list[dict]) -> None:
    validator = jsonschema.Draft202012Validator(TEL_SCHEMA)
    for event in events:
        validator.validate({"logger": telemetry.LOGGER_NAME, "severity": "INFO", **event})


# --- The aggregate grammar ---------------------------------------------------------------------------------------
# What is allowed is Stringline's metric SQL (src/refdesk/_metric_sql.py); tests/test_metric_sql_conformance.py runs
# its shared cases. These pin Refdesk's own use of it.

@pytest.mark.parametrize("sql, columns", [
    ("SAFE_DIVIDE(SUM(csat_avg * csat_responses), SUM(csat_responses))", ("csat_avg", "csat_responses")),
    ("COUNT(*)", ()),
    ("COUNT(DISTINCT customer_id)", ("customer_id",)),
    ("COUNTIF(is_returning)", ("is_returning",)),
    ("ROUND(AVG(x), 2) + -MIN(y) - ABS(MAX(z)) / NULLIF(SUM(w), 0)", ("x", "y", "z", "w")),
    ("COALESCE(SUM(a), 0) * IFNULL(SUM(b), 1)", ("a", "b")),
    ("CAST(SUM(a) AS FLOAT64) + CAST(SUM(b) AS NUMERIC) + CAST(SUM(c) AS INT64)", ("a", "b", "c")),
    ("SUM(CAST(a AS FLOAT64)) * 100.0", ("a",)),
    ("SUM(`Mixed_Case`)", ("mixed_case",)),
    # Conditional aggregates (Stringline metric SQL): conditions may compare with string and DATE literals.
    ("SUM(IF(x > 0, 1, 0))", ("x",)),
    ("SUM(CASE WHEN x > 0 THEN 1 END)", ("x",)),
    ("COUNTIF(x > 0)", ("x",)),
    ("COUNTIF(status != 'paid') + SUM(IF(a > 0, a, 0))", ("a", "status")),
    ("SUM(IF(order_date >= DATE '2026-01-01' AND channel IN ('web', 'app'), amount, 0))",
     ("amount", "channel", "order_date")),
])
def test_the_grammar_accepts_deterministic_aggregates(sql, columns):
    _, read = query_guard.parse_metric_aggregate(sql)
    assert read == tuple(sorted(columns))


@pytest.mark.parametrize("sql, why", [
    ("SUM(x); DROP TABLE t", "; is not allowed"),
    ("SUM(x);", "; is not allowed"),
    ("SUM(x) -- note", "-- is not allowed"),
    ("SUM(x) /* note */", "/* is not allowed"),
    ("SUM(x) # note", "# is not allowed"),
    ("(SELECT SUM(x) FROM t)", "SELECT is not allowed"),
    ("WITH a AS (SELECT 1 AS x) SELECT SUM(x) FROM a", "WITH is not allowed"),
    ("SUM(x) OVER ()", "OVER is not allowed"),
    ("SUM(x) + y", "outside an aggregate"),
    ("x", "outside an aggregate"),
    ("1", "no aggregate"),
    ("SUM(SUM(x))", "aggregate inside an aggregate"),
    ("SUM(DISTINCT x)", "DISTINCT is not allowed"),
    ("COUNT(DISTINCT x, y)", ", is not allowed"),
    ("APPROX_COUNT_DISTINCT(x)", "APPROX_COUNT_DISTINCT() is not allowed"),
    ("RAND() * SUM(x)", "RAND() is not allowed"),
    ("my_udf(SUM(x))", "my_udf() is not allowed"),
    ("SUM(t.x)", "qualified"),
    ("SUM('a')", "where a number is expected"),
    ("SUM(DATE '2026-01-01')", "where a number is expected"),
    ("CAST(SUM(x) AS STRING)", "STRING is not allowed"),
    ("CAST(SUM(x) AS NUMERIC(10, 2))", "( is not allowed"),
    ("SAFE_CAST(SUM(x) AS FLOAT64)", "SAFE_CAST() is not allowed"),
    ("ROUND(SUM(x), y)", "whole number of decimals"),
    ("SUM(x IGNORE NULLS)", "IGNORE is not allowed"),
    ("SUM(@p)", "@ is not allowed"),
    ("SUM(x) AS y", "AS is not allowed"),
    ("COUNT(*) + *", "* is not allowed"),
    ("SUM(é)", "ASCII"),
    ("", "no expression"),
    # Refused by the definition, though the 0.3 grammar accepted them because sqlglot repairs or reads them as
    # something else first (`COUNT()`, `a::INT64`, `NVL`, reserved words, out-of-range numbers).
    ("COUNT()", ") is not allowed"),
    ("SUM(revenue::INT64)", ": is not allowed"),
    ("SUM(NVL(revenue, 0))", "NVL() is not allowed"),
    ("SUM(CAST(revenue AS BIGINT))", "BIGINT is not allowed"),
    ("SUM(order)", "order is not allowed"),
    ("SUM(revenue) + 9223372036854775808", "out of range"),
    ("SUM(revenue) * 1e999", "out of range"),
])
def test_the_grammar_refuses_everything_else(sql, why):
    with pytest.raises(ValueError, match=f"(?i){re.escape(why)}"):
        query_guard.parse_metric_aggregate(sql)


def test_the_compiled_query_is_the_operators_text_with_typed_date_literals(estate):
    cfg = executable(estate, csat="ticket_date")
    compiled = query_guard.check_executable_metrics(cfg)["metric:support/csat"]
    # Every column is qualified with the source alias, so none can resolve to the table itself (`daily`.`daily`).
    assert compiled.sql(dt.date(2026, 11, 1), dt.date(2026, 11, 30)) == (
        "SELECT SAFE_DIVIDE(SUM(`__refdesk_src`.`csat_avg` * `__refdesk_src`.`csat_responses`), "
        "SUM(`__refdesk_src`.`csat_responses`)) AS metric_value, COUNT(*) AS _refdesk_matched_rows "
        "FROM `acme-analytics`.`curated_mart`.`support_tickets_daily` AS `__refdesk_src` "
        "WHERE `__refdesk_src`.`ticket_date` >= DATE '2026-11-01' AND `__refdesk_src`.`ticket_date` <= DATE '2026-11-30'"
    )
    with pytest.raises(TypeError):
        compiled.sql("2026-11-01", dt.date(2026, 11, 30))  # never caller text
    with pytest.raises(TypeError):
        compiled.sql(dt.datetime(2026, 11, 1), dt.date(2026, 11, 30))


# --- Configuration ------------------------------------------------------------------------------------------------

def test_new_fields_are_trailing_with_defaults_so_positional_construction_keeps_working(estate):
    assert [f.name for f in dataclasses.fields(MetricSpec)][-2:] == ["executable", "date_field"]
    metric = MetricSpec("metric:m/x", "x", "X", "d", "SUM(a)", "Decimal", ("p.d.t",), (), "", "", "", "")
    assert (metric.executable, metric.date_field) == (False, "")
    assert dataclasses.fields(QueryLimits)[-1].name == "actor_requests_per_minute"
    assert QueryLimits(2**30, 10, 5, 30.0, 1000, None, 7, 0).actor_requests_per_minute is None
    names = [f.name for f in dataclasses.fields(GatewayConfig)]
    tail = [
        "disable_run_query", "strict_flat_schema", "project_map", "allow_invalid_metrics", "gaps", "questions_config",
        "questions", "covers", "source_status",
    ]
    assert names[names.index("disable_run_query"):] == tail
    old = [getattr(estate, f.name) for f in dataclasses.fields(GatewayConfig)[:names.index("disable_run_query")]]
    assert GatewayConfig(*old).disable_run_query is False


@pytest.mark.parametrize("value", [True, 0, -1, 1.5, 10_001, "5"])
def test_actor_requests_per_minute_is_off_or_a_whole_number_in_range(value):
    with pytest.raises(ValueError, match="actor_requests_per_minute"):
        QueryLimits(actor_requests_per_minute=value)
    assert QueryLimits(actor_requests_per_minute=1).actor_requests_per_minute == 1
    assert QueryLimits(actor_requests_per_minute=10_000).actor_requests_per_minute == 10_000


def test_strict_booleans_in_python(estate):
    with pytest.raises(ValueError, match="executable"):
        dataclasses.replace(estate.metrics[0], executable="true")
    with pytest.raises(ValueError, match="disable_run_query"):
        dataclasses.replace(estate, disable_run_query=1)


EXAMPLE_OPT_IN = (
    "    # run_metric(metric_id, start_date, end_date) runs this exact SQL on orders_daily, bounded on order_date.\n"
    "    executable: true\n"
    '    date_field: "order_date"\n'
)


def test_the_standalone_example_runs_its_metric(tmp_path):
    assert EXAMPLE_OPT_IN in STANDALONE_YAML
    rt = GatewayRuntime(load_gateway_config(ROOT / "examples" / "standalone" / "gateway.yaml"), bq_client=FakeBQClient())
    assert {"run_query", "run_metric"} <= rt.semantic.configured_tools
    assert list(rt.semantic.executable_metrics) == ["metric:conversion_rate"]


def _standalone(tmp_path, metric_extra: str = "", server_extra: str = "", limits_extra: str = "") -> Path:
    """The standalone example without its run_metric opt-in, plus the given lines."""
    text = STANDALONE_YAML.replace(EXAMPLE_OPT_IN, "").replace(
        '    caveats: "Always sum numerator', metric_extra + '    caveats: "Always sum numerator',
    ).replace(
        '  name: "Standalone Marketing Warehouse (Governed BigQuery MCP)"\n',
        '  name: "Standalone Marketing Warehouse (Governed BigQuery MCP)"\n' + server_extra,
    ).replace("    query_timeout_s: 60\n", "    query_timeout_s: 60\n" + limits_extra)
    path = tmp_path / "gateway.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_standalone_yaml_opts_in_strictly(tmp_path):
    cfg = load_gateway_config(_standalone(
        tmp_path, '    executable: true\n    date_field: "order_date"\n', "  disable_run_query: true\n",
        "    actor_requests_per_minute: 30\n",
    ))
    (metric,) = cfg.metrics
    assert (metric.executable, metric.date_field, cfg.disable_run_query) == (True, "order_date", True)
    assert cfg.limits.actor_requests_per_minute == 30
    for bad in ('    executable: "true"\n    date_field: "order_date"\n', "    executable: 1\n"):
        with pytest.raises(ValueError, match=r"metrics\[1\]\.executable"):
            load_gateway_config(_standalone(tmp_path, bad))
    with pytest.raises(ValueError, match="server.disable_run_query"):
        load_gateway_config(_standalone(tmp_path, server_extra='  disable_run_query: "yes"\n'))
    with pytest.raises(ValueError, match="actor_requests_per_minute"):
        load_gateway_config(_standalone(tmp_path, limits_extra="    actor_requests_per_minute: 0\n"))
    # Not executable: no date_field needed, and nothing is checked.
    assert load_gateway_config(_standalone(tmp_path)).metrics[0].executable is False


def test_ossie_extension_takes_true_false_strings_or_booleans(tmp_path):
    source = next((ROOT / "evals" / "estate" / "semantic").rglob("support.ossie.yaml"))
    doc = yaml.safe_load(source.read_text(encoding="utf-8"))
    for value, expected in ((True, True), ("true", True), ("FALSE", False), (False, False)):
        doc["metrics"][0]["nonportable_extensions"][0]["data"].update(executable=value, date_field="ticket_date")
        path = tmp_path / "support.ossie.yaml"
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        (metric,), _ = stringline_loader._parse_ossie_semantic(path, "semantic/support.ossie.yaml")
        assert (metric.executable, metric.date_field) == (expected, "ticket_date")
    for value in ("yes", 1, None):
        doc["metrics"][0]["nonportable_extensions"][0]["data"]["executable"] = value
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        with pytest.raises(ValueError, match="executable"):
            stringline_loader._parse_ossie_semantic(path, "semantic/support.ossie.yaml")


def test_an_estate_metric_marked_executable_in_its_ossie_file_loads(tmp_path):
    gateway_yaml = materialize_estate(tmp_path / "estate", NOW)
    (semantic_file,) = (tmp_path / "estate").rglob("support.ossie.yaml")
    doc = yaml.safe_load(semantic_file.read_text(encoding="utf-8"))
    doc["metrics"][0]["nonportable_extensions"][0]["data"].update(executable=True, date_field="ticket_date")
    semantic_file.write_text(yaml.safe_dump(doc), encoding="utf-8")
    cfg = load_gateway_config(gateway_yaml)
    assert list(query_guard.check_executable_metrics(cfg)) == ["metric:support/csat"]
    doc["metrics"][0]["nonportable_extensions"][0]["data"]["date_field"] = "channel"
    semantic_file.write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="not DATE"):
        load_gateway_config(gateway_yaml)


def _with_table(cfg: GatewayConfig, fq_name: str, **changes) -> GatewayConfig:
    return dataclasses.replace(
        cfg, tables=tuple(dataclasses.replace(t, **changes) if t.fq_name == fq_name else t for t in cfg.tables),
    )


def test_an_executable_metric_that_cannot_run_safely_fails_the_load(estate):
    csat = next(m for m in estate.metrics if m.name == "csat")
    orders = next(t for t in estate.tables if t.table == "orders_daily")

    def load(cfg=estate, **changes):
        metric = dataclasses.replace(csat, executable=True, date_field="ticket_date")
        return dataclasses.replace(cfg, metrics=(dataclasses.replace(metric, **changes),))

    load()  # the baseline loads
    cases = [
        ({"source_tables": (SUPPORT, orders.fq_name)}, "exactly one source table"),
        ({"source_tables": ("acme-analytics.curated_mart.no_such_table",)}, "not a declared table"),
        ({"date_field": ""}, "date_field"),
        ({"date_field": "not_a_column"}, "not a column"),
        ({"date_field": "channel"}, "not DATE"),
        ({"sql_expression": "SUM(no_such_column)"}, "not in"),
        ({"sql_expression": "SUM(csat_avg) OVER ()"}, "not a supported aggregate"),
        ({"sql_expression": "(SELECT SUM(csat_avg) FROM t)"}, "not a supported aggregate"),
        ({"sql_expression": "SUM(csat_avg); SELECT 1"}, "not a supported aggregate"),
        ({"sql_expression": "my_udf(SUM(csat_avg))"}, "not a supported aggregate"),
        ({"sql_expression": "SUM(support_tickets_daily.csat_avg)"}, "not a supported aggregate"),
    ]
    for changes, message in cases:
        with pytest.raises(ValueError, match=message):
            load(**changes)
    with pytest.raises(ValueError, match="outside allowed_datasets"):
        load(dataclasses.replace(estate, allowed_datasets=(("acme-analytics", "staging"),)))
    # A required partition filter on another column than date_field: the query could never prune.
    with pytest.raises(ValueError, match="requires a partition filter"):
        load(_with_table(estate, SUPPORT, partition_field="channel"))
    with pytest.raises(ValueError, match="exceeds|SQL guard"):
        load(dataclasses.replace(estate, limits=dataclasses.replace(estate.limits, max_sql_chars=100)))
    # Its exact name must be unique, so run_metric never has to choose.
    twin = dataclasses.replace(csat, metric_id="metric:other/csat")
    with pytest.raises(ValueError, match="unique exact name"):
        dataclasses.replace(load(), metrics=(*load().metrics, twin))


# --- Golden values on the seeded warehouse ---------------------------------------------------------------------

def test_csat_is_the_response_weighted_ratio_not_the_average_of_averages(estate, wh, events):
    cfg = executable(estate, csat="ticket_date")
    rows = raw(wh.inner, f"SELECT csat_avg, csat_responses FROM `{SUPPORT}` "
                        "WHERE ticket_date BETWEEN DATE '2026-11-01' AND DATE '2026-11-30'")
    assert len(rows) > 10
    weighted = sum(a * r for a, r in rows if a is not None and r is not None) / sum(r for _, r in rows if r is not None)
    naive = sum(a for a, _ in rows if a is not None) / sum(1 for a, _ in rows if a is not None)
    assert abs(weighted - naive) > 1e-3  # the planted trap: averaging daily averages is wrong

    result = as_groups(FINANCE, GatewayRuntime(cfg, bq_client=wh).run_metric, "csat", *NOV)
    assert result["value"] == pytest.approx(weighted, rel=1e-12)
    assert {k: result[k] for k in ("metric_id", "start_date", "end_date", "date_field", "source_table")} == {
        "metric_id": "metric:support/csat", "start_date": "2026-11-01", "end_date": "2026-11-30",
        "date_field": "ticket_date", "source_table": SUPPORT,
    }
    assert result["display_name"] == "Customer Satisfaction" and "csat_responses" in result["caveats"]
    assert result["served_from"] in ("bigquery", "bigquery_cache") and result["job_id"]
    assert set(result) <= set(refdesk.server.RunMetricOutput.model_fields)
    refdesk.server.RunMetricOutput.model_validate(result)
    # The exact metric_id works as well as the name, case aside; the answer is shared like any other query.
    again = as_groups(FINANCE, GatewayRuntime(cfg, bq_client=wh).run_metric, "METRIC:SUPPORT/CSAT", *NOV)
    assert again["value"] == result["value"]

    (query_event,) = [e for e in events if e["event"] == "query"][:1]
    assert (query_event["tool"], query_event["metric_query"], query_event["matched_metrics"]) == (
        "run_metric", "metric:support/csat", ["metric:support/csat"],
    )
    assert query_event["question_category"] == "kpi_lookup" and query_event["referenced_tables"] == [
        "curated_mart.support_tickets_daily"
    ]
    valid_telemetry(events)


def test_a_metric_on_an_authorized_view_passes_layer_4_and_an_unauthorized_upstream_reads_like_an_unknown_metric(
    estate, wh, events,
):
    cfg = executable(estate, conversion_rate="session_date")
    view = "acme-analytics.curated_mart.web_sessions_daily"
    rows = raw(wh.inner, f"SELECT checkout_completions, sessions FROM `{view}` "
                        "WHERE session_date BETWEEN DATE '2026-11-01' AND DATE '2026-11-30'")
    expected = sum(c for c, _ in rows if c is not None) / sum(s for _, s in rows if s is not None)
    result = as_groups(MARKETING, GatewayRuntime(cfg, bq_client=wh).run_metric, "conversion_rate", *NOV)
    assert result["value"] == pytest.approx(expected, rel=1e-12)

    # Without the upstream grant Layer 4 refuses the view. The caller gets exactly the unknown-metric answer, which
    # tells them nothing about the view or what is behind it; the telemetry keeps Layer 4's diagnosis.
    closed = GatewayRuntime(dataclasses.replace(cfg, authorized_view_upstream_datasets=()), bq_client=wh)
    message = refusal(closed.run_metric, "conversion_rate", *NOV)
    assert message == refusal(closed.run_metric, "no_such_metric", *NOV)
    assert "conversion_rate" not in message and "view" not in message and "raw_web" not in message
    (layer4,) = [e for e in events if e.get("error_class") == "outside_dataset"]
    assert (layer4["event"], layer4["tool"], layer4["metric_query"], layer4["denied_resource"]) == (
        "query_rejected", "run_metric", "metric:commerce/conversion_rate", "upstream_outside_allowed_datasets",
    )
    valid_telemetry(events)


def test_count_distinct_on_a_personal_column_runs_only_for_the_privacy_group(estate, wh):
    cfg = executable(estate, extra=(IDENTIFIED,))
    rows = raw(wh.inner, "SELECT COUNT(DISTINCT customer_id) FROM `acme-analytics.staging.customer_events` "
                        "WHERE event_date BETWEEN DATE '2026-11-01' AND DATE '2026-11-30'")
    result = as_groups(PRIVACY, GatewayRuntime(cfg, bq_client=wh).run_metric, "identified_customers", *NOV)
    assert result["value"] == rows[0][0] and isinstance(result["value"], int)


# --- Closed world ------------------------------------------------------------------------------------------------

def test_hidden_denied_and_unknown_metrics_get_one_identical_answer_and_run_nothing(estate, wh, events):
    hide_date = PolicyRule(
        rule_id="test.ticket_date_hidden", effect="forbid", resource_kind="column",
        resource_id="dataset:support/support_tickets_daily", principal_groups=ANALYTICS, column_names=("ticket_date",),
    )
    cfg = executable(estate, extra=(IDENTIFIED,), csat="ticket_date", conversion_rate="session_date")
    cfg = dataclasses.replace(cfg, policies=(*cfg.policies, hide_date))
    rt = GatewayRuntime(cfg, bq_client=wh)
    unknown = refusal(rt.run_metric, "no_such_metric", *NOV, groups=MARKETING)
    answers = {
        "source table hidden": refusal(rt.run_metric, "csat", *NOV, groups=MARKETING),
        "personal column in the expression": refusal(rt.run_metric, "identified_customers", *NOV, groups=ANALYTICS),
        "date_field restricted": refusal(rt.run_metric, "csat", *NOV, groups=ANALYTICS),
        "synonym, not an exact name": refusal(rt.run_metric, "customer satisfaction", *NOV, groups=FINANCE),
        "unknown for another group": refusal(rt.run_metric, "no_such_metric", *NOV, groups=ANALYTICS),
    }
    assert set(answers.values()) == {unknown}, answers
    assert "csat" not in unknown and "no_such_metric" not in unknown
    assert wh.sql == []  # nothing reached the warehouse, not even a dry run
    # get_metric still shows csat to analytics; it is just not runnable for them.
    detail = as_groups(ANALYTICS, rt.get_metric, "csat")
    assert "executable" not in detail
    assert as_groups(FINANCE, rt.get_metric, "csat")["executable"] is True

    denied = [e for e in events if e.get("tool") == "run_metric" and e["event"] == "policy_denied"]
    assert len(denied) == 3 and {e["policy_rule"] for e in denied} == {"policy.metric_source_denied"}
    unknown_events = [e for e in events if e.get("tool") == "run_metric" and e["event"] == "metric_lookup"]
    assert len(unknown_events) == 3 and not any(e["found"] for e in unknown_events)
    valid_telemetry(events)


def test_a_visible_discovery_only_metric_says_so(estate, wh):
    cfg = executable(estate, csat="ticket_date")
    message = refusal(GatewayRuntime(cfg, bq_client=wh).run_metric, "net_revenue", *NOV, groups=MARKETING)
    assert "`net_revenue` is discovery-only" in message and "get_metric" in message and "run_query" in message
    assert wh.sql == []


@pytest.mark.parametrize("start, end, expected", [
    ("2026-13-01", "2026-12-01", "start_date"),
    ("2026-02-30", "2026-03-01", "start_date"),
    ("2026-1-01", "2026-01-31", "start_date"),
    ("2026-01-01", "20260131", "end_date"),
    ("２０２６-01-01", "2026-01-31", "start_date"),
    (" 2026-01-01", "2026-01-31", "start_date"),
    ("2026-01-01T00:00", "2026-01-31", "start_date"),
    ("2026-11-30", "2026-11-01", "on or before"),
    ("2026-09-01", "2026-11-30", "spans 91 days"),
])
def test_dates_are_strict_ordered_and_bounded_before_any_lookup(estate, wh, start, end, expected):
    cfg = executable(estate, csat="ticket_date", conversion_rate="session_date")
    rt = GatewayRuntime(cfg, bq_client=wh)
    runnable = refusal(rt.run_metric, "conversion_rate", start, end, groups=MARKETING)  # no partition filter required
    assert expected in runnable
    # Dates are checked first, so a hidden or unknown metric gets the very same answer.
    assert refusal(rt.run_metric, "csat", start, end, groups=MARKETING) == runnable
    assert refusal(rt.run_metric, "no_such_metric", start, end, groups=MARKETING) == runnable
    assert wh.sql == []


def test_ninety_days_both_ends_included_is_the_limit(estate, wh):
    cfg = executable(estate, csat="ticket_date")
    result = as_groups(FINANCE, GatewayRuntime(cfg, bq_client=wh).run_metric, "csat", "2026-09-01", "2026-11-29")
    assert result["start_date"] == "2026-09-01"


def test_maximum_bytes_billed_caps_every_metric_job(estate):
    cfg = executable(estate, csat="ticket_date")
    support = SimpleNamespace(project="acme-analytics", dataset_id="curated_mart", table_id="support_tickets_daily")
    bq = FakeBQClient(rows=[{"metric_value": 4.2, "_refdesk_matched_rows": 1}], referenced_tables=[support])
    result = as_groups(FINANCE, GatewayRuntime(cfg, bq_client=bq).run_metric, "csat", *NOV)
    assert result["value"] == 4.2
    (job_config,) = bq.job_configs
    assert job_config.maximum_bytes_billed == cfg.limits.max_bytes_billed
    big = FakeBQClient(rows=[{"metric_value": 4.2, "_refdesk_matched_rows": 1}], referenced_tables=[support], bytes_processed=cfg.limits.dry_run_cap + 1)
    assert "Query rejected" in refusal(GatewayRuntime(cfg, bq_client=big).run_metric, "csat", *NOV, groups=FINANCE)
    assert big.job_configs == []  # refused at the dry run


def test_numeric_values_stay_exact_decimal_strings(estate):
    cfg = executable(estate, net_revenue="order_date")
    orders = SimpleNamespace(project="acme-analytics", dataset_id="curated_mart", table_id="orders_daily")
    bq = FakeBQClient(rows=[{"metric_value": Decimal("12345678901234567890.123456789"), "_refdesk_matched_rows": 1}], referenced_tables=[orders])
    result = as_groups(MARKETING, GatewayRuntime(cfg, bq_client=bq).run_metric, "net_revenue", *NOV)
    assert result["value"] == "12345678901234567890.123456789"
    empty = FakeBQClient(rows=[{"metric_value": None, "_refdesk_matched_rows": 1}], referenced_tables=[orders])
    assert as_groups(MARKETING, GatewayRuntime(cfg, bq_client=empty).run_metric, "net_revenue", *NOV)["value"] is None
    # The formula, not run_metric, decides what an empty period gives: COUNT gives 0, so null is not promised.
    described = refdesk.server.RunMetricOutput.model_fields["value"].description
    assert "COUNT(*) returns 0" in described and "COALESCE(SUM(x), 0) returns 0" in described
    assert "null when no rows matched" not in described and "SAFE_DIVIDE" not in described


def test_a_value_too_large_to_return_is_an_error_fresh_or_cached_never_a_null(estate, events):
    """MAX over a long contracted STRING column can return one non-null cell larger than the result budget. The
    shared row fit then keeps zero rows; that must fail, for the caller that ran the job and for the cache hit, while
    a genuine SQL NULL stays a successful null."""
    cfg = executable(estate, net_revenue="order_date")
    orders = SimpleNamespace(project="acme-analytics", dataset_id="curated_mart", table_id="orders_daily")
    bq = FakeBQClient(rows=[{"metric_value": "9" * 70_000, "_refdesk_matched_rows": 1}], referenced_tables=[orders])
    rt = GatewayRuntime(cfg, bq_client=bq)
    fresh = refusal(rt.run_metric, "net_revenue", *NOV)
    cached = refusal(rt.run_metric, "net_revenue", *NOV)
    assert fresh == cached == refdesk.mcp_common.oversize_text(refdesk.server.RUN_METRIC_OVERSIZE_HINT)
    assert len(bq.job_configs) == 1  # the second answer came from the shared entry, and failed the same way
    run_metric_events = [e for e in events if e.get("tool") == "run_metric"]
    assert [e["event"] for e in run_metric_events] == ["query_error", "query_error"]
    assert {e["error_class"] for e in run_metric_events} == {"other"}

    # No row at all is impossible for an aggregate without GROUP BY; it fails closed instead of reading as null.
    no_row = FakeBQClient(rows=[], referenced_tables=[orders])
    assert refusal(GatewayRuntime(cfg, bq_client=no_row).run_metric, "net_revenue", *NOV) == (
        "Internal query execution error."
    )

    null = FakeBQClient(rows=[{"metric_value": None, "_refdesk_matched_rows": 1}], referenced_tables=[orders])
    rt = GatewayRuntime(cfg, bq_client=null)
    assert as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV)["value"] is None
    cached_null = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV)
    assert cached_null["value"] is None and cached_null["served_from"] == "refdesk_cache"
    valid_telemetry(events)


# --- Metrics-only servers over HTTP ----------------------------------------------------------------------------

KEYS = {"alpha": "test-key-run-metric-alpha-0123", "beta": "test-key-run-metric-beta-01234"}
KEYS_JSON = json.dumps({
    "alpha": {"key": KEYS["alpha"], "groups": list(MARKETING)},
    "beta": {"key": KEYS["beta"], "groups": list(MARKETING)},
})


class KeyedWire(Wire):
    """A `Wire` that authenticates with this module's keys."""

    def __init__(self, client, version, *, key: str, query: str = ""):
        super().__init__(client, version, query=query, headers={"Authorization": f"Bearer {KEYS[key]}"})


@contextmanager
def http_gateway(config: GatewayConfig, bq: FakeBQClient):
    app, rt = build_asgi_app(config, bq_client=bq, keys_json=KEYS_JSON)
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, rt=rt, bq=bq)


def _metrics_only() -> GatewayConfig:
    return dataclasses.replace(executable(ACME, net_revenue="order_date"), disable_run_query=True)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_metrics_only_server_never_offers_run_query(version):
    bq = FakeBQClient(
        rows=[{"metric_value": Decimal("1234.50"), "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF],
        table_types={"acme-analytics.curated_mart.web_sessions_daily": "VIEW"},
    )
    with http_gateway(_metrics_only(), bq) as gw:
        wire = KeyedWire(gw.client, version, key="alpha")
        names = wire.tool_names()
        assert "run_query" not in names and "run_metric" in names
        call = wire.call("run_query", {"sql": "SELECT 1"})
        assert call.message["error"]["message"] == "Unknown tool: run_query"
        instructions = wire.instructions()
        assert "run_query" not in instructions and "run_metric" in instructions
        prompts = wire.send("prompts/list").message
        assert "analyze_metric" not in json.dumps(prompts)
        resources = wire.result("resources/list")["resources"]
        uris = [r["uri"] for r in resources]
        for uri in uris + ["guide://agent-skill"]:
            text = "".join(c.get("text", "") for c in wire.result("resources/read", {"uri": uri})["contents"])
            assert "run_query" not in text, uri
        skill = next(uri for uri in uris if uri.endswith("/SKILL.md"))
        assert "run_metric" in "".join(c.get("text", "") for c in wire.result("resources/read", {"uri": skill})["contents"])
        view = wire.call("describe_table", {"table": "web_sessions_daily"})
        assert view.message["result"]["structuredContent"]["metadata_note"] == (
            refdesk.server.VIEW_METADATA_NOTE_WITHOUT_QUERY
        )

        result = wire.call("run_metric", {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1]})
        structured = result.message["result"]["structuredContent"]
        assert (structured["value"], structured["date_field"]) == ("1234.50", "order_date")
        executed = [sql for dry, sql in bq.executed_sql if not dry]
        assert executed == [
            "SELECT SUM(`__refdesk_src`.`net_revenue_eur`) AS metric_value, COUNT(*) AS _refdesk_matched_rows "
            "FROM `acme-analytics`.`curated_mart`.`orders_daily` AS `__refdesk_src` "
            "WHERE `__refdesk_src`.`order_date` >= DATE '2026-11-01' AND `__refdesk_src`.`order_date` <= DATE '2026-11-30'"
        ]
        assert gw.rt.list_metrics()[0].get("executable") is True
        with pytest.raises(ToolError, match="disabled"):
            gw.rt.run_query("SELECT 1")
        # A selector that leaves only the unregistered query toolset is invalid, as for disabled feedback.
        assert KeyedWire(gw.client, version, key="alpha", query="?toolsets=query").send("tools/list").status == 400


@pytest.mark.parametrize("version", VERSIONS)
def test_the_metric_query_toolset_alone(version):
    bq = FakeBQClient(rows=[{"metric_value": 7, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF])
    with http_gateway(_metrics_only(), bq) as gw:
        wire = KeyedWire(gw.client, version, key="alpha", query="?toolsets=metric_query")
        assert wire.tool_names() == ["run_metric"]
        instructions = wire.instructions()
        assert "run_metric" in instructions and "get_metric" not in instructions
        skill = next(r["uri"] for r in wire.result("resources/list")["resources"] if r["uri"].endswith("/SKILL.md"))
        metrics_md = skill.replace("SKILL.md", "references/metrics.md")
        listed = "".join(c.get("text", "") for c in wire.result("resources/read", {"uri": metrics_md})["contents"])
        assert "net_revenue" in listed and "aov" not in listed  # only what run_metric runs, by exact name
        # The metrics toolset without run_metric marks nothing executable.
        metrics_wire = KeyedWire(gw.client, version, key="alpha", query="?toolsets=metrics")
        detail = metrics_wire.call("get_metric", {"query": "net_revenue"}).message["result"]["structuredContent"]
        assert "executable" not in detail
        full = KeyedWire(gw.client, version, key="alpha").call("get_metric", {"query": "net_revenue"})
        assert full.message["result"]["structuredContent"]["executable"] is True


def test_run_metric_is_registered_only_when_a_metric_is_executable():
    discovery_only = dataclasses.replace(ACME, metrics=tuple(dataclasses.replace(m, executable=False) for m in ACME.metrics))
    assert "run_metric" in GatewayRuntime(ACME, bq_client=FakeBQClient()).semantic.configured_tools
    rt = GatewayRuntime(discovery_only, bq_client=FakeBQClient())
    assert "run_metric" not in rt.semantic.configured_tools and "run_query" in rt.semantic.configured_tools
    assert "run_metric" not in rt.semantic.build_server_instructions()
    assert "run_metric" not in rt.semantic.export_claude_skill()
    assert "metric_query" in refdesk.mcp_common.GATEWAY_TOOLSETS


# --- The process-local throttle ------------------------------------------------------------------------------------

def test_the_throttle_window_slides():
    clock = SimpleNamespace(now=1000.0)
    throttle = refdesk.server.RequestThrottle(2, clock=lambda: clock.now)
    assert throttle.admit("a") is None
    clock.now = 1000.5
    assert throttle.admit("a") is None
    assert throttle.admit("b") is None  # per caller
    clock.now = 1001.2
    assert throttle.admit("a") == 59
    clock.now = 1059.9
    assert throttle.admit("a") == 1
    clock.now = 1060.0
    assert throttle.admit("a") is None  # the first call left the window
    assert refdesk.server.RequestThrottle(None).admit("a") is None


def test_the_throttle_window_is_exact_to_the_fraction_of_a_second():
    """With a limit of one, calls 59.02 seconds apart are still inside one rolling minute."""
    clock = SimpleNamespace(now=10.99)
    throttle = refdesk.server.RequestThrottle(1)
    seen_under_lock = []

    def read_clock() -> float:
        seen_under_lock.append(throttle._lock.locked())  # timestamps are read under the lock, so windows stay ordered
        return clock.now

    throttle._clock = read_clock
    assert throttle.admit("a") is None
    clock.now = 70.01
    assert throttle.admit("a") == 1  # 0.98 s to go, rounded up
    clock.now = 70.5
    assert throttle.admit("a") == 1
    clock.now = 71.0
    assert throttle.admit("a") is None  # 60.01 s after the admitted call
    exact = refdesk.server.RequestThrottle(1, clock=lambda: clock.now)
    clock.now = 100.5
    assert exact.admit("b") is None
    clock.now = 160.5
    assert exact.admit("b") is None  # exactly 60 s later the earlier call has left the window
    assert seen_under_lock and all(seen_under_lock)


def test_the_throttle_forgets_idle_callers_and_never_drops_an_active_window():
    clock = SimpleNamespace(now=0.0)
    throttle = refdesk.server.RequestThrottle(1, clock=lambda: clock.now)
    assert throttle.admit("first") is None
    for n in range(5000):  # more distinct callers in one minute than any fixed table would hold
        clock.now = 1.0 + n / 1000
        assert throttle.admit(f"caller-{n}") is None
    clock.now = 30.0
    assert throttle.admit("first") == 30  # still counted: an active caller is never evicted to make room
    assert len(throttle._windows) == 5001
    clock.now = 70.0
    assert throttle.admit("late") is None
    # Every admitted call so far is over 60 s old (the refused call at 30 s counted nothing), so all are forgotten.
    assert list(throttle._windows) == ["late"]
    clock.now = 75.0
    assert throttle.admit("first") is None
    assert throttle.admit("late") == 55 and list(throttle._windows) == ["first", "late"]


def test_the_throttle_is_off_by_default(estate):
    assert estate.limits.actor_requests_per_minute is None
    rt = GatewayRuntime(ACME, bq_client=FakeBQClient(rows=[], referenced_tables=[ORDERS_REF]))
    sql = "SELECT order_date FROM orders_daily WHERE order_date >= DATE '2026-12-01' AND order_date < DATE '2026-12-08'"
    for _ in range(50):
        as_groups(MARKETING, rt.run_query, sql)


def _throttled(per_minute: int) -> GatewayConfig:
    cfg = executable(ACME, net_revenue="order_date")
    return dataclasses.replace(cfg, limits=dataclasses.replace(cfg.limits, actor_requests_per_minute=per_minute))


def test_run_query_and_run_metric_share_one_budget_per_caller(events):
    rt = GatewayRuntime(_throttled(2), bq_client=FakeBQClient(rows=[{"metric_value": 1, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF]))
    token = telemetry.current_client.set("alpha")
    try:
        as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV)
        as_groups(MARKETING, rt.run_query, "SELECT order_date FROM orders_daily WHERE order_date = DATE '2026-11-01'")
        message = refusal(rt.run_metric, "net_revenue", *NOV)
        assert message.startswith("Rate limit: this server allows 2 queries per minute per caller") and "Wait" in message
        assert re.sub(r"Wait \d+s", "", refusal(rt.run_query, "SELECT 1")) == re.sub(r"Wait \d+s", "", message)
        # Tool-neutral: a metrics-only server must not name run_query, which it does not offer.
        assert "run_query" not in message and "run_metric" not in message
    finally:
        telemetry.current_client.reset(token)
    token = telemetry.current_client.set("beta")  # another caller has its own budget
    try:
        as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV)
    finally:
        telemetry.current_client.reset(token)
    limited = [e for e in events if e.get("policy_rule") == "limits.actor_requests_per_minute"]
    assert len(limited) == 2 and {e["event"] for e in limited} == {"query_rejected"}
    assert {e.get("tool") for e in limited} == {"run_metric", None}
    valid_telemetry(events)


def test_a_throttled_caller_never_poisons_the_identical_query_it_would_have_joined():
    """alpha leads a slow query; beta joins it; alpha's second call is throttled while the job runs. beta must still
    get the leader's result, and the throttled call must start no job."""
    bq = FakeBQClient(rows=[{"metric_value": Decimal("9.5"), "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF], result_delay=1.5)
    rt = GatewayRuntime(_throttled(1), bq_client=bq)

    def call(client: str):
        token = telemetry.current_client.set(client)
        try:
            return as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV)
        except ToolError as exc:
            return exc
        finally:
            telemetry.current_client.reset(token)

    with ThreadPoolExecutor(max_workers=3) as pool:
        leader = pool.submit(call, "alpha")
        deadline = time.monotonic() + 5
        while not rt._inflight and time.monotonic() < deadline:  # the leader holds the flight
            time.sleep(0.005)
        assert rt._inflight
        follower = pool.submit(call, "beta")
        time.sleep(0.3)  # beta passes Layers 1-3 in milliseconds and waits on the leader's future
        throttled = pool.submit(call, "alpha").result(timeout=5)
        assert isinstance(throttled, ToolError) and str(throttled).startswith("Rate limit")
        assert rt._inflight  # refused while the shared job was still running
        led, followed = leader.result(timeout=5), follower.result(timeout=5)
    assert not isinstance(led, ToolError) and not isinstance(followed, ToolError), (led, followed)
    assert led["value"] == followed["value"] == "9.5"
    assert followed["served_from"] == "refdesk_cache"
    assert len(bq.job_configs) == 1  # one job for all three calls


def test_semantic_engine_lists_the_configured_tools():
    rt = GatewayRuntime(_metrics_only(), bq_client=FakeBQClient())
    assert rt.semantic.configured_tools == frozenset(semantic._GATEWAY_TOOLS) - {"run_query"}
    assert config_mod.MAX_ACTOR_REQUESTS_PER_MINUTE == 10_000
    assert "run_query" not in rt.semantic.export_claude_skill()
