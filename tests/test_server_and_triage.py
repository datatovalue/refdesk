"""End-to-end tests for MCP Server tools/annotations, telemetry emission, and Requirement #7 Ticket Synthesizer."""
from __future__ import annotations

import json
import logging
import re
import textwrap
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from contextlib import contextmanager
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest
from google.api_core import exceptions as gexc

import refdesk.server
from refdesk.config import GatewayConfig, QueryLimits, TableSpec, load_gateway_config
from refdesk.mcp_common import MAX_ERROR_BYTES, MAX_RESULT_BYTES, estimate_tool_result_bytes
from refdesk.query_guard import analyze_sql_ast, pin_current_date, sql_fingerprint
from refdesk.server import (
    FRESHNESS_UNAVAILABLE_NOTE,
    VIEW_METADATA_NOTE,
    GatewayRuntime,
    ToolError,
    create_mcp_server,
)
from refdesk.telemetry import (
    current_actor_groups,
    current_actor_id,
    current_client,
    current_rid,
    current_trace_id,
)
from refdesk.triage import (
    ColumnLocation,
    FeedbackInput,
    TelemetryEvidence,
    synthesize_ticket,
)

ROOT = Path(__file__).resolve().parents[1]
OBS_CONFIG = ROOT / "tests" / "fixtures" / "acme-observatory" / "gateway.yaml"
SCHEMAS_DIR = ROOT / "schemas"
REQUEST_SQL = "SELECT provider_category FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'"


class FakeBQClient:
    """In-memory BigQuery stub for deterministic runtime tests.

    `live_columns` become the live table schema; `result_error` is raised by `job.result()` after
    `result_delay` seconds and `cancel_error` by `job.cancel()`. `modified`, `table_types` and `forbidden`
    shape `get_table` per fully qualified name. Executed job configs, each query call's keyword arguments, cancelled
    job ids and each `get_table` call's `retry` and `timeout` are recorded.
    """

    def __init__(
        self, rows=None, referenced_tables=None, bytes_processed=1024, live_columns=(), result_error=None, cancel_error=None,
        cache_hit=False, result_delay=0.0, modified=None, table_types=None, forbidden=(),
    ):
        self._rows = [{"provider_category": "assistant_fetch", "reqs": 42}] if rows is None else rows
        self._ref_tables = referenced_tables or [
            SimpleNamespace(project="acme-observatory", dataset_id="obs_curated", table_id="request_activity_daily")
        ]
        self._bytes = bytes_processed
        self._live_columns = tuple(live_columns)
        self._result_error = result_error
        self._cancel_error = cancel_error
        self._cache_hit = cache_hit
        self._result_delay = result_delay
        self._modified = dict(modified or {})
        self._table_types = dict(table_types or {})
        self._forbidden = frozenset(forbidden)
        self.job_configs = []
        self.query_kwargs = []
        self.executed_sql = []
        self.result_calls = []
        self.cancelled = []
        self.get_table_calls = []

    def get_table(self, fq_name: str, retry=None, timeout=None):  # `bigquery.Client.get_table`'s signature
        self.get_table_calls.append({"table": fq_name, "retry": retry, "timeout": timeout})
        if fq_name in self._forbidden:
            raise gexc.Forbidden(f"Access Denied: Table {fq_name}: User does not have permission bigquery.tables.get")
        return SimpleNamespace(
            num_rows=6723,
            modified=self._modified.get(fq_name),
            table_type=self._table_types.get(fq_name, "TABLE"),
            description="stub",
            time_partitioning=SimpleNamespace(field="observation_date"),
            require_partition_filter=True,
            clustering_fields=["path"],
            schema=[SimpleNamespace(name=n, field_type="STRING", description="") for n in self._live_columns],
        )

    def query(self, sql: str, job_config=None, **kwargs):  # timeout, retry, job_retry: a deadline-held call's
        is_dry = bool(job_config and getattr(job_config, "dry_run", False))
        self.executed_sql.append((is_dry, sql))
        self.query_kwargs.append(kwargs)
        if is_dry:
            return SimpleNamespace(
                statement_type="SELECT",
                referenced_tables=self._ref_tables,
                total_bytes_processed=self._bytes,
                _properties={"statistics": {"query": {"referencedRoutines": []}}},
            )
        self.job_configs.append(job_config)
        job_id = "bquxjob_fake_123"

        def result(timeout=None, max_results=None, **kwargs):
            self.result_calls.append({"timeout": timeout, "max_results": max_results, **kwargs})
            if self._result_delay:
                time.sleep(self._result_delay)
            if self._result_error is not None:
                raise self._result_error
            page = self._rows if max_results is None else self._rows[:max_results]
            schema = [SimpleNamespace(name=k) for k in (self._rows[0] if self._rows else {})]
            return _Result(page, total_rows=len(self._rows), schema=schema)

        def cancel():
            if self._cancel_error is not None:
                raise self._cancel_error
            self.cancelled.append(job_id)
            return True

        return SimpleNamespace(
            job_id=job_id,
            state="DONE",
            total_bytes_billed=0 if self._cache_hit else self._bytes,
            cache_hit=self._cache_hit,
            slot_millis=15,
            result=result,
            cancel=cancel,
        )


class _Result(list):
    def __init__(self, rows, total_rows, schema):
        super().__init__(rows)
        self.total_rows = total_rows
        self.schema = schema


def test_runtime_emits_schema_valid_telemetry_and_enforces_column_redaction(caplog):
    cfg = load_gateway_config(OBS_CONFIG)
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient())
    tel_schema = json.loads((SCHEMAS_DIR / "telemetry.v1.schema.json").read_text(encoding="utf-8"))

    t_c = current_client.set("claude_ai")
    t_g = current_actor_groups.set(("group:default/analytics",))
    t_r = current_rid.set("req123456789")
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            # describe_table redacts client_id for analytics group
            desc = rt.describe_table("obs_telemetry.page_events_dedup")
            col_names = [c["name"] for c in desc["columns"]]
            assert "language" in col_names
            assert "client_id" not in col_names
            assert desc["restricted_column_count"] == 1
            assert desc["restricted_columns_note"].startswith("1 more column(s) are restricted for your access groups")
            assert "client_id" not in desc["restricted_columns_note"]  # counted and explained, never named

            # get_metric resolves synonym
            m = rt.get_metric("ai crawler share")
            assert m["metric_id"] == "metric:observatory/ai_crawler_request_share"

            # run_query succeeds and logs enriched telemetry
            res = rt.run_query(
                "SELECT provider_category, SUM(request_count) AS reqs FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01' GROUP BY 1",
                question_category="breakdown",
            )
            assert res["job_id"] == "bquxjob_fake_123"
            assert res["rows"][0]["reqs"] == 42

            # report_feedback succeeds and logs feedback CloudEvent
            fb = rt.report_feedback(
                kind="data_gap",
                summary="Need language column exposed in granted_page_views_daily.",
                missing_entity="language",
                related_tables=["obs_curated.granted_page_views_daily"],
                related_job_id=res["job_id"],
            )
            assert fb["status"] == "submitted_to_client_gcp"
            assert "Delivery to BigQuery typically takes 1-2 minutes." in fb["message"]
            assert fb["feedback_id"].startswith("fb_")

            # Verify every emitted telemetry line validates against telemetry.v1.schema.json
            events = []
            for rec in caplog.records:
                payload = json.loads(rec.getMessage())
                payload["severity"] = rec.levelname
                payload["logger"] = rec.name
                jsonschema.validate(payload, tel_schema)
                events.append(payload["event"])
            assert {"table_inspect", "metric_lookup", "query", "feedback"}.issubset(set(events))
    finally:
        current_client.reset(t_c)
        current_actor_groups.reset(t_g)
        current_rid.reset(t_r)


def test_mcp_server_registers_tools_with_correct_readonly_annotations():
    cfg = load_gateway_config(OBS_CONFIG)
    mcp, _ = create_mcp_server(cfg, bq_client=FakeBQClient())
    by_name = {t.name: t for t in mcp._tool_manager.list_tools()}
    assert set(by_name) == {*READ_ONLY_TOOLS, "report_feedback"}
    assert by_name["run_query"].annotations.read_only_hint is True
    assert by_name["get_metric"].annotations.read_only_hint is True
    assert by_name["report_feedback"].annotations.read_only_hint is False
    for tool in by_name.values():
        assert "asker" not in tool.parameters.get("properties", {})


def _events(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == "refdesk"]


def test_config_disabled_telemetry_silences_runtime_events_but_keeps_feedback(caplog):
    cfg = load_gateway_config(OBS_CONFIG)
    rt = GatewayRuntime(replace(cfg, telemetry=replace(cfg.telemetry, enabled=False)), bq_client=FakeBQClient())
    with caplog.at_level(logging.INFO, logger="refdesk"):
        rt.list_tables()
        rt.get_metric("ai crawler share")
        rt.run_query(REQUEST_SQL)
        with pytest.raises(ToolError):
            rt.run_query("DELETE FROM request_activity_daily WHERE TRUE")
        rt.report_feedback(kind="data_gap", summary="Need a language breakdown on request activity.")
    assert [e["event"] for e in _events(caplog)] == ["feedback"]


@pytest.mark.parametrize("enabled_first", [True, False])
def test_each_runtime_keeps_its_own_telemetry_setting(caplog, enabled_first):
    cfg = load_gateway_config(OBS_CONFIG)
    configs = {flag: replace(cfg, telemetry=replace(cfg.telemetry, enabled=flag)) for flag in (True, False)}
    order = (enabled_first, not enabled_first)
    runtimes = {flag: GatewayRuntime(configs[flag], bq_client=FakeBQClient()) for flag in order}  # construction order
    with caplog.at_level(logging.INFO, logger="refdesk"):
        for flag in (*order, *order):  # interleave the two gateways' calls
            runtimes[flag].run_query(REQUEST_SQL)
    assert [e["event"] for e in _events(caplog)] == ["query", "query"]


def test_run_query_passes_configured_job_cap_unchanged_while_dry_run_cap_can_be_tighter():
    cfg = load_gateway_config(OBS_CONFIG)
    tight = replace(cfg, limits=replace(cfg.limits, max_bytes_billed=10 * 2**20, max_dry_run_bytes=512 * 1024))
    bq = FakeBQClient(rows=[{"n": i} for i in range(5)], bytes_processed=1024)
    res = GatewayRuntime(tight, bq_client=bq).run_query(REQUEST_SQL, max_rows=2)
    assert bq.job_configs[-1].maximum_bytes_billed == 10 * 2**20
    assert bq.result_calls[-1]["max_results"] == 2
    assert res["rows"] == [{"n": 0}, {"n": 1}]
    assert res["truncated"] is True and res["truncated_reason"] == "row_cap" and res["total_rows"] == 5

    over = FakeBQClient(bytes_processed=600 * 1024)
    with pytest.raises(ToolError, match="Query rejected.*512.00 KiB"):  # the dry run holds the sub-10 MiB cap
        GatewayRuntime(tight, bq_client=over).run_query(REQUEST_SQL)
    assert over.job_configs == []

    odd = replace(cfg, limits=replace(cfg.limits, max_bytes_billed=10 * 2**20 + 12345))
    bq_odd = FakeBQClient()
    GatewayRuntime(odd, bq_client=bq_odd).run_query(REQUEST_SQL)
    assert bq_odd.job_configs[-1].maximum_bytes_billed == 10 * 2**20 + 12345  # exactly as configured

    bq_default = FakeBQClient()
    full = GatewayRuntime(cfg, bq_client=bq_default).run_query(REQUEST_SQL)
    assert bq_default.job_configs[-1].maximum_bytes_billed == cfg.limits.max_bytes_billed == 5 * 2**30
    assert full["truncated"] is False and full["truncated_reason"] is None

    with pytest.raises(ValueError, match="10 MiB"):  # a sub-minimum job cap cannot be configured at all
        QueryLimits(max_bytes_billed=512 * 1024)


def test_run_query_sql_argument_states_the_dry_run_cap():
    cfg = load_gateway_config(OBS_CONFIG)
    tight = replace(cfg, limits=replace(cfg.limits, max_dry_run_bytes=2**20))
    for config, text in ((cfg, "Limits: 5.00 GiB scanned"), (tight, "Limits: 1.00 MiB scanned")):
        mcp, _ = create_mcp_server(config, bq_client=FakeBQClient())
        sql = {t.name: t for t in mcp._tool_manager.list_tools()}["run_query"].parameters["properties"]["sql"]
        assert text in sql["description"]


def test_run_query_defaults_to_configured_default_rows_and_clamps_explicit_max_rows():
    cfg = load_gateway_config(OBS_CONFIG)
    small = replace(cfg, limits=replace(cfg.limits, max_rows=10, default_rows=5))
    rows = [{"n": i} for i in range(20)]

    bq = FakeBQClient(rows=rows)
    res = GatewayRuntime(small, bq_client=bq).run_query(REQUEST_SQL)
    assert bq.result_calls[-1]["max_results"] == 5
    assert res["rows"] == rows[:5] and res["truncated_reason"] == "row_cap" and res["total_rows"] == 20

    for requested, expected in ((10, 10), (50, 10), (0, 1)):  # explicit values are clamped to 1..max_rows
        bq = FakeBQClient(rows=rows)
        res = GatewayRuntime(small, bq_client=bq).run_query(REQUEST_SQL, max_rows=requested)
        assert bq.result_calls[-1]["max_results"] == expected
        assert res["rows"] == rows[:expected]


@pytest.mark.parametrize(
    ("limits", "match"),
    [
        ({"default_rows": 0}, "default_rows"),
        ({"default_rows": 1001}, r"default_rows.*max_rows = 1000"),
        ({"max_rows": 10, "default_rows": 11}, r"default_rows.*max_rows = 10\]"),
        ({"default_rows": True}, "default_rows"),
        ({"default_rows": "200"}, "default_rows"),
        ({"default_rows": 200.0}, "default_rows"),
        ({"max_rows": 0, "default_rows": 1}, "max_rows"),
        ({"max_rows": True, "default_rows": 1}, "max_rows"),
    ],
)
def test_query_limits_reject_row_limits_outside_their_bounds(limits, match):
    with pytest.raises(ValueError, match=match):
        QueryLimits(**limits)


def test_query_limits_accept_default_rows_at_both_bounds():
    assert QueryLimits(max_rows=10, default_rows=1).default_rows == 1
    assert QueryLimits(max_rows=10, default_rows=10).default_rows == 10


def test_uncontracted_column_query_is_logged_as_policy_denied(caplog):
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError, match="Query rejected"):
        rt.run_query("SELECT edge_colo FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'")
    event = _events(caplog)[-1]
    assert event["event"] == "policy_denied"
    assert event["error_class"] == "uncontracted_column"


def test_live_table_meta_logs_api_errors_and_never_swallows_other_exceptions(caplog, monkeypatch):
    tel_schema = json.loads((SCHEMAS_DIR / "telemetry.v1.schema.json").read_text(encoding="utf-8"))
    bq = FakeBQClient()
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq)

    def raising(exc):
        def get_table(fq_name, **kwargs):
            raise exc
        return get_table

    monkeypatch.setattr(bq, "get_table", raising(gexc.Forbidden("Access Denied: User does not have bigquery.tables.get permission")))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        tables = rt.list_tables()["tables"]
    assert tables and all("rows" not in t for t in tables)
    failures = [e for e in _events(caplog) if e["event"] == "table_inspect" and e["found"] is False]
    assert len(failures) == len(tables)
    for event in failures:
        jsonschema.validate(dict(event, logger="refdesk", severity="INFO"), tel_schema)
        assert event["error_class"] == "other"
        assert event["reason"] == "BigQuery Forbidden (unknown); error_class other."  # never the provider's message

    caplog.clear()
    monkeypatch.setattr(bq, "get_table", raising(gexc.NotFound("Not found: Table x")))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        assert rt.list_tables()["tables"]
    assert not [e for e in _events(caplog) if e["event"] == "table_inspect" and e["found"] is False]

    monkeypatch.setattr(bq, "get_table", raising(RuntimeError("bug")))
    with pytest.raises(RuntimeError, match="bug"):
        rt.list_tables()


def test_missing_gcp_credentials_degrade_catalog_tools_to_contract_metadata(caplog, monkeypatch):
    """Without ADC, `bigquery.Client()` raises inside `GatewayRuntime.bq`; catalog tools still serve contracts."""
    from google.auth import exceptions as gauth_exc

    import refdesk.server

    def no_adc(*args, **kwargs):
        raise gauth_exc.DefaultCredentialsError("Your default credentials were not found.")

    monkeypatch.setattr(refdesk.server.bigquery, "Client", no_adc)
    tel_schema = json.loads((SCHEMAS_DIR / "telemetry.v1.schema.json").read_text(encoding="utf-8"))
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG))  # no injected client: the real `bq` property runs
    with caplog.at_level(logging.INFO, logger="refdesk"):
        tables = rt.list_tables()["tables"]
        described = rt.describe_table("request_activity_daily")
    assert tables and all("rows" not in t and "last_refreshed_utc" not in t for t in tables)
    assert [c["name"] for c in described["columns"]] == [
        "observation_date", "path", "claimed_crawler_family", "provider_category", "status", "request_count",
        "cache_hit_count",
    ]
    failures = [e for e in _events(caplog) if e["event"] == "table_inspect" and e["found"] is False]
    assert len(failures) == len(tables) + 1
    for event in failures:
        jsonschema.validate(dict(event, logger="refdesk", severity="INFO"), tel_schema)
        assert event["reason"] == "BigQuery DefaultCredentialsError (unknown); error_class other."

    # run_query still fails loudly, classified through the provider formatter like any BigQuery error.
    with pytest.raises(ToolError, match=r"^BigQuery error \(other\): BigQuery could not run the query\.$"):
        rt.run_query(REQUEST_SQL)


@pytest.mark.parametrize(
    "fb_kind,missing,metric,rel_tables,matches,policy_hits,expected_root_cause",
    [
        (
            "data_gap",
            "language",
            "",
            ("obs_curated.granted_page_views_daily",),
            [ColumnLocation("acme-observatory", "obs_telemetry", "page_events_dedup", "language", "STRING", "staging")],
            (),
            "unexposed_existing_column",
        ),
        (
            "missing_metric",
            "",
            "engaged_reader_conversion_rate",
            ("obs_curated.granted_page_views_daily",),
            [ColumnLocation("acme-observatory", "obs_curated", "granted_page_views_daily", "granted_page_view_count", "INT64", "curated")],
            (),
            "missing_metric_definition",
        ),
        (
            "access_request",
            "client_id",
            "",
            ("obs_telemetry.page_events_dedup",),
            [ColumnLocation("acme-observatory", "obs_telemetry", "page_events_dedup", "client_id", "STRING", "staging", personal_data="indirect")],
            ("global.personal_data_restricted",),
            "policy_restricted",
        ),
        (
            "wrong_number",
            "clicks",
            "",
            ("obs_curated.gsc_site_impressions_daily",),
            [ColumnLocation("acme-observatory", "obs_curated", "gsc_site_impressions_daily", "clicks", "INT64", "curated")],
            (),
            "schema_or_skill_ambiguity",
        ),
        (
            "data_gap",
            "scroll_depth_pct",
            "",
            ("obs_curated.granted_page_views_daily",),
            [],
            (),
            "missing_source_data",
        ),
    ],
)
def test_ticket_synthesizer_classifies_all_five_root_causes(
    fb_kind, missing, metric, rel_tables, matches, policy_hits, expected_root_cause
):
    cfg = load_gateway_config(OBS_CONFIG)
    ticket_schema = json.loads((SCHEMAS_DIR / "ticket.v1.schema.json").read_text(encoding="utf-8"))

    ticket = synthesize_ticket(
        config=cfg,
        feedback=FeedbackInput(
            feedback_id="fb_1234567890abcdef",
            kind=fb_kind,
            urgency="high",
            summary="Synthetic user+agent feedback describing a real analytics gap or failure.",
            missing_entity=missing,
            stuck_metric=metric,
            related_tables=rel_tables,
            related_job_id="bquxjob_999",
        ),
        telemetry=TelemetryEvidence(
            unique_actors=4,
            related_events_30d=12,
            failed_query_count=5,
            error_classes=("missing_column",),
            sql_fingerprints=("0123456789abcdef",),
            policy_rules_hit=policy_hits,
        ),
        warehouse_matches=matches,
    )
    assert ticket.root_cause == expected_root_cause
    assert ticket.priority == "P1"
    jsonschema.validate(ticket.to_dict(), ticket_schema)
    md = ticket.to_markdown()
    assert f"Root Cause:** `{expected_root_cause}`" in md
    assert "## 4. Acceptance Test SQL" in md


def test_ticket_snippet_commands_are_shell_safe():
    import shlex

    ticket = synthesize_ticket(
        config=load_gateway_config(OBS_CONFIG),
        feedback=FeedbackInput(
            feedback_id="fb_1234567890abcdef", kind="missing_metric", urgency="normal",
            summary="Need a canonical engaged reader conversion rate.", stuck_metric="engaged_reader_conversion_rate",
            related_tables=("obs_curated.granted_page_views_daily",),
        ),
        telemetry=TelemetryEvidence(unique_actors=1, related_events_30d=1),
        warehouse_matches=[],
    )
    (change,) = [c for c in ticket.to_dict()["proposed_changes"] if "export-skill" in c["snippet"]]
    export = change["snippet"]
    # Interactive zsh treats `#` as a comment only with INTERACTIVE_COMMENTS on (off by default), so a quote in a
    # trailing comment would open a string; `<` and `>` would redirect files. The snippet is the bare command, and
    # the audience note lives in the action.
    assert shlex.split(export, comments=False) == [
        "refdesk", "export-skill", "--config", "gateway.yaml", "--groups", "group:default/analytics", "--out", "SKILL.md",
    ]
    assert not set(export) & set("<>#'\"\n")
    assert "group:default/analytics" in change["action"] and "audience groups" in change["action"]


def test_response_size_truncation_is_not_an_empty_warehouse_result(caplog):
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=[{"blob": "x" * 100_001}]))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        res = rt.run_query(REQUEST_SQL)
    assert res["rows"] == [] and res["total_rows"] == 1
    assert res["truncated"] is True and res["truncated_reason"] == "response_size_cap"
    query = [e for e in _events(caplog) if e["event"] == "query"][-1]
    assert (query["rows_returned"], query["total_rows"], query["empty_result"]) == (0, 1, False)

    caplog.clear()
    empty = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=[]))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        assert empty.run_query(REQUEST_SQL)["total_rows"] == 0
    assert [e for e in _events(caplog) if e["event"] == "query"][-1]["empty_result"] is True


@pytest.mark.parametrize(
    ("cancel_error", "status"),
    [(None, "cancellation was requested"), (gexc.Forbidden("no bigquery.jobs.update"), "cancellation failed")],
)
def test_query_timeout_reports_what_happened_to_the_job(caplog, cancel_error, status):
    from concurrent.futures import TimeoutError as FuturesTimeoutError

    bq = FakeBQClient(result_error=FuturesTimeoutError(), cancel_error=cancel_error)
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError) as exc_info:
        GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq).run_query(REQUEST_SQL)
    message = str(exc_info.value)
    assert f"did not finish within 60s; {status}." in message
    assert "was cancelled" not in message
    assert bq.cancelled == ([] if cancel_error else ["bquxjob_fake_123"])
    error = [e for e in _events(caplog) if e["event"] == "query_error"][-1]
    assert error["error_class"] == "timeout" and status in error["reason"]


def test_query_timeout_before_a_job_handle_attempts_no_cancellation(monkeypatch):
    bq = FakeBQClient()
    monkeypatch.setattr(bq, "query", lambda sql, job_config=None: (_ for _ in ()).throw(TimeoutError()))
    with pytest.raises(ToolError) as exc_info:
        GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq).run_query(REQUEST_SQL)
    assert "no job handle was returned, so no cancellation was attempted" in str(exc_info.value)
    assert "cancellation was requested" not in str(exc_info.value) and bq.cancelled == []


def test_overlong_names_stay_within_the_telemetry_schema(caplog):
    validator = jsonschema.Draft202012Validator(json.loads((SCHEMAS_DIR / "telemetry.v1.schema.json").read_text()))
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    long_name = "t" * 300
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError):  # undeclared table outside every permit: policy_denied
            rt.describe_table(long_name)
        with pytest.raises(ToolError):
            rt.describe_table(f"obs_curated.{long_name}")
        with pytest.raises(ToolError, match="Query rejected"):  # outside_dataset names the table in denied_resource
            rt.run_query(f"SELECT a FROM other_dataset.{long_name} WHERE x = 1")
        with pytest.raises(ToolError, match="Query rejected"):  # uncontracted column names it too
            rt.run_query(f"SELECT {long_name} FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'")
        with pytest.raises(ToolError):
            rt.get_concept("x" * 300 + "_unknown_concept")
    events = [dict(e, logger="refdesk", severity="INFO") for e in _events(caplog)]
    assert {e["event"] for e in events} >= {"policy_denied", "query_rejected"}
    long_fields = [e[k] for e in events for k in ("table", "denied_resource") if len(e.get(k, "")) == 256]
    assert len(long_fields) >= 4  # the names really were long and got capped, not dropped
    for event in events:
        validator.validate(event)


def test_get_concept_denies_a_concept_hidden_from_the_caller(caplog):
    cfg = load_gateway_config(OBS_CONFIG)
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient())
    body = next(c.body_markdown for c in cfg.concepts if c.concept_id.endswith("/edge_request_activity"))
    assert len(body) == 605
    t_g = current_actor_groups.set(("group:default/editorial",))
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            with pytest.raises(ToolError) as exc_info:
                rt.get_concept("edge_request_activity")
            assert rt.get_concept("page_view")["concept_id"] == "concept:observatory/page_view"
            with pytest.raises(ToolError, match="No business concept found"):
                rt.get_concept("no such concept")
    finally:
        current_actor_groups.reset(t_g)
    message = str(exc_info.value)
    assert "access_request" in message
    assert body[:40] not in message and "Edge Request Activity" not in message
    denial = [e for e in _events(caplog) if e["event"] == "policy_denied"]
    assert len(denial) == 1
    assert (denial[0]["tool"], denial[0]["policy_rule"], denial[0]["denied_resource"]) == (
        "get_concept", "policy.concept_source_denied", "edge_request_activity",
    )
    assert denial[0]["actor_groups"] == ["group:default/editorial"]


def test_list_tables_exposes_fq_name():
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    tables = rt.list_tables()["tables"]
    by_short = {t["table"]: t for t in tables}
    assert by_short["obs_curated.request_activity_daily"]["fq_name"] == (
        "acme-observatory.obs_curated.request_activity_daily"
    )


def test_two_part_table_names_auto_qualify_when_billing_differs_from_data():
    cfg = replace(load_gateway_config(OBS_CONFIG), billing_project="acme-observatory-mcp")
    two_part = (
        "WITH cte AS (SELECT provider_category FROM obs_curated.request_activity_daily "
        "WHERE observation_date >= DATE '2026-11-01') SELECT provider_category FROM cte"
    )
    bq = FakeBQClient()
    GatewayRuntime(cfg, bq_client=bq).run_query(two_part)
    assert len(bq.executed_sql) == 2
    for _, executed in bq.executed_sql:
        assert "`acme-observatory`.obs_curated.request_activity_daily" in executed
        assert "`acme-observatory`.cte" not in executed

    # 3-part and 1-part queries execute verbatim without rewriting.
    three_part = (
        "SELECT provider_category FROM `acme-observatory.obs_curated.request_activity_daily` "
        "WHERE observation_date >= DATE '2026-11-01'"
    )
    bq_verbatim = FakeBQClient()
    GatewayRuntime(cfg, bq_client=bq_verbatim).run_query(three_part)
    GatewayRuntime(cfg, bq_client=bq_verbatim).run_query(REQUEST_SQL)
    assert [s for _, s in bq_verbatim.executed_sql] == [three_part, three_part, REQUEST_SQL, REQUEST_SQL]

    # Same billing and data project leaves 2-part queries verbatim too.
    same_proj = replace(cfg, billing_project=cfg.data_project)
    bq_same = FakeBQClient()
    GatewayRuntime(same_proj, bq_client=bq_same).run_query(two_part)
    assert [s for _, s in bq_same.executed_sql] == [two_part, two_part]


def test_views_hide_bogus_row_counts_and_unique_short_name_resolves_in_describe_table(caplog):
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    by_short = {t["table"]: t for t in rt.list_tables()["tables"]}
    # BigQuery views return num_rows=0 and view-DDL mtime; gateway omits them in list_tables so agents never think views are empty.
    assert "rows" not in by_short["obs_curated.granted_page_views_daily"]
    assert "last_refreshed_utc" not in by_short["obs_curated.granted_page_views_daily"]
    assert by_short["obs_curated.request_activity_daily"]["rows"] == 6723

    # 1-part name outside default_dataset resolves when unique in declared contracts.
    desc = rt.describe_table("page_events_dedup")
    assert desc["table"] == "obs_telemetry.page_events_dedup"
    assert desc["rows"] is None

    # Denied describe_table logs error_class and reason for the telemetry views.
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError):
            rt.describe_table("obs_curated.unknown_secret_table")
    denials = [e for e in _events(caplog) if e["event"] == "policy_denied" and e.get("tool") == "describe_table"]
    assert denials and denials[-1]["error_class"] == "policy_denied" and denials[-1]["reason"]


class _LiveViewBQ(FakeBQClient):
    """Every table BigQuery returns is a VIEW, whatever its contract says."""

    def get_table(self, fq_name: str, **kwargs):
        meta = super().get_table(fq_name, **kwargs)
        meta.table_type = "VIEW"
        return meta


def test_views_carry_a_metadata_note_and_physical_tables_do_not():
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    listing = rt.list_tables()
    by_short = {t["table"]: t for t in listing["tables"]}
    assert listing["metadata_note"] == VIEW_METADATA_NOTE
    assert all("metadata_note" not in t for t in listing["tables"])
    assert by_short["obs_curated.granted_page_views_daily"]["physical_type"] == "view"
    assert "physical_type" not in by_short["obs_curated.request_activity_daily"]
    assert rt.describe_table("obs_telemetry.page_events_dedup")["metadata_note"] == VIEW_METADATA_NOTE
    assert "metadata_note" not in rt.describe_table("obs_curated.request_activity_daily")

    # A contract that says `table` still gets the note when BigQuery reports a VIEW.
    live_view = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=_LiveViewBQ())
    live_listing = live_view.list_tables()
    entry = {t["table"]: t for t in live_listing["tables"]}["obs_curated.request_activity_daily"]
    assert live_listing["metadata_note"] == VIEW_METADATA_NOTE
    assert "rows" not in entry and "metadata_note" not in entry and entry["physical_type"] == "view"
    assert live_view.describe_table("obs_curated.request_activity_daily")["metadata_note"] == VIEW_METADATA_NOTE


def test_discovered_views_carry_the_metadata_note():
    cfg = GatewayConfig(
        server_name="Test", billing_project="acme-bill", data_project="acme-dwh", location="EU",
        default_dataset="curated", allowed_datasets=(("acme-dwh", "curated"),), default_allow_dataset=True,
    )

    class DiscoveryBQ(FakeBQClient):
        def list_tables(self, dataset: str):
            return [SimpleNamespace(table_id="orders"), SimpleNamespace(table_id="orders_v")]

        def get_table(self, fq_name: str, **kwargs):
            meta = super().get_table(fq_name, **kwargs)
            meta.table_type = "VIEW" if fq_name.endswith("_v") else "TABLE"
            return meta

    listing = GatewayRuntime(cfg, bq_client=DiscoveryBQ()).list_tables()
    by_short = {t["table"]: t for t in listing["tables"]}
    assert listing["metadata_note"] == VIEW_METADATA_NOTE
    assert "rows" not in by_short["curated.orders_v"] and by_short["curated.orders_v"]["physical_type"] == "view"
    assert "metadata_note" not in by_short["curated.orders_v"]
    assert by_short["curated.orders"]["rows"] == 6723 and "metadata_note" not in by_short["curated.orders"]
    # A missing `require_partition_filter` reads as false, so a discovered table says when BigQuery demands one.
    assert by_short["curated.orders"]["require_partition_filter"] is True
    assert by_short["curated.orders"]["partition_field"] == "observation_date"


def test_partition_span_rejection_logs_a_schema_valid_error_class(caplog):
    cfg = load_gateway_config(OBS_CONFIG)
    bq = FakeBQClient()
    rt = GatewayRuntime(replace(cfg, limits=replace(cfg.limits, max_partition_span_days=30)), bq_client=bq)
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError, match="max_partition_span_days"):
        rt.run_query("SELECT path FROM request_activity_daily WHERE observation_date >= DATE '2000-01-01'")
    assert bq.executed_sql == []  # rejected before any BigQuery call, dry run included
    record = [r for r in caplog.records if r.name == "refdesk" and json.loads(r.getMessage())["event"] == "query_rejected"][-1]
    payload = {**json.loads(record.getMessage()), "severity": record.levelname, "logger": record.name}
    assert payload["error_class"] == "partition_span_exceeded"
    jsonschema.validate(payload, json.loads((SCHEMAS_DIR / "telemetry.v1.schema.json").read_text(encoding="utf-8")))


def test_run_query_returns_bytes_scanned_and_zero_row_hint():
    cfg = load_gateway_config(OBS_CONFIG)
    non_empty = GatewayRuntime(cfg, bq_client=FakeBQClient(bytes_processed=4952)).run_query(REQUEST_SQL)
    assert non_empty["bytes_scanned"] == 4952
    assert "hint" not in non_empty

    empty = GatewayRuntime(cfg, bq_client=FakeBQClient(rows=[], bytes_processed=0)).run_query(REQUEST_SQL)
    assert empty["bytes_scanned"] == 0
    assert empty["total_rows"] == 0
    assert "report_feedback" in empty["hint"] and "confirming" in empty["hint"]


def test_feedback_impact_goal_trace_id_schema_and_secret_scrubbing(caplog):
    from refdesk.telemetry import current_trace_id

    validator = jsonschema.Draft202012Validator(json.loads((SCHEMAS_DIR / "feedback.v1.schema.json").read_text()))
    cfg = load_gateway_config(OBS_CONFIG)
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient())
    t_trace = current_trace_id.set("a" * 32)
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            res = rt.report_feedback(
                kind="data_gap",
                summary="Need cache_hit_count on request_activity_daily.",
                urgency="low",
                impact="blocked",
                goal="Measure CDN cache efficiency for AI crawlers.",
                missing_entity="obs_curated.request_activity_daily.cache_hit_count",
                related_tables=["obs_curated.request_activity_daily"],
            )
    finally:
        current_trace_id.reset(t_trace)
    assert res["feedback_id"].startswith("fb_")
    fb_event = [e for e in _events(caplog) if e["event"] == "feedback"][-1]
    assert fb_event["impact"] == "blocked"
    assert fb_event["goal"] == "Measure CDN cache efficiency for AI crawlers."
    assert fb_event["trace_id"] == "a" * 32
    # Schema-stability placeholders are always emitted in log_record so BigQuery never drops first populated report.
    for key in ("missing_entity", "stuck_metric", "expected_vs_actual", "related_job_id", "suggested_grain", "impact", "goal", "trace_id"):
        assert key in fb_event
    # CloudEvent payload conforms to strict feedback.v1.schema.json.
    ce_data = {
        "client": fb_event["client"],
        "kind": fb_event["kind"],
        "urgency": fb_event["urgency"],
        "impact": fb_event["impact"],
        "goal": fb_event["goal"],
        "summary": fb_event["summary"],
        "missing_entity": fb_event["missing_entity"],
        "related_tables": fb_event["related_tables"],
        "trace_id": fb_event["trace_id"],
    }
    validator.validate({
        "specversion": "1.0",
        "type": "dev.refdesk.feedback.v1",
        "source": fb_event["ce_source"],
        "id": fb_event["feedback_id"],
        "time": fb_event["ce_time"],
        "datacontenttype": "application/json",
        "data": ce_data,
    })

    # Expanded secret scrubbing catches JWT, Slack, AWS, and DB URLs.
    for bad in (
        # Assembled at runtime so static secret scanners do not report this synthetic JWT.
        "Token " + ".".join(("eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "abc123def456ghi")),
        "Slack key xoxb-1234567890-abcdef1234",
        "AWS key AKIAIOSFODNN7EXAMPLE leaked",
        "DSN postgres://user:pass@db.internal:5432/prod failed",
    ):
        with pytest.raises(ToolError, match="secret or token"):
            rt.report_feedback(kind="frustration", summary=bad)

    # Blocked impact elevates low-urgency feedback to P1 in ticket synthesis.
    ticket = synthesize_ticket(
        config=cfg,
        feedback=FeedbackInput(
            feedback_id="fb_blocked123456",
            kind="data_gap",
            urgency="low",
            impact="blocked",
            goal="Measure edge POP distribution",
            summary="Need edge_colo column.",
            missing_entity="edge_colo",
            related_tables=("obs_curated.request_activity_daily",),
        ),
        telemetry=TelemetryEvidence(unique_actors=1, related_events_30d=1),
        warehouse_matches=[
            ColumnLocation("acme-observatory", "obs_curated", "request_activity_daily", "edge_colo", "STRING", "curated"),
        ],
    )
    assert ticket.priority == "P1" and ticket.root_cause == "unexposed_existing_column"


# ---------------------------------------------------------------------------
# CURRENT_DATE pinning, L3 result cache + singleflight, freshness, truncation hints, read-only registration
# ---------------------------------------------------------------------------

ACME_CONFIG = ROOT / "examples" / "acme-commerce" / "gateway.yaml"
REQUEST_FQ = "acme-observatory.obs_curated.request_activity_daily"
TELEMETRY_SCHEMA = json.loads((SCHEMAS_DIR / "telemetry.v1.schema.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
READ_ONLY_TOOLS = {
    "list_tables", "describe_table", "gateway_context", "list_metrics", "get_metric", "get_concept", "run_query",
}


def _ref(project: str, dataset: str, table: str) -> SimpleNamespace:
    return SimpleNamespace(project=project, dataset_id=dataset, table_id=table)


@contextmanager
def _caller(client="claude_ai", groups=("group:default/analytics",), rid="", trace="", actor=""):
    """Run as one MCP caller: the request context ContextVars the gateway reads."""
    tokens = [
        (var, var.set(value))
        for var, value in (
            (current_client, client), (current_actor_groups, tuple(groups)), (current_rid, rid),
            (current_trace_id, trace), (current_actor_id, actor),
        )
    ]
    try:
        yield
    finally:
        for var, token in reversed(tokens):
            var.reset(token)


def _freeze_now(monkeypatch, instant: datetime) -> list[datetime]:
    """Freeze `datetime.now` inside refdesk.server; move the clock by assigning to the returned list's item."""
    clock = [instant]

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0].astimezone(tz) if tz else clock[0].replace(tzinfo=None)

    monkeypatch.setattr(refdesk.server, "datetime", Frozen)
    return clock


def _query_events(caplog) -> list[dict]:
    events = [e for e in _events(caplog) if e["event"] == "query"]
    for event in events:
        jsonschema.validate(dict(event, logger="refdesk", severity="INFO"), TELEMETRY_SCHEMA)
    return events


def _no_cache(cfg: GatewayConfig) -> GatewayConfig:
    return replace(cfg, limits=replace(cfg.limits, result_cache_s=0))


def test_package_declares_runtime_dependencies_and_reports_version_0_3_0():
    import tomllib

    import refdesk

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert "tzdata>=2024.1" in project["dependencies"]
    # shipped.yaml is validated at config load, so a wheel installed without dev extras needs jsonschema and the schemas.
    assert "jsonschema>=4.20" in project["dependencies"]
    targets = pyproject["tool"]["hatch"]["build"]["targets"]
    assert targets["wheel"]["force-include"] == {"schemas": "refdesk/_schemas"}
    assert project["dynamic"] == ["version"] and refdesk.__version__ == "0.6.0"
    # PEP 639 license metadata (hatchling 1.27 writes License-Expression) and an sdist without tests, evals or examples.
    assert pyproject["build-system"]["requires"] == ["hatchling>=1.27,<2"]
    assert (project["license"], project["license-files"]) == ("MIT", ["LICENSE"])
    # PEP 639 deprecates license classifiers next to an SPDX expression; tools may reject the pair.
    assert not [c for c in project["classifiers"] if c.startswith("License ::")]
    assert all(set(author) == {"name"} for author in project["authors"])
    assert targets["sdist"]["only-include"] == ["src/refdesk", "schemas", "README.md", "LICENSE", "pyproject.toml"]


PINNABLE_SQL = (
    "SELECT provider_category FROM request_activity_daily WHERE observation_date >= "
    "DATE_SUB(CURRENT_DATE('America/Los_Angeles'), INTERVAL 7 DAY) AND observation_date < CURRENT_DATE()"
)


def _pinned(sql: str, la_day: str, utc_day: str) -> str:
    return sql.replace("CURRENT_DATE('America/Los_Angeles')", f"DATE '{la_day}'").replace("CURRENT_DATE()", f"DATE '{utc_day}'")


def test_run_query_pins_current_date_for_dry_run_and_execution_with_bundled_tzdata(monkeypatch, caplog):
    import zoneinfo

    from refdesk import query_guard

    clock = _freeze_now(monkeypatch, datetime(2026, 12, 17, 5, 30, tzinfo=timezone.utc))  # 21:30 Dec 16 in Los Angeles
    cfg = _no_cache(load_gateway_config(OBS_CONFIG))
    bq = FakeBQClient()
    # Like python:3.12-slim: no OS zoneinfo on the search path, only the tzdata package.
    zoneinfo.reset_tzpath(to=[])
    zoneinfo.ZoneInfo.clear_cache()
    query_guard._zone_names.cache_clear()
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            res = GatewayRuntime(cfg, bq_client=bq).run_query(PINNABLE_SQL)
            clock[0] = datetime(2026, 12, 18, 5, 30, tzinfo=timezone.utc)
            next_day = GatewayRuntime(cfg, bq_client=FakeBQClient()).run_query(PINNABLE_SQL)
    finally:
        zoneinfo.reset_tzpath()
        zoneinfo.ZoneInfo.clear_cache()
        query_guard._zone_names.cache_clear()

    day_one = _pinned(PINNABLE_SQL, "2026-12-16", "2026-12-17")
    assert bq.executed_sql == [(True, day_one), (False, day_one)]  # dry run and job both read literal dates
    assert res["pinned"] == {"CURRENT_DATE('America/Los_Angeles')": "2026-12-16", "CURRENT_DATE()": "2026-12-17"}
    assert next_day["pinned"] == {"CURRENT_DATE('America/Los_Angeles')": "2026-12-17", "CURRENT_DATE()": "2026-12-18"}
    first, second = _query_events(caplog)
    assert first["sql_fingerprint"] == sql_fingerprint(day_one) == second["sql_fingerprint"]  # days cluster together
    assert "pinned" not in GatewayRuntime(cfg, bq_client=FakeBQClient()).run_query(REQUEST_SQL)


def test_result_cache_hit_skips_bigquery_and_logs_under_the_second_caller(monkeypatch, caplog):
    _freeze_now(monkeypatch, NOW)
    bq = FakeBQClient()
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with _caller(client="claude_first", rid="rid-first-0001", trace="trace-first", actor="a_first"):
            first = rt.run_query(REQUEST_SQL, question_category="trend")
        with _caller(client="claude_second", rid="rid-second-002", trace="trace-second", actor="a_second"):
            second = rt.run_query(REQUEST_SQL, question_category="kpi_lookup")
    assert len(bq.executed_sql) == 2 and len(bq.job_configs) == 1  # one dry run + one job, both for the first call
    assert (first["served_from"], first["cache_hit"], first["bytes_billed"]) == ("bigquery", False, 1024)
    assert "cached_at_utc" not in first
    assert (second["served_from"], second["cache_hit"], second["bytes_billed"]) == ("refdesk_cache", True, 0)
    assert second["cached_at_utc"] == NOW.isoformat()
    assert second["job_id"] == first["job_id"] and second["rows"] == first["rows"]
    assert second["bytes_scanned"] == first["bytes_scanned"]

    leader, hit = _query_events(caplog)
    assert (leader["client"], leader["served_from"], leader["dry_run_bytes"]) == ("claude_first", "bigquery", 1024)
    assert (hit["client"], hit["actor_id"], hit["rid"], hit["trace_id"]) == ("claude_second", "a_second", "rid-second-002", "trace-second")
    assert (hit["served_from"], hit["cache_hit"], hit["bytes_billed"], hit["slot_ms"]) == ("refdesk_cache", True, 0, 0)
    assert hit["job_id"] == "bquxjob_fake_123" and hit["question_category"] == "kpi_lookup"
    assert hit["actor_groups"] == ["group:default/analytics"] and "dry_run_bytes" not in hit  # no dry run behind it

    # Every caller gets a private copy: mutating one answer never changes the next.
    second["rows"][0]["reqs"] = -1
    first["rows"].clear()
    assert rt.run_query(REQUEST_SQL)["rows"] == [{"provider_category": "assistant_fetch", "reqs": 42}]


def test_result_cache_entries_expire_after_result_cache_s(monkeypatch):
    mono = [1000.0]
    monkeypatch.setattr(refdesk.server, "time", SimpleNamespace(monotonic=lambda: mono[0]))
    cfg = load_gateway_config(OBS_CONFIG)
    bq = FakeBQClient()
    rt = GatewayRuntime(replace(cfg, limits=replace(cfg.limits, result_cache_s=60)), bq_client=bq)
    assert rt.run_query(REQUEST_SQL)["served_from"] == "bigquery"
    mono[0] += 59.9
    assert rt.run_query(REQUEST_SQL)["served_from"] == "refdesk_cache"
    mono[0] += 0.1
    assert rt.run_query(REQUEST_SQL)["served_from"] == "bigquery"
    assert len(bq.job_configs) == 2


def test_result_cache_s_zero_always_runs_bigquery():
    bq = FakeBQClient()
    rt = GatewayRuntime(_no_cache(load_gateway_config(OBS_CONFIG)), bq_client=bq)
    assert [rt.run_query(REQUEST_SQL)["served_from"] for _ in range(3)] == ["bigquery"] * 3
    assert len(bq.job_configs) == 3 and rt._result_cache_bytes == 0


def test_bigquery_cache_hits_are_reported_as_bigquery_cache(caplog):
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(cache_hit=True))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        res = rt.run_query(REQUEST_SQL)
        hit = rt.run_query(REQUEST_SQL)
    assert (res["served_from"], res["cache_hit"], res["bytes_billed"]) == ("bigquery_cache", True, 0)
    assert hit["served_from"] == "refdesk_cache"
    assert [e["served_from"] for e in _query_events(caplog)] == ["bigquery_cache", "refdesk_cache"]


def test_result_cache_never_crosses_groups(caplog):
    bq = FakeBQClient(rows=[{"customer_email": "person@example.com"}], referenced_tables=[_ref("acme-analytics", "staging", "customer_events")])
    rt = GatewayRuntime(load_gateway_config(ACME_CONFIG), bq_client=bq)
    pii_sql = "SELECT customer_email FROM staging.customer_events WHERE event_date >= DATE '2026-12-01'"
    with _caller(groups=("group:default/privacy",)):
        assert rt.run_query(pii_sql)["rows"] == [{"customer_email": "person@example.com"}]
        assert rt.run_query(pii_sql)["served_from"] == "refdesk_cache"
    calls = len(bq.executed_sql)

    # Groups that may not read the column are refused by their own policy check before any cache lookup.
    with caplog.at_level(logging.INFO, logger="refdesk"):
        for group, rule in (("marketing", "policy.default_deny"), ("analytics", "global.personal_data_restricted")):
            with _caller(client=f"claude_{group}", groups=(f"group:default/{group}",)), pytest.raises(ToolError, match="Query rejected") as exc_info:
                rt.run_query(pii_sql)
            assert "person@example.com" not in str(exc_info.value)
    assert len(bq.executed_sql) == calls
    refused = [e for e in _events(caplog) if e.get("client") in ("claude_marketing", "claude_analytics")]
    assert [(e["event"], e["client"], e["policy_rule"]) for e in refused] == [
        ("policy_denied", "claude_marketing", "policy.default_deny"),
        ("policy_denied", "claude_analytics", "global.personal_data_restricted"),
    ]

    # A query two groups may both run is cached once per group.
    orders_sql = "SELECT orders FROM orders_daily WHERE order_date BETWEEN DATE '2026-01-01' AND DATE '2026-03-31'"
    bq._ref_tables = [_ref("acme-analytics", "curated_mart", "orders_daily")]
    bq._rows = [{"orders": 1}]
    with _caller(groups=("group:default/privacy",)):
        assert rt.run_query(orders_sql)["rows"] == [{"orders": 1}]
    bq._rows = [{"orders": 2}]
    with _caller(groups=("group:default/marketing",)):
        marketing = rt.run_query(orders_sql)
    assert (marketing["served_from"], marketing["rows"]) == ("bigquery", [{"orders": 2}])
    with _caller(groups=("group:default/marketing", "group:default/marketing")):  # same group set, same entry
        assert rt.run_query(orders_sql)["served_from"] == "refdesk_cache"


def test_result_cache_evicts_least_recently_used_entries_past_the_byte_cap(monkeypatch):
    bq = FakeBQClient()
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq)

    def sql(day: int) -> str:
        return REQUEST_SQL.replace("2026-11-01", f"2026-11-{day:02d}")

    def served(day: int) -> str:
        return rt.run_query(sql(day))["served_from"]

    assert served(1) == "bigquery"
    size = rt._result_cache_bytes
    assert size > 0
    monkeypatch.setattr(refdesk.server, "MAX_RESULT_CACHE_BYTES", 2 * size + size // 2)  # room for two entries
    assert served(2) == "bigquery"
    assert served(1) == "refdesk_cache"            # day 1 is now the most recently used
    assert served(3) == "bigquery"                 # evicts day 2, the least recently used
    assert rt._result_cache_bytes == 2 * size
    assert served(1) == "refdesk_cache"
    assert served(2) == "bigquery"                 # was evicted; re-caching it evicts day 3
    assert served(3) == "bigquery"
    assert len(bq.job_configs) == 5

    # An entry larger than the whole cache is served but never cached.
    monkeypatch.setattr(refdesk.server, "MAX_RESULT_CACHE_BYTES", size - 1)
    tiny = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    assert [tiny.run_query(sql(9))["served_from"] for _ in range(2)] == ["bigquery", "bigquery"]
    assert tiny._result_cache_bytes == 0 and not tiny._result_cache


def test_result_cache_is_bounded_by_entry_count(monkeypatch):
    monkeypatch.setattr(refdesk.server, "MAX_RESULT_CACHE_ENTRIES", 2)
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    sqls = [REQUEST_SQL.replace("2026-11-01", f"2026-11-0{day}") for day in (1, 2, 3)]
    assert [rt.run_query(s)["served_from"] for s in sqls] == ["bigquery"] * 3
    assert len(rt._result_cache) == 2
    assert [rt.run_query(s)["served_from"] for s in (sqls[2], sqls[1], sqls[0])] == ["refdesk_cache", "refdesk_cache", "bigquery"]


def _run_concurrently(rt: GatewayRuntime, monkeypatch, sql: str, callers: int = 5) -> list:
    """Run `sql` from `callers` threads, each with its own identity; all pass their own policy check, then race."""
    checked = threading.Barrier(callers, timeout=10)
    real_check = refdesk.server.check_ast_and_policies

    def check_then_wait(*args, **kwargs):
        out = real_check(*args, **kwargs)
        checked.wait()
        return out

    monkeypatch.setattr(refdesk.server, "check_ast_and_policies", check_then_wait)

    def call(i: int):
        with _caller(client=f"client_{i}", rid=f"rid-{i}", trace=f"trace-{i}", actor=f"a_{i}"):
            try:
                return rt.run_query(sql)
            except ToolError as exc:
                return exc

    try:
        with ThreadPoolExecutor(max_workers=callers) as pool:
            return list(pool.map(call, range(callers)))
    finally:
        monkeypatch.setattr(refdesk.server, "check_ast_and_policies", real_check)


@pytest.mark.parametrize("result_cache_s", [300, 0])
def test_concurrent_identical_queries_share_one_bigquery_job(monkeypatch, caplog, result_cache_s):
    cfg = load_gateway_config(OBS_CONFIG)
    bq = FakeBQClient(result_delay=0.1)
    rt = GatewayRuntime(replace(cfg, limits=replace(cfg.limits, result_cache_s=result_cache_s)), bq_client=bq)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        results = _run_concurrently(rt, monkeypatch, REQUEST_SQL)
    assert len(bq.job_configs) == 1 and [dry for dry, _ in bq.executed_sql] == [True, False]
    assert all(r["rows"] == [{"provider_category": "assistant_fetch", "reqs": 42}] for r in results)
    assert sorted(r["served_from"] for r in results) == ["bigquery"] + ["refdesk_cache"] * 4

    events = _query_events(caplog)
    assert sorted(e["client"] for e in events) == [f"client_{i}" for i in range(5)]
    for event in events:
        i = event["client"].removeprefix("client_")
        assert (event["rid"], event["trace_id"], event["actor_id"]) == (f"rid-{i}", f"trace-{i}", f"a_{i}")
        assert event["job_id"] == "bquxjob_fake_123"
    leader = [e for e in events if e["served_from"] == "bigquery"]
    followers = [e for e in events if e["served_from"] == "refdesk_cache"]
    assert len(leader) == 1 and leader[0]["bytes_billed"] == 1024
    assert len(followers) == 4
    assert all(e["bytes_billed"] == 0 and e["cache_hit"] is True for e in followers)
    assert all(e["query_duration_ms"] >= 50 for e in followers)  # they really waited on the leader's job
    assert not rt._inflight

    rt.run_query(REQUEST_SQL)
    assert len(bq.job_configs) == (1 if result_cache_s else 2)


@pytest.mark.parametrize(
    ("error", "leader_text", "follower_text", "error_class"),
    [
        (gexc.BadRequest("Unrecognized name: language"), "BigQuery error (missing_column)", "BigQuery error (missing_column)", "missing_column"),
        (FuturesTimeoutError(), "cancellation was requested", "waiting on an identical query started by another request", "timeout"),
    ],
)
def test_leader_failure_reaches_every_follower_and_is_never_cached(monkeypatch, caplog, error, leader_text, follower_text, error_class):
    bq = FakeBQClient(result_delay=0.1, result_error=error)
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        results = _run_concurrently(rt, monkeypatch, REQUEST_SQL)
    assert len(bq.job_configs) == 1
    assert all(isinstance(r, ToolError) for r in results)
    messages = [str(r) for r in results]
    same_text = leader_text == follower_text
    assert sum(leader_text in m for m in messages) == (5 if same_text else 1)
    assert sum(follower_text in m for m in messages) == (5 if same_text else 4)
    errors = [e for e in _events(caplog) if e["event"] == "query_error"]
    assert sorted(e["client"] for e in errors) == [f"client_{i}" for i in range(5)]
    assert {e["error_class"] for e in errors} == {error_class}
    for event in errors:
        jsonschema.validate(dict(event, logger="refdesk", severity="INFO"), TELEMETRY_SCHEMA)
    if error_class == "timeout":
        assert bq.cancelled == ["bquxjob_fake_123"]  # only the request that started the job cancels it
    assert not rt._inflight and not rt._result_cache

    bq._result_error = None  # the error was not cached: the next identical call runs BigQuery again
    assert rt.run_query(REQUEST_SQL)["served_from"] == "bigquery"
    assert len(bq.job_configs) == 2


def test_lazy_bigquery_client_is_created_once_under_concurrency(monkeypatch):
    created = []

    def slow_client(**kwargs):
        time.sleep(0.05)
        created.append(kwargs)
        return SimpleNamespace(**kwargs)

    monkeypatch.setattr(refdesk.server.bigquery, "Client", slow_client)
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG))
    start = threading.Barrier(8, timeout=10)

    def get_client(_):
        start.wait()
        return rt.bq

    with ThreadPoolExecutor(max_workers=8) as pool:
        clients = list(pool.map(get_client, range(8)))
    assert len(created) == 1 and all(c is clients[0] for c in clients)


@pytest.mark.parametrize(("age_hours", "stale"), [(2, False), (30, True)])
def test_run_query_reports_data_as_of_and_staleness_for_a_table(monkeypatch, age_hours, stale):
    _freeze_now(monkeypatch, NOW)
    refreshed = NOW - timedelta(hours=age_hours)
    res = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(modified={REQUEST_FQ: refreshed})).run_query(REQUEST_SQL)
    assert res["data_as_of_utc"] == refreshed.isoformat()
    assert res["freshness_sla"] == "24h on request_activity_daily.observation_date"
    assert res["stale"] is stale
    assert "freshness_note" not in res


def test_join_reports_the_oldest_refresh_and_the_strictest_sla(monkeypatch):
    _freeze_now(monkeypatch, NOW)
    gsc_base = "acme-observatory.obs_searchconsole.searchdata_site_impression"
    bq = FakeBQClient(
        referenced_tables=[_ref(*REQUEST_FQ.split(".")), _ref(*gsc_base.split("."))],
        modified={REQUEST_FQ: NOW - timedelta(hours=2), gsc_base: NOW - timedelta(hours=30)},
    )
    res = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq).run_query(
        "SELECT r.provider_category, g.clicks FROM request_activity_daily AS r "
        "JOIN gsc_site_impressions_daily AS g ON g.data_date = r.observation_date "
        "WHERE r.observation_date >= DATE '2026-12-01' AND g.data_date >= DATE '2026-12-01'"
    )
    assert res["data_as_of_utc"] == (NOW - timedelta(hours=30)).isoformat()  # as fresh as its stalest input
    assert res["freshness_sla"] == "24h on request_activity_daily.observation_date"  # 24h beats the view's 48h
    assert res["stale"] is True  # 30h old: stale under the strictest SLA, though fresh under the view's own


GRANTED_SQL = "SELECT observation_date FROM granted_page_views_daily WHERE observation_date >= DATE '2026-12-01'"
URL_BASE = "acme-observatory.obs_searchconsole.searchdata_url_impression"
SITE_BASE = "acme-observatory.obs_searchconsole.searchdata_site_impression"


@pytest.mark.parametrize(
    "fake",
    [
        {"forbidden": [URL_BASE]},                                              # no upstream metadataViewer
        {"modified": {}},                                                       # metadata without a timestamp
        {"table_types": {URL_BASE: "VIEW"}, "modified": {URL_BASE: NOW}},       # view-only metadata
        {"forbidden": [SITE_BASE], "modified": {URL_BASE: NOW}},                # one base table unknown
    ],
    ids=["forbidden", "no_timestamp", "view", "partial"],
)
def test_authorized_view_without_base_table_metadata_reports_unknown_freshness(monkeypatch, fake):
    _freeze_now(monkeypatch, NOW)
    bq = FakeBQClient(referenced_tables=[_ref(*URL_BASE.split(".")), _ref(*SITE_BASE.split("."))], **fake)
    res = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq).run_query(GRANTED_SQL)
    assert res["data_as_of_utc"] is None
    assert res["freshness_note"] == FRESHNESS_UNAVAILABLE_NOTE
    assert res["freshness_sla"] == "24h on granted_page_views_daily.observation_date"
    assert "stale" not in res


def test_metadata_failure_after_the_job_degrades_freshness_instead_of_losing_the_result(monkeypatch, caplog):
    bq = FakeBQClient()

    def broken_get_table(fq_name, **kwargs):  # an error `_live_table_meta` does not handle itself
        raise ValueError("Unexpected tables.get payload")

    monkeypatch.setattr(bq, "get_table", broken_get_table)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        res = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq).run_query(REQUEST_SQL)
    assert res["rows"] == [{"provider_category": "assistant_fetch", "reqs": 42}]
    assert res["data_as_of_utc"] is None and res["freshness_note"] == FRESHNESS_UNAVAILABLE_NOTE
    failure = [e for e in _events(caplog) if e["event"] == "table_inspect"][-1]
    assert (failure["tool"], failure["found"], failure["error_class"]) == ("run_query", False, "internal")
    assert failure["reason"].startswith("ValueError")
    jsonschema.validate(dict(failure, logger="refdesk", severity="INFO"), TELEMETRY_SCHEMA)


def test_cached_result_keeps_freshness_and_recomputes_stale_per_caller(monkeypatch):
    clock = _freeze_now(monkeypatch, NOW)
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(modified={REQUEST_FQ: NOW - timedelta(hours=2)}))
    first = rt.run_query(REQUEST_SQL)
    clock[0] = NOW + timedelta(hours=23)  # wall clock moves on; the 300s monotonic cache window does not
    cached = rt.run_query(REQUEST_SQL)
    assert cached["served_from"] == "refdesk_cache" and cached["cached_at_utc"] == NOW.isoformat()
    assert (first["stale"], cached["stale"]) == (False, True)
    for key in ("data_as_of_utc", "freshness_sla"):
        assert cached[key] == first[key]


def test_truncation_hints_name_the_cap_that_cut_the_result():
    cfg = load_gateway_config(OBS_CONFIG)
    row_capped = GatewayRuntime(cfg, bq_client=FakeBQClient(rows=[{"n": i} for i in range(5)])).run_query(REQUEST_SQL, max_rows=2)
    assert row_capped["truncated_reason"] == "row_cap"
    assert row_capped["hint"] == (
        "Only 2 of 5 rows returned (row cap). Do NOT compute totals or averages from partial rows: aggregate in SQL "
        "(fewer GROUP BY columns) or use ORDER BY ... LIMIT for top-N. Dashboards must display a partial-data warning."
    )

    wide = [{"path": f"/p/{i}", "blob": "x" * 1000} for i in range(300)]
    size_capped = GatewayRuntime(cfg, bq_client=FakeBQClient(rows=wide)).run_query(REQUEST_SQL, max_rows=300)
    kept = len(size_capped["rows"])
    assert size_capped["truncated_reason"] == "response_size_cap" and 0 < kept < 300
    assert size_capped["hint"] == (
        f"Result truncated at the 64 KiB response limit after {kept} of 300 rows. The limit counts every row twice "
        '(text and structuredContent). Pass format "columns" to fit more rows, select fewer or narrower columns, or '
        "aggregate in SQL. Dashboards must display a partial-data warning."
    )
    _assert_longest_fitting_prefix(size_capped, wide)

    # One giant row: nothing fits, but BigQuery did return a row, so this is truncation, not an empty result.
    giant = GatewayRuntime(cfg, bq_client=FakeBQClient(rows=[{"blob": "x" * 100_001}])).run_query(REQUEST_SQL)
    assert (giant["rows"], giant["total_rows"], giant["truncated_reason"]) == ([], 1, "response_size_cap")
    assert giant["hint"].startswith("Result truncated at the 64 KiB response limit after 0 of 1 rows.")
    assert "0 rows" not in giant["hint"]


@pytest.mark.parametrize("text", ["中文", "\U0001f600", '"', "\\", "\n", "\x00", " "])
def test_the_row_cap_counts_escaped_bytes_of_both_copies(text):
    """Escapes cost up to 12 bytes per character in the text copy: the cap measures them, not characters."""
    rows = [{"note": text * 400} for _ in range(300)]
    result = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=rows)).run_query(REQUEST_SQL, max_rows=300)
    kept = len(result["rows"])
    assert 0 < kept < 300 and result["truncated_reason"] == "response_size_cap"
    _assert_longest_fitting_prefix(result, rows)


def _assert_longest_fitting_prefix(result, rows, stamp_reserve=MAX_ERROR_BYTES):
    """`result` holds the longest row prefix whose whole tool result fits 64 KiB: one more row would not. A runtime
    without an MCP server assumes the largest serverInfo stamp a bounded error result allows."""
    kept = len(result["rows"])
    assert result["rows"] == rows[:kept]
    assert estimate_tool_result_bytes(result, stamp_reserve=stamp_reserve) <= MAX_RESULT_BYTES
    more = {**result, "rows": rows[: kept + 1], "hint": result["hint"].replace(f"after {kept} of", f"after {kept + 1} of")}
    assert estimate_tool_result_bytes(more, stamp_reserve=stamp_reserve) > MAX_RESULT_BYTES


def test_wide_columns_keep_the_longest_prefix_that_fits_inside_the_runtime():
    columns = [f"column_with_a_long_name_{i:03d}" for i in range(240)]
    rows = [{column: "v" for column in columns} for _ in range(30)]
    result = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=rows)).run_query(REQUEST_SQL, max_rows=30)
    assert 0 < len(result["rows"]) < 30 and result["truncated_reason"] == "response_size_cap"
    _assert_longest_fitting_prefix(result, rows)


MANY_PINS_SQL = (
    "SELECT provider_category FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'"
    + "".join(
        f" AND observation_date <= CURRENT_DATE('{zone}')"
        for zone in ("America/Argentina/Buenos_Aires", "America/Indiana/Indianapolis", "America/North_Dakota/New_Salem",
                     "Australia/Lord_Howe", "Pacific/Kiritimati")
    )
)


def test_a_cache_hit_gets_every_row_its_own_smaller_envelope_fits(monkeypatch, caplog):
    """The cached rows are fitted beside the fields every caller shares, not beside the leader's own: a follower
    without the leader's long `pinned` map gets the rows that fit beside its own fields, and logs those rows."""
    _freeze_now(monkeypatch, NOW)
    literal_sql, pinned = pin_current_date(MANY_PINS_SQL, now_utc=NOW)  # the same query with the dates written out
    assert len(pinned) == 5
    rows = [{"provider_category": f"{i:03d}" + "x" * 97} for i in range(400)]
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=rows))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        leader = rt.run_query(MANY_PINS_SQL, max_rows=400)
        follower = rt.run_query(literal_sql, max_rows=400)
    assert (leader["served_from"], follower["served_from"]) == ("bigquery", "refdesk_cache")
    assert leader["pinned"] == pinned and "pinned" not in follower
    assert len(follower["rows"]) > len(leader["rows"])  # its header is smaller by more than a row
    for result in (leader, follower):
        assert result["truncated_reason"] == "response_size_cap"
        _assert_longest_fitting_prefix(result, rows)
    assert [(e["served_from"], e["rows_returned"]) for e in _query_events(caplog)] == [
        ("bigquery", len(leader["rows"])), ("refdesk_cache", len(follower["rows"])),
    ]


def test_a_result_that_fits_whole_is_never_cut_for_lack_of_a_reserve():
    """One 29,000-character row takes about 58 KB in both copies: with short metadata the whole result fits."""
    rows = [{"blob": "x" * 29_000}]
    result = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=rows)).run_query(REQUEST_SQL)
    assert (result["rows"], result["truncated"], result["truncated_reason"]) == (rows, False, None)
    assert "hint" not in result


def test_run_query_description_instructions_and_view_note_point_agents_at_data_as_of():
    mcp, _ = create_mcp_server(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    description = {t.name: t for t in mcp._tool_manager.list_tools()}["run_query"].description
    assert description == (
        "Run one read-only BigQuery SELECT on approved tables. Filter on the partition column. Compute totals and rates "
        'in SQL, never from returned rows; row-level SELECTs are allowed (wide rows: format "columns"). State source, '
        "timezone, freshness, caveats."
    )
    assert len(description) < 250 and "\n" not in description
    # Totals come from SQL, but a request for raw rows is not refused: no blanket "aggregate in SQL" anywhere.
    assert (
        "3. Call `run_query` with one BigQuery Standard SQL SELECT. Always filter on partition/date columns. Compute "
        "totals and rates in SQL, never from returned rows; row-level SELECTs of permitted columns are allowed within "
        "the row cap."
    ) in mcp.instructions.splitlines()
    assert "aggregate in SQL" not in description + mcp.instructions
    # The dashboard guidance no longer fits the description; the server instructions carry it.
    assert (
        "Dashboards: run one aggregated query per panel, display data_as_of_utc as 'Updated ...', warn when stale or "
        "truncated, and set refresh intervals no shorter than freshness_sla. For year-over-year comparisons under a "
        "partition span limit, read each period in its own CTE."
    ) in mcp.instructions
    assert "run_query returns data_as_of_utc when base-table metadata is accessible" in VIEW_METADATA_NOTE
    assert "query the view to check data" not in VIEW_METADATA_NOTE


def test_disabled_feedback_registers_only_read_only_tools():
    cfg = load_gateway_config(OBS_CONFIG)
    mcp, rt = create_mcp_server(replace(cfg, feedback=replace(cfg.feedback, enabled=False)), bq_client=FakeBQClient())
    tools = mcp._tool_manager.list_tools()
    assert {t.name for t in tools} == READ_ONLY_TOOLS
    assert all(t.annotations.read_only_hint is True for t in tools)
    with pytest.raises(ToolError, match="Feedback submission is disabled"):  # direct calls are refused too
        rt.report_feedback(kind="data_gap", summary="Need a language breakdown on request activity.")


VOLATILE_SQL = {
    "generate_uuid": "SELECT GENERATE_UUID() AS id FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01' LIMIT 1",
    # With a real table in scope a bare CURRENT_DATE may be its column, so pinning leaves it alone.
    "unpinned_current_date": (
        "SELECT provider_category FROM request_activity_daily "
        "WHERE observation_date >= DATE '2026-11-01' AND observation_date <= CURRENT_DATE"
    ),
    "current_timestamp": (
        "SELECT CURRENT_TIMESTAMP() AS asked_at, provider_category FROM request_activity_daily "
        "WHERE observation_date >= DATE '2026-11-01'"
    ),
    # CURRENT_DATE() is not pinned next to CURRENT_TIMESTAMP(), so both stay volatile.
    "mixed_clocks": (
        "SELECT CURRENT_DATE() = CAST(CURRENT_TIMESTAMP() AS DATE) AS same_day FROM request_activity_daily "
        "WHERE observation_date >= DATE '2026-11-01'"
    ),
}


@pytest.mark.parametrize("sql", VOLATILE_SQL.values(), ids=VOLATILE_SQL.keys())
def test_volatile_queries_bypass_the_result_cache_and_singleflight(monkeypatch, caplog, sql):
    cfg = load_gateway_config(OBS_CONFIG)
    assert cfg.limits.result_cache_s == 300
    bq = FakeBQClient()
    rt = GatewayRuntime(cfg, bq_client=bq)
    first, second = rt.run_query(sql), rt.run_query(sql)
    assert (first["served_from"], second["served_from"]) == ("bigquery", "bigquery")
    assert "pinned" not in first and "cached_at_utc" not in second
    assert [text for dry, text in bq.executed_sql if not dry] == [sql, sql]  # both ran, as written
    assert not rt._result_cache and rt._result_cache_bytes == 0

    # Overlapping identical requests each run their own job, even with the result cache off.
    racing = FakeBQClient(result_delay=0.1)
    rt = GatewayRuntime(_no_cache(cfg), bq_client=racing)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="refdesk"):
        results = _run_concurrently(rt, monkeypatch, sql, callers=2)
    assert [r["served_from"] for r in results] == ["bigquery", "bigquery"]
    assert len(racing.job_configs) == 2 and not rt._inflight
    assert [e["served_from"] for e in _query_events(caplog)] == ["bigquery", "bigquery"]


def test_pinned_current_date_still_shares_through_the_result_cache_and_singleflight(monkeypatch):
    _freeze_now(monkeypatch, NOW)
    pinned_sql, pinned = pin_current_date(PINNABLE_SQL, now_utc=NOW)
    assert pinned and not analyze_sql_ast(pinned_sql, "acme-observatory", "obs_curated").has_volatile_expression
    cfg = load_gateway_config(OBS_CONFIG)
    bq = FakeBQClient()
    rt = GatewayRuntime(cfg, bq_client=bq)
    assert [rt.run_query(PINNABLE_SQL)["served_from"] for _ in range(2)] == ["bigquery", "refdesk_cache"]
    assert len(bq.job_configs) == 1

    racing = FakeBQClient(result_delay=0.1)
    results = _run_concurrently(GatewayRuntime(_no_cache(cfg), bq_client=racing), monkeypatch, PINNABLE_SQL, callers=2)
    assert sorted(r["served_from"] for r in results) == ["bigquery", "refdesk_cache"]
    assert len(racing.job_configs) == 1


def test_table_metadata_lookups_are_bounded_per_request_and_across_retries():
    bq = FakeBQClient()
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq)
    rt.run_query(REQUEST_SQL)
    rt.list_tables()
    assert len(bq.get_table_calls) > 1
    for call in bq.get_table_calls:
        assert call["timeout"] == 5.0
        assert call["retry"].deadline == 5.0  # BigQuery's default retry would keep going for 600 s


@pytest.mark.parametrize(
    "error",
    [TimeoutError(), FuturesTimeoutError(), gexc.RetryError("Timeout of 5.0s exceeded", cause=None)],
    ids=["timeout", "futures_timeout", "retry_deadline"],
)
def test_metadata_timeout_degrades_to_contract_metadata_without_losing_the_result(monkeypatch, caplog, error):
    bq = FakeBQClient()

    def timing_out(fq_name, retry=None, timeout=None):
        raise error

    monkeypatch.setattr(bq, "get_table", timing_out)
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=bq)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        assert rt._live_table_meta(REQUEST_FQ) is None
        res = rt.run_query(REQUEST_SQL)
        described = rt.describe_table("request_activity_daily")
    assert res["rows"] == [{"provider_category": "assistant_fetch", "reqs": 42}]
    assert res["data_as_of_utc"] is None and res["freshness_note"] == FRESHNESS_UNAVAILABLE_NOTE
    assert described["rows"] is None and [c["name"] for c in described["columns"]]  # contract-only metadata
    failures = [e for e in _events(caplog) if e["event"] == "table_inspect" and e["found"] is False]
    assert len(failures) == 3
    for event in failures:  # handled in `_live_table_meta`, not by run_query's last-resort handler
        assert "tool" not in event and event["error_class"] == "timeout"
        jsonschema.validate(dict(event, logger="refdesk", severity="INFO"), TELEMETRY_SCHEMA)


def test_singleflight_followers_wait_query_timeout_plus_thirty_seconds(monkeypatch):
    waits = []

    class RecordingFuture(Future):
        def result(self, timeout=None):
            waits.append(timeout)
            return super().result(timeout)

    monkeypatch.setattr(refdesk.server, "Future", RecordingFuture)
    cfg = load_gateway_config(OBS_CONFIG)
    results = _run_concurrently(GatewayRuntime(cfg, bq_client=FakeBQClient(result_delay=0.1)), monkeypatch, REQUEST_SQL, callers=2)
    assert sorted(r["served_from"] for r in results) == ["bigquery", "refdesk_cache"]
    assert waits == [cfg.limits.query_timeout_s + 30.0]


def test_unquoted_yaml_dates_in_free_text_fields_load_as_text(tmp_path):
    path = tmp_path / "gateway.yaml"
    path.write_text(textwrap.dedent("""\
        server:
          name: "Standalone dates"
          instructions: 2026-12-17
        bigquery:
          billing_project: "acme-standalone"
          default_dataset: "mart"
        tables:
          - table: orders_daily
            description: 2026-12-17
            instructions: 2026-12-17
            owner: 2026
            freshness: 2026-12-17
            columns:
              - {name: order_date, type: DATE, description: 2026-12-17, personal_data: none}
              - {name: orders, type: INT64, personal_data: none}
        metrics:
          - name: orders
            sql: SUM(orders)
            description: 2026-12-17
            owner: 2026
            caveats: 2026-12-17
            synonyms: ["2026-12-17", "42"]  # lookup keys: a number or date YAML would retype must be quoted
            source_tables: [mart.orders_daily]
        concepts:
          - title: Order
            description: 2026-12-17
            owner: 2026
            body: 2026-12-17
            agent_rules: [2026-12-17]
            not_to_be_confused_with: [2026]
    """), encoding="utf-8")
    cfg = load_gateway_config(path)
    spec = cfg.find_table("orders_daily")
    assert (spec.freshness, spec.description, spec.instructions, spec.owner) == ("2026-12-17", "2026-12-17", "2026-12-17", "2026")
    assert spec.columns[0].description == "2026-12-17" and spec.freshness_sla_seconds is None
    assert (cfg.metrics[0].description, cfg.metrics[0].owner, cfg.metrics[0].caveats) == ("2026-12-17", "2026", "2026-12-17")
    assert cfg.metrics[0].synonyms == ("2026-12-17", "42")
    assert (cfg.concepts[0].description, cfg.concepts[0].owner, cfg.concepts[0].body_markdown) == ("2026-12-17", "2026", "2026-12-17")
    assert cfg.concepts[0].agent_rules == ("2026-12-17",) and cfg.concepts[0].not_to_be_confused_with == ("2026",)
    assert cfg.instructions_extra == "2026-12-17"
    assert re.fullmatch(r"[0-9a-f]{64}", cfg.config_digest)

    bq = FakeBQClient(rows=[{"orders": 3}], referenced_tables=[_ref("acme-standalone", "mart", "orders_daily")])
    rt = GatewayRuntime(cfg, bq_client=bq)
    sql = "SELECT SUM(orders) AS orders FROM orders_daily WHERE order_date >= DATE '2026-12-01'"
    first = rt.run_query(sql)
    assert first["rows"] == [{"orders": 3}] and "freshness_sla" not in first and "stale" not in first
    assert rt.run_query(sql)["served_from"] == "refdesk_cache"
    assert rt.list_tables()["tables"][0]["freshness_sla"] == "2026-12-17"
    assert "2026-12-17" in rt.semantic.build_server_instructions() and "SUM(orders)" in rt.semantic.export_claude_skill()


def test_config_digest_encodes_values_json_cannot():
    cfg = GatewayConfig(
        server_name="Test", billing_project="acme-bill", data_project="acme-dwh", location="EU", default_dataset="curated",
        tables=(TableSpec(dataset_id="curated.orders", project="acme-dwh", dataset="curated", table="orders", freshness=date(2026, 12, 17)),),
    )
    assert re.fullmatch(r"[0-9a-f]{64}", cfg.config_digest)


# --- 0.2.1: literal-free failure telemetry, exact NUMERIC on the wire, Gate 4 non-disclosure ---------------------

MARKER = "zq9-marker@example.com"  # a literal a refused query might carry; it must never reach telemetry by default
PARSE_ERROR_SQL = f"SELECT provider_category FROM request_activity_daily WHERE path = '{MARKER}' GROUP"


def _sql_logging(enabled: bool) -> GatewayConfig:
    cfg = load_gateway_config(OBS_CONFIG)  # the fixture opts in with `log_refused_sql: true`
    return replace(cfg, telemetry=replace(cfg.telemetry, log_refused_sql=enabled))


def _failure_events(caplog) -> list[dict]:
    return [e for e in _events(caplog) if e["event"] in ("query_rejected", "query_error", "policy_denied")]


def test_refused_sql_logging_is_off_by_default():
    from refdesk.config import TelemetryConfig

    assert TelemetryConfig().log_refused_sql is False
    assert load_gateway_config(ROOT / "examples/standalone/gateway.yaml").telemetry.log_refused_sql is False
    assert load_gateway_config(OBS_CONFIG).telemetry.log_refused_sql is True  # the fixture's explicit opt-in


MARKER_SQL = ("SELECT provider_category FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01' "
              f"AND provider_category = '{MARKER}'")


@pytest.mark.parametrize(("sql", "result_error"), [
    pytest.param(PARSE_ERROR_SQL, None, id="parser"),
    pytest.param(MARKER_SQL, gexc.BadRequest(
        f"Bad double value: '{MARKER}'", errors=[{"reason": "invalidQuery", "message": f"Bad double value: '{MARKER}'"}]),
        id="provider"),
    pytest.param(MARKER_SQL, RuntimeError(f"driver choked on {MARKER}"), id="internal"),
])
def test_failure_telemetry_quotes_no_sql_unless_opted_in(caplog, sql, result_error):
    for enabled in (False, True):
        caplog.clear()
        rt = GatewayRuntime(_sql_logging(enabled), bq_client=FakeBQClient(result_error=result_error))
        with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError):
            rt.run_query(sql)
        (event,) = _failure_events(caplog)
        assert event["error_class"] and event["reason"]
        serialized = json.dumps(event)
        if enabled:
            assert MARKER in serialized and event["sql"] == sql[:4000]
        else:
            assert MARKER not in serialized and "zq9" not in serialized and "sql" not in event
            assert event["sql_fingerprint"] == sql_fingerprint(sql)  # fingerprints stay, independently


def test_safe_failure_reasons_keep_their_policy_and_recovery_signals(caplog):
    rt = GatewayRuntime(_sql_logging(False), bq_client=FakeBQClient(result_error=gexc.BadRequest(
        f"Unrecognized name: {MARKER}", errors=[{"reason": "invalidQuery", "message": f"Unrecognized name: {MARKER}"}])))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError):
            rt.run_query("SELECT secret_col FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'")
        with pytest.raises(ToolError):
            rt.run_query(REQUEST_SQL.replace("provider_category", "provider_category AS p"))
    denial, provider = _failure_events(caplog)
    assert denial["error_class"] == "uncontracted_column" and "secret_col" in denial["reason"]
    assert "request_activity_daily" in denial["reason"] and "Permitted columns" in denial["reason"]
    assert provider["reason"] == "BigQuery BadRequest (invalidQuery); error_class missing_column."
    assert provider["error_class"] == "missing_column"


def test_refused_sql_opt_in_is_capped_at_4000_characters(caplog):
    long_sql = PARSE_ERROR_SQL.replace("GROUP", "AND path = '" + "x" * 5000 + "' GROUP")
    rt = GatewayRuntime(_sql_logging(True), bq_client=FakeBQClient())
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError):
        rt.run_query(long_sql)
    (event,) = _failure_events(caplog)
    assert event["sql"] == long_sql[:4000] and len(event["reason"]) <= 500


def test_sql_echoing_rejections_all_carry_a_log_reason():
    """Every QueryRejected whose message interpolates SQL text (`.sql(...)` or a parser exception) sets log_reason."""
    import ast as pyast

    source = (ROOT / "src/refdesk/query_guard.py").read_text()
    echoing = []
    for node in pyast.walk(pyast.parse(source)):
        if not (isinstance(node, pyast.Call) and getattr(node.func, "id", "") in ("QueryRejected", "_unsupported")):
            continue
        message = node.args[0] if node.args else None
        quotes_sql = isinstance(message, pyast.JoinedStr) and any(
            isinstance(part, pyast.Call) and getattr(part.func, "attr", "") == "sql"
            or isinstance(part, pyast.Name) and part.id == "exc"
            for value in message.values if isinstance(value, pyast.FormattedValue) for part in pyast.walk(value.value)
        )
        if quotes_sql:
            echoing.append((node.lineno, {kw.arg for kw in node.keywords}))
    assert len(echoing) >= 7
    assert [line for line, keywords in echoing if "log_reason" not in keywords] == []


@pytest.mark.parametrize(("value", "wire"), [
    (Decimal("123456789012345.678901234"), "123456789012345.678901234"),
    (Decimal("1.50"), "1.50"),
    (Decimal("1E+5"), "100000"),
    (Decimal("-0.000000001"), "-0.000000001"),
    (Decimal("9" * 38 + "." + "9" * 38), "9" * 38 + "." + "9" * 38),  # BIGNUMERIC scale
    (Decimal("0"), "0"),
    (Decimal("NaN"), "NaN"),
    (Decimal("Infinity"), "Infinity"),
    (Decimal("-Infinity"), "-Infinity"),
])
def test_jsonable_serializes_decimal_as_an_exact_fixed_point_string(value, wire):
    from refdesk.query_guard import jsonable

    assert jsonable(value) == wire
    assert jsonable({"a": [value, None, 2, 2.5, True]}) == {"a": [wire, None, 2, 2.5, True]}


def test_numeric_cells_reach_the_caller_exactly_fresh_and_cached(monkeypatch):
    _freeze_now(monkeypatch, NOW)
    row = {"revenue": Decimal("123456789012345.678901234"), "rates": [Decimal("0.10"), Decimal("2E-9")],
           "nested": {"m": Decimal("7.000")}, "missing": None, "count": 3, "ratio": 0.25}
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=[row]))
    fresh = rt.run_query(REQUEST_SQL)
    cached = rt.run_query(REQUEST_SQL)
    expected = {"revenue": "123456789012345.678901234", "rates": ["0.10", "0.000000002"], "nested": {"m": "7.000"},
                "missing": None, "count": 3, "ratio": 0.25}
    assert (fresh["served_from"], cached["served_from"]) == ("bigquery", "refdesk_cache")
    assert fresh["rows"] == [expected] == cached["rows"]


def test_numeric_strings_count_toward_the_response_size_cap(caplog):
    rows = [{"n": Decimal("1." + "1" * 70)} for _ in range(5000)]
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(rows=rows))
    res = rt.run_query(REQUEST_SQL, max_rows=1000)
    assert res["truncated_reason"] == "response_size_cap" and 0 < len(res["rows"]) < 1000
    assert all(r == {"n": "1." + "1" * 70} for r in res["rows"])
    assert estimate_tool_result_bytes(res, stamp_reserve=rt.stamp_reserve) <= MAX_RESULT_BYTES


HIDDEN_BASE = SimpleNamespace(project="acme-observatory", dataset_id="obs_secret_upstream", table_id="hidden_base_tbl")


def test_gate4_names_no_upstream_table_in_the_tool_result_or_telemetry(caplog):
    rt = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient(referenced_tables=[HIDDEN_BASE]))
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError) as raised:
        rt.run_query(REQUEST_SQL)
    (event,) = _failure_events(caplog)
    assert (event["error_class"], event["denied_resource"]) == ("outside_dataset", "upstream_outside_allowed_datasets")
    for text in (str(raised.value), json.dumps(event)):
        assert "obs_secret_upstream" not in text and "hidden_base_tbl" not in text


def test_check_query_dry_run_names_no_upstream_table(monkeypatch, capsys):
    from refdesk import cli

    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBQClient(referenced_tables=[HIDDEN_BASE]))
    code = cli.cmd_check_query(SimpleNamespace(config=str(OBS_CONFIG), sql=REQUEST_SQL, groups="", dry_run=True))
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and out["denied_resource"] == "upstream_outside_allowed_datasets"
    assert "obs_secret_upstream" not in json.dumps(out) and "hidden_base_tbl" not in json.dumps(out)
