import asyncio
import json
import logging
import re
from dataclasses import replace

import httpx
import jsonschema
import pytest
from google.api_core.exceptions import BadRequest

from refdesk import telemetry
from refdesk.config import FeedbackConfig, SourceStatusConfig, TelemetryConfig, load_gateway_config
from refdesk.feedback import FeedbackRejected, RateLimiter, build_feedback_event
from refdesk.server import GatewayRuntime, ToolError
from test_server_and_triage import FakeBQClient, SCHEMAS_DIR, OBS_CONFIG


def _validator(name):
    schema = json.loads((SCHEMAS_DIR / f"{name}.v1.schema.json").read_text())
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)


async def _emit_requests():
    barrier = asyncio.Barrier(2)

    async def app(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        await barrier.wait()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b"{}"})

    transport = httpx.ASGITransport(app=telemetry.RequestLog(app))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        responses = await asyncio.gather(
            client.post(
                "/mcp",
                headers={"mcp-protocol-version": "2025-03-26", "mcp-method": "initialize", "accept": "application/json"},
                json={
                    "method": "initialize",
                    "id": 1,
                    "params": {
                        "clientInfo": {"name": "test-client"},
                        "protocolVersion": "2025-03-26",
                        "_meta": {"traceparent": "trace-from-body"},
                    },
                },
            ),
            client.post(
                "/mcp",
                headers={"x-cloud-trace-context": "trace-from-header/1", "mcp-session-id": "test-session"},
                json=[{"method": "tools/list"}, {"method": 1}, None],
            ),
        )
    assert [response.status_code for response in responses] == [200, 200]


def test_all_emitted_telemetry_events_match_schema_and_keep_stable_types(caplog, monkeypatch):
    runtime = GatewayRuntime(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())
    sql = "SELECT provider_category FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'"
    with caplog.at_level(logging.INFO, logger=telemetry.LOGGER_NAME):
        asyncio.run(asyncio.wait_for(_emit_requests(), timeout=5))
        runtime.list_tables()
        runtime.describe_table("obs_telemetry.page_events_dedup")
        runtime.list_metrics()
        runtime.get_metric("ai crawler share")
        runtime.get_concept("search_performance")
        with pytest.raises(ToolError):
            runtime.describe_table("external.hidden.records")
        runtime.run_query(sql)
        assert runtime.run_query(sql)["served_from"] == "refdesk_cache"  # the cached event keeps the same types
        with pytest.raises(ToolError, match="Query rejected"):
            runtime.run_query("DELETE FROM request_activity_daily WHERE TRUE")

        def missing_column(*args, **kwargs):
            raise BadRequest("Unrecognized name: language")

        monkeypatch.setattr(runtime.bq, "query", missing_column)
        with pytest.raises(ToolError, match="BigQuery error"):  # a different query: the cached result cannot answer it
            runtime.run_query(sql.replace("2026-11-01", "2026-10-01"))
        runtime.report_feedback(
            kind="data_gap",
            summary="The report needs a language breakdown.",
            missing_entity="language",
            stuck_metric="requests",
            expected_vs_actual="Expected a language breakdown for requests.",
            related_tables=["obs_curated.request_activity_daily"],
            related_job_id="test_job",
            suggested_grain="day and language",
        )
        status_cfg = replace(
            load_gateway_config(OBS_CONFIG),
            source_status=SourceStatusConfig(table="acme-observatory.obs_curated.source_status"),
        )
        GatewayRuntime(status_cfg, bq_client=FakeBQClient()).run_query(sql)

    validator = _validator("telemetry")
    formatter = telemetry.JsonLineFormatter()
    events = [json.loads(formatter.format(record)) for record in caplog.records if record.name == telemetry.LOGGER_NAME]
    assert {event["event"] for event in events} == set(validator.schema["properties"]["event"]["enum"])
    field_types = {}
    for event in events:
        validator.validate(event)
        for field, value in event.items():
            assert field_types.setdefault(field, type(value)) is type(value)
    type_names = {str: "string", bool: "boolean", int: "integer", list: "array"}
    declared = validator.schema["properties"]
    for field, actual_type in field_types.items():
        assert declared.get(field, {}).get("type") == type_names[actual_type], field

    requests = [event for event in events if event["event"].startswith("request")]
    by_trace = {
        trace: [event for event in requests if event["trace_id"] == trace]
        for trace in ("trace-from-body", "trace-from-header")
    }
    for pair in by_trace.values():
        assert [event["event"] for event in pair] == ["request_received", "request"]
        assert pair[0]["rid"] == pair[1]["rid"]
        assert pair[1]["complete"] is True
    assert by_trace["trace-from-body"][0]["rid"] != by_trace["trace-from-header"][0]["rid"]
    assert "mcp_session_id" not in by_trace["trace-from-body"][1]
    assert by_trace["trace-from-header"][1]["mcp_session_id"] == "test-session"


def test_telemetry_schema_rejects_undeclared_fields():
    validator = _validator("telemetry")
    with pytest.raises(jsonschema.ValidationError, match="Additional properties"):
        validator.validate({"event": "query", "logger": "refdesk", "severity": "INFO", "undeclared": 1})


@pytest.mark.parametrize("served_from", ["bigquery", "bigquery_cache", "refdesk_cache"])
def test_telemetry_schema_accepts_each_served_from(served_from):
    validator = _validator("telemetry")
    assert validator.schema["additionalProperties"] is False
    validator.validate({"event": "query", "logger": "refdesk", "severity": "INFO", "served_from": served_from})


@pytest.mark.parametrize("served_from", ["BigQuery", "cache", "", None, 1, ["bigquery"]])
def test_telemetry_schema_rejects_unknown_served_from(served_from):
    with pytest.raises(jsonschema.ValidationError):
        _validator("telemetry").validate({"event": "query", "logger": "refdesk", "severity": "INFO", "served_from": served_from})


def test_every_served_from_value_the_runtime_emits_validates(caplog):
    cfg = load_gateway_config(OBS_CONFIG)
    sql = "SELECT provider_category FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'"
    with caplog.at_level(logging.INFO, logger=telemetry.LOGGER_NAME):
        fresh = GatewayRuntime(cfg, bq_client=FakeBQClient())
        fresh.run_query(sql)
        fresh.run_query(sql)
        GatewayRuntime(cfg, bq_client=FakeBQClient(cache_hit=True)).run_query(sql)
    validator = _validator("telemetry")
    formatter = telemetry.JsonLineFormatter()
    events = [json.loads(formatter.format(r)) for r in caplog.records if r.name == telemetry.LOGGER_NAME]
    for event in events:
        validator.validate(event)
    assert [e["served_from"] for e in events if e["event"] == "query"] == ["bigquery", "refdesk_cache", "bigquery_cache"]


@pytest.mark.parametrize("error_class", ["uncontracted_column", "unqualified_column", "unsupported_construct", "internal"])
def test_telemetry_schema_accepts_guard_and_internal_errors(error_class):
    _validator("telemetry").validate(
        {"event": "query_rejected", "logger": "refdesk", "severity": "INFO", "error_class": error_class}
    )


def test_telemetry_toggle_preserves_explicit_feedback(caplog):
    with caplog.at_level(logging.INFO, logger=telemetry.LOGGER_NAME):
        try:
            telemetry.set_telemetry_enabled(False)
            assert telemetry.is_telemetry_enabled() is False
            telemetry.safe_log(lambda: {"event": "query"})
            telemetry.safe_log(lambda: {"event": "feedback"})
        finally:
            telemetry.set_telemetry_enabled(True)
        assert telemetry.is_telemetry_enabled() is True
        telemetry.safe_log(lambda: {"event": "query"})
    assert [json.loads(record.getMessage())["event"] for record in caplog.records] == ["feedback", "query"]


def test_explicit_enabled_overrides_the_process_wide_setting(caplog):
    with caplog.at_level(logging.INFO, logger=telemetry.LOGGER_NAME):
        try:
            telemetry.set_telemetry_enabled(False)
            telemetry.safe_log(lambda: {"event": "query", "n": 1}, enabled=True)
        finally:
            telemetry.set_telemetry_enabled(True)
        telemetry.safe_log(lambda: {"event": "query", "n": 2}, enabled=False)
        telemetry.safe_log(lambda: {"event": "feedback", "n": 3}, enabled=False)
    assert [json.loads(record.getMessage())["n"] for record in caplog.records] == [1, 3]


@pytest.mark.parametrize("salt", ["", "refdesk-default"])
def test_pseudonymize_actor_requires_non_default_salt(salt):
    config = TelemetryConfig(actor_id_mode="hashed", actor_hash_salt=salt)
    with pytest.raises(ValueError, match="REFDESK_ACTOR_HASH_SALT"):
        telemetry.pseudonymize_actor("alice@example.com", config)
    assert telemetry.pseudonymize_actor("", config) == ""
    assert telemetry.pseudonymize_actor("alice", replace(config, actor_id_mode="none")) == ""
    assert telemetry.pseudonymize_actor("alice", replace(config, actor_id_mode="raw")) == "alice"
    actor_id = telemetry.pseudonymize_actor("alice@example.com", replace(config, actor_hash_salt="test-custom-salt"))
    assert re.fullmatch(r"a_[0-9a-f]{16}", actor_id)


def test_formatter_wraps_foreign_json_and_preserves_structured_refdesk_logs():
    formatter = telemetry.JsonLineFormatter()
    message = '{"logger":"refdesk","event":"feedback","foreign_field":123}'
    record = logging.LogRecord("uvicorn.error", logging.INFO, __file__, 0, message, (), None)
    assert json.loads(formatter.format(record)) == {"message": message, "logger": "uvicorn.error", "severity": "INFO"}
    record.name = telemetry.LOGGER_NAME
    record.msg = '{"event":"request","complete":true}'
    assert json.loads(formatter.format(record)) == {
        "event": "request", "complete": True, "logger": "refdesk", "severity": "INFO",
    }


def _feedback(config, **overrides):
    fields = {
        "client": "test-client",
        "actor_id": "a_0123456789abcdef",
        "actor_groups": ("group:default/analytics",),
        "rid": "test-request",
        "kind": "data_gap",
        "summary": "The report needs a language breakdown.",
    }
    return build_feedback_event(config=config, rate_limiter=RateLimiter(10), **(fields | overrides))


def test_feedback_rejects_sensitive_text_and_table_dumps():
    config = load_gateway_config(OBS_CONFIG)
    for summary, reason in [
        ("Please contact alice@example.com", "email address"),
        ("My token is bearer " + "x" * 24, "secret or token"),
        ("col1|col2|col3|col4|col5", "pasted data table"),
        ("col1\tcol2\tcol3\tcol4\tcol5\n1\t2\t3\t4\t5", "pasted data table"),
    ]:
        with pytest.raises(FeedbackRejected, match=reason):
            _feedback(config, summary=summary)


def test_feedback_envelope_matches_schema_and_sample():
    validator = _validator("feedback")
    sample = json.loads(OBS_CONFIG.with_name("sample_feedback_language.json").read_text())
    sample.pop("telemetry")
    validator.validate(sample)
    payload = _feedback(load_gateway_config(OBS_CONFIG))
    validator.validate(payload.cloudevent)


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"kind": "custom"}, "Invalid feedback kind"),
        ({"summary": "x" * 501}, "500 characters"),
        ({"client": "x" * 65}, "client"),
        ({"actor_id": "x" * 65}, "actor_id"),
        ({"actor_groups": ("x" * 129,)}, "actor_groups"),
        ({"rid": "x" * 65}, "rid"),
    ],
)
def test_feedback_rejects_fields_outside_envelope_limits(fields, reason):
    config = replace(
        load_gateway_config(OBS_CONFIG),
        feedback=FeedbackConfig(allowed_kinds=("data_gap", "custom"), max_summary_chars=600),
    )
    with pytest.raises(FeedbackRejected, match=reason):
        _feedback(config, **fields)


def test_ticket_schema_accepts_unknown_root_cause_and_checks_probe_fields():
    validator = _validator("ticket")
    ticket = {
        "ticket_id": "ticket-1",
        "title": "Investigate the language breakdown",
        "root_cause": "unknown",
        "priority": "P2",
        "owner": "analytics",
        "demand_evidence": {
            "unique_actors": 0, "related_events_30d": 1, "summary_quotes": [], "actor_provenance": "anonymous",
        },
        "warehouse_reality": {"searched_tokens": [], "matches": [], "probe_truncated": True, "probe_skipped": False},
        "proposed_changes": [],
        "acceptance_sql": "",
    }
    validator.validate(ticket)
    for section, field, invalid in [
        ("demand_evidence", "actor_provenance", []),
        ("warehouse_reality", "probe_truncated", "true"),
        ("warehouse_reality", "probe_skipped", 0),
    ]:
        invalid_ticket = ticket | {section: ticket[section] | {field: invalid}}
        with pytest.raises(jsonschema.ValidationError, match="is not of type"):
            validator.validate(invalid_ticket)
