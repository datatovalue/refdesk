"""v0.3 policy tags: the opt-in `bigquery.strict_flat_schema` deny-only profile, `expected_policy_tag`, BigQuery error
redaction at the MCP output boundary, `refdesk verify-tags [--canary]` and the live Tier A tag probe.

Every module is imported whole and every new name is looked up inside the test, so each test fails on its own on a
gateway without these features.
"""
from __future__ import annotations

import dataclasses
import importlib
import json
import logging
import re
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from google.api_core import exceptions as gexc
from google.cloud import bigquery
from mcp.server.mcpserver.exceptions import ToolError
from test_demand import ACME
from test_mcp_scoping import VERSIONS, Wire, gateway
from test_server_and_triage import FakeBQClient, _events
from test_triage_live import FakeBigQuery

import refdesk.server
from refdesk import cli, evidence, query_guard, semantic
from refdesk import config as config_mod
from refdesk import spec as S
from refdesk.config import ColumnSpec, GatewayConfig, load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.server import GatewayRuntime

ROOT = Path(__file__).resolve().parents[1]
STANDALONE = yaml.safe_load((ROOT / "examples" / "standalone" / "gateway.yaml").read_text(encoding="utf-8"))
ANALYTICS = ("group:default/analytics",)
TAG = "projects/acme-governance/locations/eu/taxonomies/1234/policyTags/5678"
SAME_TAXONOMY = "projects/acme-governance/locations/eu/taxonomies/1234/policyTags/9999"
ORDERS = "acme-dwh.curated.orders_daily"
RAW = "acme-dwh.curated.raw_events"
ORDERS_REF = SimpleNamespace(project="acme-dwh", dataset_id="curated", table_id="orders_daily")
WINDOW = "order_date >= DATE '2026-11-01' AND order_date <= DATE '2026-11-30'"
MARKER = "leak-marker-never-echoed"
CONTAINERS = ("attributes", "items", "payload")
# Live columns of orders_daily as the warehouse holds them; `sessions` is contracted as INT64 but is a RECORD there.
LIVE = {
    "order_date": "DATE", "orders": "INT64", "sessions": "RECORD", "net_revenue_eur": "NUMERIC",
    "buyer_email_hash": "STRING", "attributes": "RECORD", "items": "STRING", "payload": "JSON", "card_number": "STRING",
}


def verify_tags():
    return importlib.import_module("refdesk.verify_tags")


def write_config(tmp_path, *, strict=True, cache_s=0, extra=None) -> Path:
    """The standalone example plus container columns, a policy-tagged column and a table without a column contract."""
    doc = json.loads(json.dumps(STANDALONE))
    doc["bigquery"]["limits"]["result_cache_s"] = cache_s
    if strict is not None:
        doc["bigquery"]["strict_flat_schema"] = strict
    doc["telemetry"] = {"enabled": True, "log_refused_sql": True}
    orders = doc["tables"][0]
    orders["columns"] += [
        {"name": "attributes", "type": "STRUCT<channel STRING>", "description": "Session attributes"},
        {"name": "items", "type": "ARRAY<STRING>", "description": "Basket item ids"},
        {"name": "payload", "type": "JSON", "description": "Raw event payload"},
        {"name": "card_number", "type": "STRING", "description": "Card number", "expected_policy_tag": TAG},
    ]
    doc["tables"].append({"id": "curated.raw_events", "table": "raw_events", "description": "Raw landing table."})
    doc["policies"].insert(1, {
        "id": "yaml.allow_raw", "effect": "permit", "resource_kind": "dataset", "resource_id": "curated.raw_events",
        "groups": list(ANALYTICS),
    })
    for key, value in (extra or {}).items():
        doc["bigquery"][key] = value
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def strict_config(tmp_path, **kwargs) -> GatewayConfig:
    return load_gateway_config(write_config(tmp_path, **kwargs))


def _field(name: str, field_type: str) -> bigquery.SchemaField:
    if field_type == "RECORD":
        return bigquery.SchemaField(name, "RECORD", fields=[bigquery.SchemaField("channel", "STRING")])
    return bigquery.SchemaField(name, field_type, mode="REPEATED" if name == "items" else "NULLABLE")


class SchemaFake(FakeBQClient):
    """A FakeBQClient whose dry runs report the result schema, as BigQuery's do, and whose tables have typed fields."""

    def __init__(self, *, output=(("orders", "INT64", "NULLABLE"),), live=None, **kwargs):
        kwargs.setdefault("referenced_tables", [ORDERS_REF])
        kwargs.setdefault("rows", [{"orders": 3}])
        super().__init__(**kwargs)
        self.output, self.live = output, dict(LIVE if live is None else live)

    def query(self, sql, job_config=None):
        job = super().query(sql, job_config=job_config)
        if getattr(job_config, "dry_run", False) and self.output is not None:
            job.schema = [bigquery.SchemaField(n, t, mode=m) for n, t, m in self.output]
        return job

    def get_table(self, fq_name, retry=None, timeout=None):
        table = super().get_table(fq_name, retry=retry, timeout=timeout)
        table.schema = [_field(n, t) for n, t in self.live.items()]
        return table


def _executions(bq: FakeBQClient) -> list[bigquery.QueryJobConfig]:
    return list(bq.job_configs)


# --- Strict profile: configuration --------------------------------------------------------------------------------

def test_strict_profile_is_off_by_default_and_a_strict_boolean(tmp_path):
    assert load_gateway_config(write_config(tmp_path, strict=None)).strict_flat_schema is False
    assert strict_config(tmp_path).strict_flat_schema is True
    with pytest.raises(ValueError, match="strict_flat_schema"):
        load_gateway_config(write_config(tmp_path, strict="true"))
    config = strict_config(tmp_path)
    with pytest.raises(ValueError, match="strict_flat_schema"):
        dataclasses.replace(config, strict_flat_schema=1)


@pytest.mark.parametrize("cache_s", [60, 300])
def test_strict_profile_refuses_a_result_cache_at_load(tmp_path, cache_s):
    with pytest.raises(ValueError, match=r"result_cache_s: 0"):
        load_gateway_config(write_config(tmp_path, cache_s=cache_s))
    assert load_gateway_config(write_config(tmp_path, strict=False, cache_s=cache_s)).limits.result_cache_s == cache_s
    relaxed = load_gateway_config(write_config(tmp_path, strict=False, cache_s=cache_s))
    with pytest.raises(ValueError, match="result_cache_s"):
        dataclasses.replace(relaxed, strict_flat_schema=True)


def test_expected_policy_tag_is_a_full_resource_name(tmp_path):
    assert ColumnSpec("c", expected_policy_tag=TAG).expected_policy_tag == TAG
    for bad in ("policyTags/5678", TAG + "/x", "projects/p/locations/eu/taxonomies/abc/policyTags/1", 5):
        with pytest.raises(ValueError, match="expected_policy_tag"):
            ColumnSpec("c", expected_policy_tag=bad)
    path = write_config(tmp_path)
    path.write_text(path.read_text(encoding="utf-8").replace(TAG, "not-a-tag"), encoding="utf-8")
    with pytest.raises(ValueError, match="expected_policy_tag"):
        load_gateway_config(path)


def test_strict_profile_is_part_of_the_spec_check_config_comparison():
    assert "strict_flat_schema" in S._CONFIG_FIELDS


# --- Strict profile: run_query, run_metric, describe_table, list_tables, skills ------------------------------------

@pytest.mark.parametrize("column", [*CONTAINERS, "card_number"])
def test_strict_profile_blocks_containers_and_tagged_columns_in_run_query(tmp_path, column):
    bq = SchemaFake()
    rt = GatewayRuntime(strict_config(tmp_path), bq_client=bq)
    for sql in (
        f"SELECT {column} FROM orders_daily WHERE {WINDOW}",
        f"SELECT orders FROM orders_daily WHERE {WINDOW} AND {column} IS NOT NULL",
        f"SELECT COUNT(DISTINCT TO_JSON_STRING({column})) AS n FROM orders_daily WHERE {WINDOW}",
        f"SELECT * FROM orders_daily WHERE {WINDOW}",
    ):
        with pytest.raises(ToolError):
            rt.run_query(sql)
    assert bq.executed_sql == [] and _executions(bq) == []
    assert rt.run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")["rows"] == [{"orders": 3}]


def test_a_tagged_column_is_never_served_even_without_the_strict_profile(tmp_path):
    config = strict_config(tmp_path, strict=False, cache_s=0)
    orders = config.tables[0]
    decision = PolicyEngine(config).can_access_column(ANALYTICS, orders, orders.column_map()["card_number"])
    assert not decision.allowed and decision.rule_id == "bigquery.policy_tag"
    bq = SchemaFake()
    rt = GatewayRuntime(config, bq_client=bq)
    with pytest.raises(ToolError, match="policy tag"):
        rt.run_query(f"SELECT card_number FROM orders_daily WHERE {WINDOW}")
    names = [c["name"] for c in rt.describe_table("orders_daily")["columns"]]
    assert "card_number" not in names and "attributes" in names  # containers are served when the profile is off


def test_strict_profile_checks_the_dry_run_result_schema(tmp_path, caplog):
    config = strict_config(tmp_path)
    sql = f"SELECT orders FROM orders_daily WHERE {WINDOW}"
    nested = SchemaFake(output=(("orders", "RECORD", "NULLABLE"),))
    with pytest.raises(ToolError, match="flat"):
        GatewayRuntime(config, bq_client=nested).run_query(sql)
    repeated = SchemaFake(output=(("orders", "INT64", "REPEATED"),))
    with pytest.raises(ToolError):
        GatewayRuntime(config, bq_client=repeated).run_query(sql)
    unknown = SchemaFake(output=None)  # no result schema: nothing proves the columns are flat
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError):
            GatewayRuntime(config, bq_client=unknown).run_query(sql)
    assert [(e["error_class"], e["policy_rule"]) for e in _events(caplog) if e["event"] == "query_rejected"] == [
        ("internal", "bigquery.strict_flat_schema")]
    assert _executions(nested) == _executions(repeated) == _executions(unknown) == []
    # The same result schema passes when the profile is off.
    relaxed = strict_config(tmp_path, strict=False)
    assert GatewayRuntime(relaxed, bq_client=SchemaFake(output=(("orders", "RECORD", "NULLABLE"),))).run_query(sql)


def test_strict_profile_never_reuses_a_result_and_bypasses_the_bigquery_cache(tmp_path):
    sql = f"SELECT orders FROM orders_daily WHERE {WINDOW}"
    bq = SchemaFake()
    rt = GatewayRuntime(strict_config(tmp_path), bq_client=bq)
    first, second = rt.run_query(sql), rt.run_query(sql)
    assert first["served_from"] == second["served_from"] == "bigquery"
    assert len(_executions(bq)) == 2 and all(c.use_query_cache is False for c in _executions(bq))
    assert not rt._inflight

    metric_bq = SchemaFake(rows=[{"metric_value": Decimal("0.25")}], output=(("metric_value", "FLOAT64", "NULLABLE"),))
    metric_rt = GatewayRuntime(strict_config(tmp_path), bq_client=metric_bq)
    for _ in range(2):
        assert metric_rt.run_metric("conversion_rate", "2026-11-01", "2026-11-30")["value"] == "0.25"
    assert len(_executions(metric_bq)) == 2 and all(c.use_query_cache is False for c in _executions(metric_bq))

    relaxed_bq = SchemaFake()
    GatewayRuntime(strict_config(tmp_path, strict=False), bq_client=relaxed_bq).run_query(sql)
    assert _executions(relaxed_bq)[0].use_query_cache is None  # BigQuery's default when the profile is off


def test_a_metric_reading_a_column_the_gateway_never_serves_fails_at_load(tmp_path):
    config = strict_config(tmp_path)
    metric = dataclasses.replace(config.metrics[0], sql_expression="COUNT(DISTINCT card_number)")
    with pytest.raises(ValueError, match="never serves"):
        query_guard.executable_metric(metric, config)
    on_container = dataclasses.replace(config.metrics[0], sql_expression="COUNT(payload)")
    with pytest.raises(ValueError, match="never serves"):
        query_guard.executable_metric(on_container, config)


def test_strict_profile_describes_and_lists_only_flat_contracts(tmp_path):
    bq = SchemaFake()
    rt = GatewayRuntime(strict_config(tmp_path), bq_client=bq)
    assert [t["table"] for t in rt.list_tables()["tables"]] == ["curated.orders_daily"]
    described = rt.describe_table("orders_daily")
    names = [c["name"] for c in described["columns"]]
    assert names == ["order_date", "orders", "net_revenue_eur"]  # `sessions` is a RECORD in the warehouse
    text = json.dumps(described)
    for hidden in (*CONTAINERS, "card_number", "sessions", "buyer_email_hash", "channel", TAG):
        assert hidden not in text
    assert described["restricted_column_count"] == 6
    bq.get_table_calls.clear()
    with pytest.raises(ToolError):
        rt.describe_table("raw_events")
    assert bq.get_table_calls == []  # an uncontracted table's live schema is never read, let alone shown

    relaxed = GatewayRuntime(strict_config(tmp_path, strict=False), bq_client=SchemaFake())
    assert "curated.raw_events" in [t["table"] for t in relaxed.list_tables()["tables"]]
    assert "payload" in [c["name"] for c in relaxed.describe_table("raw_events")["columns"]]


def _with_metrics(config: GatewayConfig) -> GatewayConfig:
    """`config` plus discovery-only metrics reading a container, the tagged column and the uncontracted table."""
    base = config.metrics[0]
    extra = (
        dataclasses.replace(base, metric_id="metric:payload_events", name="payload_events", display_name="Payload events",
                            sql_expression="COUNT(payload)", executable=False, date_field="", synonyms=()),
        dataclasses.replace(base, metric_id="metric:card_count", name="card_count", display_name="Card count",
                            sql_expression="COUNT(DISTINCT card_number)", executable=False, date_field="", synonyms=()),
        dataclasses.replace(base, metric_id="metric:raw_volume", name="raw_volume", display_name="Raw volume",
                            sql_expression="SUM(bytes)", executable=False, date_field="", synonyms=(),
                            source_tables=(RAW,)),
    )
    return dataclasses.replace(config, metrics=(*config.metrics, *extra))


def test_strict_profile_hides_containers_tagged_columns_and_uncontracted_tables_from_skills(tmp_path):
    config = _with_metrics(strict_config(tmp_path))
    engine = semantic.SemanticEngine(config, PolicyEngine(config))
    skill = engine.export_claude_skill(actor_groups=ANALYTICS)
    assert "conversion_rate" in skill and "curated.orders_daily" in skill
    for hidden in ("payload", "card_count", "card_number", "raw_volume", "raw_events", TAG):
        assert hidden not in skill
    assert [m["name"] for m in engine.list_metrics(ANALYTICS)] == ["conversion_rate"]
    # The operator's all-access export lists every metric, but never a table the profile does not serve.
    assert "raw_events" not in engine.export_claude_skill(actor_groups=None).split("## Approved Tables", 1)[1]

    relaxed = _with_metrics(strict_config(tmp_path, strict=False))
    relaxed_engine = semantic.SemanticEngine(relaxed, PolicyEngine(relaxed))
    relaxed_skill = relaxed_engine.export_claude_skill(actor_groups=ANALYTICS)
    assert "payload_events" in relaxed_skill and "raw_volume" in relaxed_skill and "raw_events" in relaxed_skill
    assert "card_count" not in relaxed_skill  # a tagged column is never served, profile or not


# --- BigQuery error redaction (always on) ---------------------------------------------------------------------------

PROVIDER_ERRORS = [
    gexc.BadRequest(f"Unrecognized name: {MARKER} at [1:8]"),
    gexc.Forbidden(f"Access Denied: BigQuery: User has no fine-grained reader on {TAG} for column {MARKER}",
                   errors=[{"reason": "accessDenied", "message": MARKER}]),
    gexc.InternalServerError(f"Backend error near {MARKER}"),
    gexc.BadRequest(f"Query exceeded limit for bytes billed: 10. {MARKER}"),
]


@pytest.mark.parametrize("strict", [True, False])
@pytest.mark.parametrize("error", PROVIDER_ERRORS, ids=lambda e: type(e).__name__)
def test_provider_errors_never_reach_the_caller_or_telemetry(tmp_path, caplog, strict, error):
    rt = GatewayRuntime(strict_config(tmp_path, strict=strict), bq_client=SchemaFake(result_error=error))
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError) as raised:
            rt.run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")
    message = str(raised.value)
    assert MARKER not in message and TAG not in message and "Unrecognized" not in message
    error_class = re.fullmatch(r"BigQuery error \((\w+)\): .+", message).group(1)
    assert message == refdesk.server.GatewayRuntime._provider_error_text(rt, error_class)  # a fixed text per class
    logged = caplog.text + json.dumps(_events(caplog))
    assert MARKER not in logged and TAG not in logged
    (failure,) = [e for e in _events(caplog) if e["event"] == "query_error"]
    assert failure["error_class"] == error_class
    assert failure["reason"] == f"BigQuery {type(error).__name__} ({failure['reason'].split('(')[1].split(')')[0]}); error_class {error_class}."


def test_api_errors_outside_a_job_and_in_metadata_are_redacted(tmp_path, caplog, monkeypatch):
    bq = SchemaFake(result_error=gexc.RetryError(f"Deadline of 60s exceeded {MARKER}", cause=None))
    rt = GatewayRuntime(strict_config(tmp_path), bq_client=bq)

    def denied(*args, **kwargs):
        raise gexc.Forbidden(f"Access Denied: Table {MARKER}")

    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError, match="Internal query execution error"):
            rt.run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")
        monkeypatch.setattr(bq, "get_table", denied)
        rt.list_tables()
    assert MARKER not in caplog.text + json.dumps(_events(caplog))
    failures = [e for e in _events(caplog) if e["event"] == "table_inspect" and e["found"] is False]
    assert failures and all(e["reason"] == "BigQuery Forbidden (unknown); error_class other." for e in failures)


@pytest.mark.parametrize("version", VERSIONS)
def test_the_mcp_response_carries_a_category_and_reference_not_the_provider_message(tmp_path, capfd, version):
    error = gexc.Forbidden(f"Access Denied: policy tag {TAG} column {MARKER}", errors=[{"reason": "accessDenied"}])
    with gateway(strict_config(tmp_path), SchemaFake(result_error=error)) as gw:
        reply = Wire(gw.client, version, key="analytics").call(
            "run_query", {"sql": f"SELECT orders FROM orders_daily WHERE {WINDOW}"},
        )
    raw = reply.raw.decode("utf-8")
    assert MARKER not in raw and TAG not in raw and "BigQuery error (policy_denied)" in raw
    logs = capfd.readouterr()
    events = [json.loads(line) for line in (logs.out + logs.err).splitlines() if line.startswith("{")]
    (failure,) = [e for e in events if e.get("event") == "query_error"]
    assert f"Reference: {failure['rid']}." in raw  # the caller's correlation ID is the telemetry event's rid
    assert MARKER not in logs.out + logs.err and TAG not in logs.out + logs.err


# --- verify-tags ---------------------------------------------------------------------------------------------------

def _table(fields, *, table_type="TABLE", name=ORDERS):
    project, dataset, table = name.split(".")
    return bigquery.Table.from_api_repr({
        "tableReference": {"projectId": project, "datasetId": dataset, "tableId": table},
        "type": table_type, "etag": "etag-42", "lastModifiedTime": "1766361600000",
        "schema": {"fields": fields},
    })


def _flat(name, field_type="STRING", tags=None, **extra):
    field = {"name": name, "type": field_type, "mode": "NULLABLE", **extra}
    if tags is not None:
        field["policyTags"] = {"names": list(tags)}
    return field


def orders_table(card_tags=(TAG,), *, drop=(), extra=()):
    fields = [_flat("order_date", "DATE"), _flat("orders", "INT64"), _flat("sessions", "INT64"),
              _flat("net_revenue_eur", "NUMERIC"), _flat("buyer_email_hash"),
              {"name": "attributes", "type": "RECORD", "mode": "NULLABLE", "fields": [_flat("channel")]},
              _flat("items", mode="REPEATED"), _flat("payload", "JSON"), _flat("card_number", tags=card_tags)]
    return _table([f for f in fields if f["name"] not in drop] + list(extra))


class TagWarehouse:
    """`tables.get` and `query` for verify-tags. `tables` maps a name to a Table or an exception; `denied` holds the
    columns the canary identity may not read; every query job and its config are recorded."""

    def __init__(self, tables, denied=()):
        self.tables, self.denied = dict(tables), set(denied)
        self.queries: list[tuple[str, bigquery.QueryJobConfig, str]] = []
        self.get_table_calls: list[str] = []

    def get_table(self, name, retry=None, timeout=None):
        self.get_table_calls.append(str(name))
        found = self.tables.get(str(name))
        if found is None:
            raise gexc.NotFound(f"Not found: Table {name}")
        if isinstance(found, Exception):
            raise found
        return found

    def query(self, sql, job_config=None, timeout=None):
        column = re.match(r"SELECT `(\w+)` FROM ", sql).group(1)
        dry = bool(job_config.dry_run)
        self.queries.append((sql, job_config, column))
        denial = gexc.Forbidden(
            f"Access Denied: BigQuery BigQuery: User does not have permission to access policy tag {TAG} on {MARKER}",
            errors=[{"reason": "accessDenied"}],
        )
        if column in self.denied and dry:
            raise denial  # BigQuery refuses a dry run on a column the caller may not read

        def result(timeout=None, max_results=None):
            if column in self.denied:
                raise denial
            return iter([(f"{MARKER}-cell-value",)])

        return SimpleNamespace(total_bytes_processed=128, result=result)


def _checks(report, kind=None):
    return {(c["field"], c["reason"]): c["status"] for c in report["checks"] if kind is None or c["kind"] == kind}


def run_verify(config, bq, *, canary=False):
    vt = verify_tags()
    checks = vt.verify_tags(bq, config, canary=canary)
    return vt.summarize(checks, config, canary=canary)


def test_verify_tags_passes_when_every_expected_tag_is_on_its_field(tmp_path):
    config = strict_config(tmp_path, strict=False)
    bq = TagWarehouse({ORDERS: orders_table()})
    code, report = run_verify(config, bq)
    assert (code, report["status"]) == (0, "pass")
    (check,) = report["checks"]
    assert (check["table"], check["field"], check["status"], check["reason"]) == (ORDERS, "card_number", "PASS", "tag_present")
    assert check["actual_policy_tags"] == [TAG] and check["table_etag"] == "etag-42"
    assert check["table_modified_utc"].startswith("2025-12-22")
    assert bq.get_table_calls == [ORDERS] and bq.queries == []  # metadata only: nothing is queried


@pytest.mark.parametrize(("table", "reason"), [
    (orders_table(card_tags=None), "tag_missing"),
    (orders_table(card_tags=()), "tag_missing"),
    (orders_table(card_tags=(SAME_TAXONOMY,)), "wrong_tag"),
    (orders_table(card_tags=(TAG, SAME_TAXONOMY)), "wrong_tag"),
    (orders_table(drop=("card_number",)), "missing_field"),
    (None, "missing_table"),
])
def test_verify_tags_reports_drift(tmp_path, table, reason):
    config = strict_config(tmp_path, strict=False)
    code, report = run_verify(config, TagWarehouse({ORDERS: table} if table is not None else {}))
    assert (code, report["status"]) == (2, "drift")
    assert _checks(report) == {("card_number", reason): "DRIFT"}


@pytest.mark.parametrize(("table", "reason"), [
    (gexc.Forbidden("Access Denied: Table: User does not have bigquery.tables.get"), "metadata_unreadable"),
    (gexc.ServiceUnavailable("backend"), "metadata_unreadable"),
    (gexc.RetryError("Deadline exceeded", cause=None), "metadata_unreadable"),
    (TimeoutError(), "metadata_unreadable"),
    (_table([_flat("card_number")], table_type="VIEW"), "not_a_physical_table"),
    (orders_table(card_tags=(TAG,), drop=("card_number",),
                  extra=[_flat("card_number", tags=(TAG,), dataPolicies=[{"name": "masking"}])]), "unknown_data_policy"),
])
def test_verify_tags_is_indeterminate_when_it_cannot_read_the_tags(tmp_path, table, reason):
    config = strict_config(tmp_path, strict=False)
    code, report = run_verify(config, TagWarehouse({ORDERS: table}))
    assert (code, report["status"]) == (1, "indeterminate")
    assert _checks(report) == {("card_number", reason): "INDETERMINATE"}
    assert "Access Denied" not in json.dumps(report)  # an error's type and reason code, never its message


def test_verify_tags_under_the_strict_profile_checks_every_physical_column(tmp_path):
    config = strict_config(tmp_path)
    live = orders_table(extra=[_flat("ssn", tags=(SAME_TAXONOMY,)), _flat("utm_campaign")])
    code, report = run_verify(config, TagWarehouse({ORDERS: live, RAW: _table([_flat("x")], name=RAW)}))
    assert code == 2
    checks = _checks(report)
    assert checks[("card_number", "tag_present")] == "PASS"
    assert checks[("order_date", "clear")] == "PASS" and checks[("attributes", "not_served")] == "PASS"
    assert checks[("ssn", "uncontracted_field")] == checks[("utm_campaign", "uncontracted_field")] == "DRIFT"
    # raw_events has no column contract: every physical column is uncontracted under the profile.
    assert [c["status"] for c in report["checks"] if c["table"] == RAW] == ["DRIFT"]
    drifted = orders_table(drop=("sessions",), extra=[{"name": "sessions", "type": "RECORD", "fields": [_flat("a")]}])
    assert _checks(run_verify(config, TagWarehouse({ORDERS: drifted, RAW: _table([], name=RAW)}))[1])[
        ("sessions", "container_field")] == "DRIFT"
    tagged_served = orders_table(drop=("orders",), extra=[_flat("orders", "INT64", tags=(SAME_TAXONOMY,))])
    assert _checks(run_verify(config, TagWarehouse({ORDERS: tagged_served}))[1])[("orders", "unexpected_tag")] == "DRIFT"


def test_verify_tags_with_nothing_to_verify_does_not_pass(tmp_path):
    config = strict_config(tmp_path, strict=False)
    config = dataclasses.replace(config, tables=tuple(
        dataclasses.replace(t, columns=tuple(dataclasses.replace(c, expected_policy_tag="") for c in t.columns))
        for t in config.tables
    ))
    code, report = run_verify(config, TagWarehouse({}))
    assert (code, report["status"], report["checks"]) == (1, "indeterminate", [])


@pytest.mark.parametrize(("denied", "status", "reason"), [
    ({"card_number"}, "PASS", "tag_enforced"),
    ({"card_number", "order_date"}, "FAIL", "broken_grant"),
    (set(), "DRIFT", "tag_not_enforced"),
    ({"order_date"}, "DRIFT", "tag_not_enforced"),
])
def test_verify_tags_canary_matrix(tmp_path, denied, status, reason):
    config = strict_config(tmp_path, strict=False)
    bq = TagWarehouse({ORDERS: orders_table()}, denied=denied)
    code, report = run_verify(config, bq, canary=True)
    (canary,) = [c for c in report["checks"] if c["kind"] == "canary"]
    assert (canary["field"], canary["status"], canary["reason"], canary["sibling"]) == (
        "card_number", status, reason, "order_date")
    assert code == {"PASS": 0, "FAIL": 2, "DRIFT": 2}[status]
    # Each column is probed by a dry run and by a real bounded LIMIT 1 job, BigQuery's cache off for both.
    by_column = {}
    for sql, job_config, column in bq.queries:
        by_column.setdefault(column, []).append(bool(job_config.dry_run))
        assert job_config.use_query_cache is False and sql.endswith(" LIMIT 1")
        assert "`acme-dwh`.`curated`.`orders_daily`" in sql and "`order_date` >= DATE_SUB(CURRENT_DATE()" in sql
        if not job_config.dry_run:
            assert job_config.maximum_bytes_billed == int(config.triage.max_bytes_billed_gib * 2**30)
    assert by_column == {"order_date": [True, False], "card_number": [True, False]}
    assert MARKER not in json.dumps(report)  # no cell value and no provider message is ever reported


def test_verify_tags_canary_needs_a_permitted_sibling(tmp_path):
    config = strict_config(tmp_path, strict=False)
    only_tagged = orders_table(card_tags=(TAG,))
    config = dataclasses.replace(config, metrics=(), tables=(dataclasses.replace(
        config.tables[0], columns=tuple(c for c in config.tables[0].columns if c.name == "card_number")),
        *config.tables[1:]))
    code, report = run_verify(config, TagWarehouse({ORDERS: only_tagged}, denied={"card_number"}), canary=True)
    assert code == 1 and _checks(report, "canary") == {("card_number", "no_permitted_sibling"): "INDETERMINATE"}


def test_verify_tags_canary_reports_a_quota_refusal_as_indeterminate_not_a_denial(tmp_path):
    config = strict_config(tmp_path, strict=False)

    class Quota(TagWarehouse):
        def query(self, sql, job_config=None, timeout=None):
            if "card_number" in sql:
                raise gexc.Forbidden("Quota exceeded", errors=[{"reason": "quotaExceeded"}])
            return super().query(sql, job_config=job_config, timeout=timeout)

    code, report = run_verify(config, Quota({ORDERS: orders_table()}), canary=True)
    assert code == 1 and _checks(report, "canary") == {("card_number", "probe_error"): "INDETERMINATE"}


def test_verify_tags_cli(tmp_path, monkeypatch, capsys):
    path = write_config(tmp_path, strict=False)
    bq = TagWarehouse({ORDERS: orders_table()}, denied={"card_number"})
    clients = []
    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: clients.append(kwargs) or bq)
    with pytest.raises(SystemExit) as exited:
        cli.main(["verify-tags", "--config", str(path), "--canary", "--json", "--billing-project", "reader-billing"])
    assert exited.value.code == 0
    report = json.loads(capsys.readouterr().out)
    assert (report["status"], report["canary"], report["counts"]["PASS"]) == ("pass", True, 2)
    assert clients == [{"project": "reader-billing", "location": "EU"}]

    bq.tables[ORDERS] = orders_table(card_tags=(SAME_TAXONOMY,))
    with pytest.raises(SystemExit) as exited:
        cli.main(["verify-tags", "--config", str(path)])
    out = capsys.readouterr().out
    assert exited.value.code == 2
    assert re.search(r"^DRIFT +metadata +acme-dwh\.curated\.orders_daily\.card_number +wrong_tag", out, re.M)
    assert out.rstrip().endswith("verify-tags: drift (0 PASS, 1 DRIFT, 0 INDETERMINATE, 0 FAIL)")


# --- Tier A: the live tag probe -------------------------------------------------------------------------------------

COLUMN_ROW = {"table_catalog": "acme-analytics", "table_schema": "curated_mart", "table_name": "web_sessions_daily",
              "column_name": "checkout_completes", "data_type": "INT64"}
WEB = "acme-analytics.curated_mart.web_sessions_daily"


def _web_table(field: dict, table_type="TABLE"):
    return _table([_flat("session_date", "DATE"), field], table_type=table_type, name=WEB)


@pytest.mark.parametrize(("table", "expected"), [
    (_web_table(_flat("checkout_completes", "INT64")), ()),
    (_web_table(_flat("checkout_completes", "INT64", tags=())), ()),
    (_web_table(_flat("checkout_completes", "INT64", tags=(TAG,))), (TAG,)),
    (_web_table({"name": "checkout_completes", "type": "RECORD", "fields": [_flat("x", tags=(TAG,))]}), (TAG,)),
    (_web_table(_flat("checkout_completes", "INT64", dataPolicies=[{"name": "mask"}])), None),
    (_web_table(_flat("checkout_completes", "INT64"), table_type="VIEW"), None),
    (_web_table(_flat("other", "INT64")), None),
    (gexc.Forbidden("no tables.get"), None),
    (None, None),
])
def test_the_live_probe_reads_policy_tags_from_tables_get(table, expected):
    bq = FakeBigQuery([COLUMN_ROW], tables={WEB: table} if table is not None else {})
    spec_table = next(t for t in ACME.tables if t.fq_name == WEB)
    probe = evidence.probe_target_column(bq, ACME, spec_table, "checkout_completes")
    (column,) = probe.columns
    assert probe.probed and column.policy_tags == expected
    assert [name for name, _ in bq.get_table_calls] == [WEB]


def test_the_live_probe_reads_metadata_only_for_a_column_it_found():
    bq = FakeBigQuery([COLUMN_ROW], [], tables={WEB: _web_table(_flat("checkout_completes", "INT64"))})
    spec_table = next(t for t in ACME.tables if t.fq_name == WEB)
    (found,) = evidence.probe_target_column(bq, ACME, spec_table, "checkout_completes").columns
    assert found.policy_tags == () and len(bq.get_table_calls) == 1
    assert evidence.probe_target_column(bq, ACME, spec_table, "checkout_completes").columns == ()
    assert len(bq.get_table_calls) == 1  # nothing found: no tables.get


# --- Positional constructor compatibility -----------------------------------------------------------------------------

def test_new_fields_are_trailing_with_defaults_so_positional_construction_keeps_working(tmp_path):
    assert dataclasses.fields(ColumnSpec)[-1].name == "expected_policy_tag"
    assert ColumnSpec("c", "STRING", "d", "none", "").expected_policy_tag == ""
    assert dataclasses.fields(S.ProbedColumn)[-1].name == "policy_tags"
    assert S.ProbedColumn("p", "d", "t", "c", "INT64").policy_tags is None  # unknown, never clear, by default
    assert dataclasses.fields(GatewayConfig)[-1].name == "strict_flat_schema"
    config = strict_config(tmp_path, strict=False)
    old = [getattr(config, f.name) for f in dataclasses.fields(GatewayConfig)[:-1]]
    assert GatewayConfig(*old).strict_flat_schema is False
    assert "strict_flat_schema" in config_mod._DIGEST_FIELDS
