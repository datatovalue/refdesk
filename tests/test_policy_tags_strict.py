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
import shutil
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from google.api_core import exceptions as gexc
from google.auth import exceptions as gauth_exc
from google.cloud import bigquery
from mcp.extensions.skills.catalog import SkillCatalog
from mcp.server.mcpserver.exceptions import ToolError
from test_demand import ACME
from test_mcp_scoping import VERSIONS, Wire, gateway
from test_server_and_triage import FakeBQClient, _events
from test_spec import _column_cluster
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


def write_config(tmp_path, *, strict=True, cache_s=0, extra=None, columns=(), table_keys=None, tables=()) -> Path:
    """The standalone example plus container columns, a policy-tagged column and a table without a column contract;
    `columns` are more orders_daily columns, `table_keys` more (or, set to None, fewer) orders_daily keys and `tables`
    more tables, each permitted to the analytics group by its `id`."""
    doc = json.loads(json.dumps(STANDALONE))
    doc["bigquery"]["limits"]["result_cache_s"] = cache_s
    if strict is not None:
        doc["bigquery"]["strict_flat_schema"] = strict
    doc["telemetry"] = {"enabled": True, "log_refused_sql": True}
    orders = doc["tables"][0]
    orders["columns"] += [
        {"name": "attributes", "personal_data": "none", "type": "STRUCT<channel STRING>", "description": "Session attributes"},
        {"name": "items", "personal_data": "none", "type": "ARRAY<STRING>", "description": "Basket item ids"},
        {"name": "payload", "personal_data": "none", "type": "JSON", "description": "Raw event payload"},
        {"name": "card_number", "personal_data": "none", "type": "STRING", "description": "Card number", "expected_policy_tag": TAG},
        *columns,
    ]
    for key, value in (table_keys or {}).items():
        if value is None:
            orders.pop(key, None)
        else:
            orders[key] = value
    doc["tables"].append({"id": "curated.raw_events", "table": "raw_events", "description": "Raw landing table."})
    doc["policies"].insert(1, {
        "id": "yaml.allow_raw", "effect": "permit", "resource_kind": "dataset", "resource_id": "curated.raw_events",
        "groups": list(ANALYTICS),
    })
    for table in tables:
        doc["tables"].append(table)
        doc["policies"].insert(1, {
            "id": f"yaml.allow_{table['table']}", "effect": "permit", "resource_kind": "dataset",
            "resource_id": table["id"], "groups": list(ANALYTICS),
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
    """A FakeBQClient whose dry runs and executed jobs report their result schema, as BigQuery's do (`executed`
    defaults to the dry run's `output`), and whose tables have typed fields."""

    def __init__(self, *, output=(("orders", "INT64", "NULLABLE"),), executed=None, live=None, **kwargs):
        kwargs.setdefault("referenced_tables", [ORDERS_REF])
        kwargs.setdefault("rows", [{"orders": 3}])
        super().__init__(**kwargs)
        self.output, self.live = output, dict(LIVE if live is None else live)
        self.executed = output if executed is None else executed

    def query(self, sql, job_config=None):
        job = super().query(sql, job_config=job_config)
        if getattr(job_config, "dry_run", False):
            if self.output is not None:
                job.schema = [bigquery.SchemaField(n, t, mode=m) for n, t, m in self.output]
        elif self.executed is not None:
            rows_of = job.result

            def result(timeout=None, max_results=None):
                rows = rows_of(timeout=timeout, max_results=max_results)
                rows.schema = [bigquery.SchemaField(n, t, mode=m) for n, t, m in self.executed]
                return rows

            job.result = result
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

    metric_bq = SchemaFake(rows=[{"metric_value": Decimal("0.25"), "_refdesk_matched_rows": 1}], output=(("metric_value", "FLOAT64", "NULLABLE"), ("_refdesk_matched_rows", "INT64", "NULLABLE")),
                           live=dict(LIVE, sessions="INT64"))  # conversion_rate reads `sessions`: flat here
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

    token = refdesk.server.current_rid.set("rid-outside-job")
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            # Classified like a job error, with the correlation ID: never "internal", never the message.
            with pytest.raises(ToolError, match=r"^BigQuery error \(other\): .* Reference: rid-outside-job\.$"):
                rt.run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")
            monkeypatch.setattr(bq, "get_table", denied)
            GatewayRuntime(strict_config(tmp_path), bq_client=bq).list_tables()  # no metadata cached by the query
    finally:
        refdesk.server.current_rid.reset(token)
    assert MARKER not in caplog.text + json.dumps(_events(caplog))
    (failure,) = [e for e in _events(caplog) if e["event"] == "query_error"]
    assert failure["error_class"] == "other" and failure["reason"] == "BigQuery RetryError (unknown); error_class other."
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
    columns the canary identity may not read, `failing` those whose job fails with a non-denial error after a dry run
    that ran, and `oversized` those whose dry run reports more bytes than any cap; every query job and its config are
    recorded."""

    def __init__(self, tables, denied=(), *, failing=(), oversized=()):
        self.tables, self.denied = dict(tables), set(denied)
        self.failing, self.oversized = set(failing), set(oversized)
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
            if column in self.failing:
                raise gexc.InternalServerError(f"Backend error {MARKER}")
            return iter([(f"{MARKER}-cell-value",)])

        return SimpleNamespace(total_bytes_processed=2**60 if column in self.oversized else 128, result=result)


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


def _canary_doc_result(sibling: str, tagged: str) -> str:
    """The Result cell of the security page's canary table row with this Sibling cell and a Tagged column cell that
    starts with `tagged`."""
    page = (ROOT / "site" / "src" / "content" / "docs" / "docs" / "security-and-limits.mdx").read_text(encoding="utf-8")
    table = page.split("| Sibling | Tagged column | Result |\n| --- | --- | --- |\n", 1)[1].split("\n\n", 1)[0]
    rows = [[cell.strip() for cell in line.strip().strip("|").split("|")] for line in table.splitlines()]
    (result,) = [r for s, t, r in rows if s == sibling and t.startswith(tagged)]
    return result


# Each row: the canary identity's denied columns, how the tagged column's job goes otherwise (it `fails` after a dry run
# that ran, or is skipped because the dry run reports more bytes than the cap), the docs row for it and the verdict.
@pytest.mark.parametrize(("denied", "job", "doc_row", "status", "reason"), [
    ({"card_number"}, None, ("readable (dry run and job)", "denied in both"), "PASS", "tag_enforced"),
    ({"card_number", "order_date"}, None, ("denied in both", "denied in both"), "FAIL", "broken_grant"),
    (set(), None, ("any, or none", "its job read it"), "DRIFT", "tag_not_enforced"),
    ({"order_date"}, None, ("any, or none", "its job read it"), "DRIFT", "tag_not_enforced"),
    (set(), "fails", ("any outcome", "an error in either phase"), "INDETERMINATE", "probe_error"),
    (set(), "over_cap", ("any outcome", "an error in either phase"), "INDETERMINATE", "probe_error"),
])
def test_verify_tags_canary_matrix(tmp_path, denied, job, doc_row, status, reason):
    config = strict_config(tmp_path, strict=False)
    bq = TagWarehouse({ORDERS: orders_table()}, denied=denied, failing={"card_number"} if job == "fails" else (),
                      oversized={"card_number"} if job == "over_cap" else ())
    code, report = run_verify(config, bq, canary=True)
    (canary,) = [c for c in report["checks"] if c["kind"] == "canary"]
    assert (canary["field"], canary["status"], canary["reason"], canary["sibling"]) == (
        "card_number", status, reason, "order_date")
    assert code == {"PASS": 0, "FAIL": 2, "DRIFT": 2, "INDETERMINATE": 1}[status]
    if job:  # the dry run read the tagged column but no job did: the tag is unproven either way
        assert canary["tagged_outcome"] == "ok/error"
    # The security page documents this outcome with this verdict (`verify_tags.canary_verdict`).
    assert _canary_doc_result(*doc_row).startswith(f"`{status}` `{reason}`")
    # Each column is probed by a dry run and by a real bounded LIMIT 1 job, BigQuery's cache off for both.
    by_column = {}
    for sql, job_config, column in bq.queries:
        by_column.setdefault(column, []).append(bool(job_config.dry_run))
        assert job_config.use_query_cache is False and sql.endswith(" LIMIT 1")
        assert "`acme-dwh`.`curated`.`orders_daily`" in sql and "`order_date` >= DATE_SUB(CURRENT_DATE()" in sql
        if not job_config.dry_run:
            assert job_config.maximum_bytes_billed == int(config.triage.max_bytes_billed_gib * 2**30)
        else:  # a dry run bills nothing: only the real job carries the cap
            assert job_config.maximum_bytes_billed is None
    # A job the dry run's byte estimate rules out is never sent.
    assert by_column == {"order_date": [True, False], "card_number": [True] if job == "over_cap" else [True, False]}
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
    # 0.4 added semantic_type and enum_values after it
    assert [f.name for f in dataclasses.fields(ColumnSpec)][-3:] == ["expected_policy_tag", "semantic_type", "enum_values"]
    assert ColumnSpec("c", "STRING", "d", "none", "").expected_policy_tag == ""
    assert dataclasses.fields(S.ProbedColumn)[-1].name == "policy_tags"
    assert S.ProbedColumn("p", "d", "t", "c", "INT64").policy_tags is None  # unknown, never clear, by default
    names = [f.name for f in dataclasses.fields(GatewayConfig)]
    # 0.3.3 added project_map after it, 0.4 allow_invalid_metrics and gaps, 0.5 questions_config and questions,
    # then covers.
    assert names[names.index("strict_flat_schema"):] == [
        "strict_flat_schema", "project_map", "allow_invalid_metrics", "gaps", "questions_config", "questions", "covers",
        "source_status",
    ]
    config = strict_config(tmp_path, strict=False)
    old = [getattr(config, f.name) for f in dataclasses.fields(GatewayConfig)[:names.index("strict_flat_schema")]]
    assert GatewayConfig(*old).strict_flat_schema is False
    assert "strict_flat_schema" in config_mod._DIGEST_FIELDS


# --- R1 regressions ---------------------------------------------------------------------------------------------------

ACME_DIR = ROOT / "examples" / "acme-commerce"
ACME_ORDERS = "acme-analytics.curated_mart.orders_daily"


def acme_estate(tmp_path, *, strict: bool, tables=None) -> Path:
    """A copy of the acme-commerce Stringline estate, with the strict profile on or off and `tables` as a
    `gateway.yaml` overlay; returns its gateway.yaml."""
    root = tmp_path / "estate"
    shutil.copytree(ACME_DIR, root, ignore=shutil.ignore_patterns("shipped.yaml"))
    path = root / "gateway.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["bigquery"]["strict_flat_schema"] = strict
    doc["bigquery"]["limits"]["result_cache_s"] = 0
    if tables is not None:
        doc["tables"] = tables
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def test_an_omitted_column_type_is_unknown_never_string_in_both_loaders(tmp_path):
    untyped = {"name": "untyped_note", "personal_data": "none", "description": "A column whose contract gives no type"}
    standalone = strict_config(tmp_path, columns=[untyped])
    orders = standalone.find_table(ORDERS)
    column = orders.column_map()["untyped_note"]
    assert column.data_type == ""
    assert PolicyEngine(standalone).gateway_denial(orders, column).rule_id == "bigquery.strict_flat_schema"
    bq = SchemaFake(live=dict(LIVE, untyped_note="STRING"), output=(("untyped_note", "STRING", "NULLABLE"),))
    rt = GatewayRuntime(standalone, bq_client=bq)
    with pytest.raises(ToolError):
        rt.run_query(f"SELECT untyped_note FROM orders_daily WHERE {WINDOW}")
    assert _executions(bq) == []
    assert "untyped_note" not in [c["name"] for c in rt.describe_table("orders_daily")["columns"]]

    path = acme_estate(tmp_path / "stringline", strict=True)
    contract = path.parent / "contracts" / "commerce" / "orders_daily.odcs.yaml"
    text = contract.read_text(encoding="utf-8")
    typed = "{name: channel, logicalType: string, physicalType: STRING, "
    assert typed in text
    contract.write_text(text.replace(typed, "{name: channel, "), encoding="utf-8")
    estate = load_gateway_config(path)
    orders = estate.find_table(ACME_ORDERS)
    channel = orders.column_map()["channel"]
    assert channel.data_type == ""
    assert PolicyEngine(estate).gateway_denial(orders, channel).rule_id == "bigquery.strict_flat_schema"
    assert PolicyEngine(estate).gateway_denial(orders, orders.column_map()["country"]) is None  # typed: served
    relaxed = load_gateway_config(acme_estate(tmp_path / "relaxed", strict=False))
    assert PolicyEngine(relaxed).gateway_denial(relaxed.find_table(ACME_ORDERS), channel) is None  # profile off


def test_strict_profile_refuses_a_contracted_scalar_the_warehouse_holds_as_a_container(tmp_path, caplog):
    label = {"name": "channel_label", "personal_data": "none", "type": "STRING", "description": "Channel label"}
    config = strict_config(tmp_path, columns=[label])
    sql = f"SELECT TO_JSON_STRING(channel_label) AS label FROM orders_daily WHERE {WINDOW}"
    scalar_out = (("label", "STRING", "NULLABLE"),)  # TO_JSON_STRING(...) is a STRING whatever it reads
    bq = SchemaFake(live=dict(LIVE, channel_label="STRING"), output=scalar_out, rows=[{"label": "web"}])
    rt = GatewayRuntime(config, bq_client=bq)
    assert rt.run_query(sql)["rows"] == [{"label": "web"}]
    # The warehouse swaps the column for a RECORD: a cached flat schema does not hide it, the live one is read.
    bq.live["channel_label"] = "RECORD"
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError, match="not one flat scalar value in the warehouse"):
            rt.run_query(sql)
    assert len(_executions(bq)) == 1  # the refused query never ran
    assert [(e["error_class"], e["policy_rule"]) for e in _events(caplog) if e["event"] == "query_rejected"] == [
        ("unsupported_construct", "bigquery.strict_flat_schema")]
    missing = SchemaFake(live={k: v for k, v in LIVE.items()}, output=scalar_out)  # not in the live table at all
    with pytest.raises(ToolError):
        GatewayRuntime(config, bq_client=missing).run_query(sql)
    unreadable = SchemaFake(live=dict(LIVE, channel_label="STRING"), output=scalar_out, forbidden={ORDERS})
    with pytest.raises(ToolError, match=r"^BigQuery error \(other\)"):  # classified, never the provider message
        GatewayRuntime(config, bq_client=unreadable).run_query(sql)
    assert _executions(missing) == _executions(unreadable) == []
    # The profile off keeps the earlier behaviour: the contract alone decides.
    relaxed = strict_config(tmp_path, strict=False, columns=[label])
    swapped = SchemaFake(live=dict(LIVE, channel_label="RECORD"), output=scalar_out, rows=[{"label": "web"}])
    assert GatewayRuntime(relaxed, bq_client=swapped).run_query(sql)["rows"] == [{"label": "web"}]


def test_strict_profile_refuses_an_ingestion_time_partition_and_the_ticket_says_so_listed_or_not(tmp_path):
    """tables.get never returns `_PARTITIONTIME`, so the live-schema check refuses it even once the contract lists it:
    the ticket says so instead of asking for a contract change that would not help."""
    from refdesk.triage import ColumnLocation, FeedbackInput, TelemetryEvidence, synthesize_ticket

    note = (
        "-- bigquery.strict_flat_schema checks every column a query reads against BigQuery's live table schema,\n"
        "-- which never lists the ingestion-time pseudo-column _PARTITIONTIME, so Refdesk refuses this check even\n"
        "-- once the column contract lists it: run it directly in BigQuery, or partition the table on a column of\n"
        "-- its schema.\n"
        "SELECT `order_date`, `orders`, `sessions`, `net_revenue_eur`\n"
    )
    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="wrong_number", urgency="normal", summary="Orders look off.",
        missing_entity="orders", related_tables=("curated.orders_daily",),
    )
    match = [ColumnLocation("acme-dwh", "curated", "orders_daily", "orders", "INT64", "curated")]
    pseudo = {"name": "_PARTITIONTIME", "personal_data": "none", "type": "TIMESTAMP", "description": "Ingestion time"}

    def partitioned_on_ingestion_time(*, listed, strict=True):
        """orders_daily partitioned on `_PARTITIONTIME`, without the executable metric bounded on order_date."""
        path = write_config(tmp_path, strict=strict, table_keys={"partition_field": "_PARTITIONTIME"},
                            columns=[pseudo] if listed else [])
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        doc.pop("metrics")
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        return load_gateway_config(path)

    for listed in (False, True):
        config = partitioned_on_ingestion_time(listed=listed)
        ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=match)
        assert ticket.root_cause == "schema_or_skill_ambiguity"
        assert ticket.acceptance_sql.startswith(note)
    # Listed, the pseudo-column passes Layers 1-3...
    sql = ticket.acceptance_sql
    query_guard.check_sql_text(sql, max_chars=config.limits.max_sql_chars)
    facts = query_guard.analyze_sql_ast(sql, config.data_project, config.default_dataset)
    query_guard.check_ast_and_policies(facts, config, PolicyEngine(config), ANALYTICS)
    # ...and run_query still refuses it: the live table's schema (every other column it reads is flat) lacks it.
    bq = SchemaFake(live=dict(LIVE, sessions="INT64"))
    with pytest.raises(ToolError, match=r"^Query rejected: Column `_partitiontime` of `curated.orders_daily` is not one flat scalar value"):
        GatewayRuntime(config, bq_client=bq).run_query(sql)
    assert _executions(bq) == []
    # Without the strict profile, the listed pseudo-column needs no note.
    relaxed = partitioned_on_ingestion_time(listed=True, strict=False)
    relaxed_sql = synthesize_ticket(
        config=relaxed, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=match).acceptance_sql
    assert relaxed_sql.startswith("SELECT ")


def test_strict_profile_checks_the_executed_job_schema_before_reading_a_row(tmp_path, caplog):
    config = strict_config(tmp_path)
    sql = f"SELECT orders FROM orders_daily WHERE {WINDOW}"
    flat = (("orders", "INT64", "NULLABLE"),)
    # A view changed between the dry run and the job: the dry run is flat, the job returns a RECORD.
    changed = SchemaFake(output=flat, executed=(("orders", "RECORD", "NULLABLE"),), rows=[{"orders": {"x": MARKER}}])
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError, match="flat") as refused:
            GatewayRuntime(config, bq_client=changed).run_query(sql)
    assert MARKER not in str(refused.value) and MARKER not in caplog.text
    assert [(e["error_class"], e["policy_rule"]) for e in _events(caplog) if e["event"] == "query_rejected"] == [
        ("unsupported_construct", "bigquery.strict_flat_schema")]
    repeated = SchemaFake(output=flat, executed=(("orders", "INT64", "REPEATED"),), rows=[{"orders": [MARKER]}])
    with pytest.raises(ToolError):
        GatewayRuntime(config, bq_client=repeated).run_query(sql)
    schemaless = SchemaFake(output=flat, executed=(), rows=[{"orders": MARKER}])  # nothing proves the rows flat
    with pytest.raises(ToolError, match="executed query reported no result schema"):
        GatewayRuntime(config, bq_client=schemaless).run_query(sql)
    relaxed = strict_config(tmp_path, strict=False)
    assert GatewayRuntime(relaxed, bq_client=SchemaFake(output=flat, executed=(("orders", "RECORD", "NULLABLE"),))
                          ).run_query(sql)["rows"] == [{"orders": 3}]


class LayoutFake(SchemaFake):
    """A SchemaFake whose orders_daily is partitioned on the tagged column and clustered on hidden ones."""

    def get_table(self, fq_name, retry=None, timeout=None):
        table = super().get_table(fq_name, retry=retry, timeout=timeout)
        table.time_partitioning = SimpleNamespace(field="card_number")
        table.clustering_fields = ["payload", "shard_key", "buyer_email_hash", "order_date"]
        return table


@pytest.mark.parametrize("contract_partition", [None, "buyer_email_hash"])
def test_strict_discovery_never_names_a_hidden_partition_or_clustering_field(tmp_path, contract_partition):
    # No partition filter required: the executable metric's date_field is then not the partition field.
    keys = {"partition_field": contract_partition, "require_partition_filter": False}
    config = strict_config(tmp_path, table_keys=keys)
    rt = GatewayRuntime(config, bq_client=LayoutFake())
    (listed,) = rt.list_tables()["tables"]
    described = rt.describe_table("orders_daily")
    assert "partition_field" not in listed and described["partitioned_by"] is None
    assert described["clustered_by"] == ["order_date"]
    text = json.dumps(listed) + json.dumps(described)
    for hidden in ("card_number", "payload", "shard_key", "buyer_email_hash"):
        assert hidden not in text
    # A served partition field is still named; the profile off shows the live layout as before, except a contract
    # column no caller may read (v0.3.2: the policy-tagged card_number).
    served = GatewayRuntime(strict_config(tmp_path, table_keys={"partition_field": "order_date"}), bq_client=LayoutFake())
    assert served.describe_table("orders_daily")["partitioned_by"] == "order_date"
    relaxed = GatewayRuntime(strict_config(tmp_path, strict=False, table_keys=dict(keys, partition_field=None)),
                             bq_client=LayoutFake())
    assert relaxed.describe_table("orders_daily")["partitioned_by"] is None
    assert relaxed.describe_table("orders_daily")["clustered_by"] == [
        "payload", "shard_key", "buyer_email_hash", "order_date"]


def test_verify_tags_checks_a_gateway_yaml_overlay_over_a_stringline_table(tmp_path):
    overlay = [{
        "project": "acme-analytics", "dataset": "curated_mart", "table": "orders_daily", "id": "commerce/orders_daily",
        "columns": [
            {"name": "order_date", "personal_data": "none", "type": "DATE", "description": "UTC order date"},
            {"name": "orders", "personal_data": "none", "type": "INT64", "description": "Orders", "expected_policy_tag": TAG},
            # The executable net_revenue metric reads it.
            {"name": "net_revenue_eur", "personal_data": "none", "type": "NUMERIC", "description": "Net revenue"},
        ],
    }]
    # Under the strict profile the Stringline declaration qualifies on its own, so it must not shadow the overlay.
    config = load_gateway_config(acme_estate(tmp_path, strict=True, tables=overlay))
    served = config.find_table(ACME_ORDERS)
    assert served.column_map()["orders"].expected_policy_tag == TAG  # the gateway serves the overlay
    (verified,) = [t for t in verify_tags().tables_to_verify(config) if t.fq_name == ACME_ORDERS]
    assert verified is served
    untagged = _table([_flat("order_date", "DATE"), _flat("orders", "INT64")], name=ACME_ORDERS)
    code, report = run_verify(config, TagWarehouse({ACME_ORDERS: untagged}))
    assert code == 2 and _checks(report, "metadata")[("orders", "tag_missing")] == "DRIFT"


def test_verify_tags_canary_reports_drift_when_the_job_reads_after_a_failed_dry_run(tmp_path):
    config = strict_config(tmp_path, strict=False)

    class FlakyDryRun(TagWarehouse):
        def query(self, sql, job_config=None, timeout=None):
            if job_config.dry_run and "card_number" in sql:
                self.queries.append((sql, job_config, "card_number"))
                raise gexc.InternalServerError(f"Backend error {MARKER}")  # transient, not a denial
            return super().query(sql, job_config=job_config, timeout=timeout)

    code, report = run_verify(config, FlakyDryRun({ORDERS: orders_table()}), canary=True)
    (canary,) = [c for c in report["checks"] if c["kind"] == "canary"]
    assert (canary["status"], canary["reason"], canary["tagged_outcome"]) == ("DRIFT", "tag_not_enforced", "error/ok")
    assert code == 2 and MARKER not in json.dumps(report)
    # The same transient dry run before a job that is denied stays indeterminate: nothing was read.
    denied = FlakyDryRun({ORDERS: orders_table()}, denied={"card_number"})
    code, report = run_verify(config, denied, canary=True)
    assert code == 1 and _checks(report, "canary") == {("card_number", "probe_error"): "INDETERMINATE"}


def test_unscoped_export_skill_never_prints_a_metric_reading_a_column_no_caller_may_read(tmp_path):
    def with_forbid(config):
        base = config.metrics[0]
        revenue = dataclasses.replace(base, metric_id="metric:revenue_total", name="revenue_total",
                                      display_name="Revenue total", sql_expression="SUM(net_revenue_eur)",
                                      executable=False, date_field="", synonyms=())
        forbid = config_mod.PolicyRule("yaml.forbid_revenue_for_all", "forbid", "column", column_names=("net_revenue_eur",))
        return dataclasses.replace(config, metrics=(*config.metrics, revenue), policies=(*config.policies, forbid))

    config = with_forbid(_with_metrics(strict_config(tmp_path)))
    skill = semantic.SemanticEngine(config, PolicyEngine(config)).export_claude_skill(actor_groups=None)
    metrics_section = skill.split("## Canonical Metrics", 1)[1].split("## Approved Tables", 1)[0]
    assert "conversion_rate" in metrics_section
    for hidden in ("payload_events", "COUNT(payload)", "card_count", "card_number", "raw_volume", "SUM(bytes)",
                   "revenue_total", "net_revenue_eur"):
        assert hidden not in skill
    # A forbid some groups are exempt from does not hide the metric from the operator's export.
    conditional = dataclasses.replace(config, policies=tuple(
        dataclasses.replace(r, unless_groups=("group:default/finance",)) if r.rule_id == "yaml.forbid_revenue_for_all"
        else r for r in config.policies))
    assert "revenue_total" in semantic.SemanticEngine(conditional, PolicyEngine(conditional)).export_claude_skill()
    relaxed = _with_metrics(strict_config(tmp_path, strict=False))
    relaxed_skill = semantic.SemanticEngine(relaxed, PolicyEngine(relaxed)).export_claude_skill()
    assert "payload_events" in relaxed_skill and "raw_volume" in relaxed_skill  # containers served, profile off
    assert "card_count" not in relaxed_skill and "card_number" not in relaxed_skill  # a tag denies everyone


@pytest.mark.parametrize("as_json", [True, False])
def test_verify_tags_cli_reports_a_client_it_cannot_build(tmp_path, monkeypatch, capsys, as_json):
    path = write_config(tmp_path, strict=False)

    def no_adc(**kwargs):
        raise gauth_exc.DefaultCredentialsError(f"Your default credentials were not found {MARKER}")

    monkeypatch.setattr(cli.bigquery, "Client", no_adc)
    with pytest.raises(SystemExit) as exited:
        cli.main(["verify-tags", "--config", str(path), "--canary", *(["--json"] if as_json else [])])
    assert exited.value.code == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err and MARKER not in captured.out + captured.err
    if as_json:
        report = json.loads(captured.out)
        assert (report["status"], report["counts"]["INDETERMINATE"]) == ("indeterminate", 1)
        assert report["checks"] == [{"kind": "client", "table": "", "field": "", "status": "INDETERMINATE",
                                     "reason": "client_unavailable", "detail": "DefaultCredentialsError (unknown)"}]
    else:
        assert re.search(r"^INDETERMINATE +client .*client_unavailable", captured.out, re.M)
        assert captured.out.rstrip().endswith("verify-tags: indeterminate (0 PASS, 0 DRIFT, 1 INDETERMINATE, 0 FAIL)")


def test_a_record_with_one_tagged_child_stays_protected_whatever_its_siblings_carry():
    record = {"name": "checkout_completes", "type": "RECORD", "fields": [
        _flat("card", tags=(TAG,)), _flat("masked", dataPolicies=[{"name": "mask"}]), _flat("plain")]}
    bq = FakeBigQuery([COLUMN_ROW], tables={WEB: _web_table(record)})
    spec_table = next(t for t in ACME.tables if t.fq_name == WEB)
    probe = evidence.probe_target_column(bq, ACME, spec_table, "checkout_completes")
    (column,) = probe.columns
    assert column.policy_tags == (TAG,)  # positive evidence of a tag, not "unknown"
    spec = S.build_spec(_column_cluster(), ACME, probe=probe)
    assert S.R_TAGGED in spec["tier_reasons"] and spec["risk_tier"] == S.TIER_B
    assert spec["target"]["column"] == "" and spec["schema_facts"]["columns"] == []
    published = S.dumps_spec(spec) + S.render_issue(spec)
    assert "checkout_completes" not in published and TAG not in published
    # No tag anywhere, but a data policy on a child: still unknown, never clear.
    governed = {"name": "checkout_completes", "type": "RECORD", "fields": [
        _flat("masked", dataPolicies=[{"name": "mask"}]), _flat("plain")]}
    bq = FakeBigQuery([COLUMN_ROW], tables={WEB: _web_table(governed)})
    (unknown,) = evidence.probe_target_column(bq, ACME, spec_table, "checkout_completes").columns
    assert unknown.policy_tags is None


@pytest.mark.parametrize("error", [
    gexc.RetryError(f"Deadline of 60s exceeded {MARKER}", cause=None),
    gauth_exc.RefreshError(f"invalid_grant: token for {MARKER} expired"),
    gauth_exc.DefaultCredentialsError(f"Your default credentials were not found {MARKER}"),
], ids=lambda e: type(e).__name__)
def test_errors_outside_a_job_call_reach_the_caller_classified_with_their_reference(tmp_path, caplog, error):
    rt = GatewayRuntime(strict_config(tmp_path, strict=False), bq_client=SchemaFake(result_error=error))
    token = refdesk.server.current_rid.set("rid-provider-1")
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            with pytest.raises(ToolError) as refused:
                rt.run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")
    finally:
        refdesk.server.current_rid.reset(token)
    message = str(refused.value)
    assert message.startswith("BigQuery error (") and message.endswith(" Reference: rid-provider-1.")
    assert "Internal query execution error" not in message and MARKER not in message + caplog.text
    (failure,) = [e for e in _events(caplog) if e["event"] == "query_error"]
    assert failure["reason"].startswith(f"BigQuery {type(error).__name__} (unknown); error_class ")


# --- R2 regressions ---------------------------------------------------------------------------------------------------

SHADOW = "acme-dwh.curated.orders_shadow"
# A second physical table whose display ID reads exactly like orders_daily's fully qualified name.
SHADOW_TABLE = {
    "id": ORDERS, "project": "acme-dwh", "dataset": "curated", "table": "orders_shadow", "description": "Shadow copy.",
    "columns": [{"name": "order_date", "personal_data": "none", "type": "DATE", "description": "Date"},
                {"name": "orders", "personal_data": "none", "type": "INT64", "description": "Orders"}],
}


def test_sql_and_verify_tags_resolve_tables_by_physical_identity_never_a_dataset_id_alias(tmp_path):
    config = strict_config(tmp_path, tables=[SHADOW_TABLE])
    assert config.find_table(ORDERS).fq_name == ORDERS  # a physical name is never taken over by an alias
    assert config.find_physical("acme-dwh", "curated", "orders_shadow").fq_name == SHADOW
    assert config.find_physical("acme-dwh", "curated", "undeclared") is None
    bq = SchemaFake()
    GatewayRuntime(config, bq_client=bq).run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")
    # The strict live check reads the table the SQL reads, never the shadow table whose ID aliases it.
    assert [c["table"] for c in bq.get_table_calls] == [ORDERS]

    warehouse = TagWarehouse({
        ORDERS: orders_table(),
        SHADOW: _table([_flat("order_date", "DATE"), _flat("orders", "INT64")], name=SHADOW),
    })
    code, report = run_verify(config, warehouse)
    assert warehouse.get_table_calls == [ORDERS, RAW, SHADOW]  # each physical table once, in declaration order
    by_table = {(c["table"], c["field"]): c for c in report["checks"]}
    assert (by_table[(ORDERS, "card_number")]["status"], by_table[(ORDERS, "card_number")]["reason"]) == (
        "PASS", "tag_present")
    assert by_table[(SHADOW, "orders")]["status"] == "PASS"


def test_verify_tags_canary_needs_both_sibling_phases_to_pass(tmp_path):
    config = strict_config(tmp_path, strict=False)

    class FlakySiblingDryRun(TagWarehouse):
        def query(self, sql, job_config=None, timeout=None):
            if job_config.dry_run and sql.startswith("SELECT `order_date` FROM"):
                self.queries.append((sql, job_config, "order_date"))
                raise gexc.InternalServerError(f"Backend error {MARKER}")  # transient, on the sibling only
            return super().query(sql, job_config=job_config, timeout=timeout)

    code, report = run_verify(config, FlakySiblingDryRun({ORDERS: orders_table()}, denied={"card_number"}), canary=True)
    (canary,) = [c for c in report["checks"] if c["kind"] == "canary"]
    assert (canary["status"], canary["reason"]) == ("INDETERMINATE", "probe_error")
    assert (canary["sibling_outcome"], canary["tagged_outcome"]) == ("error/ok", "denied")
    assert code == 1 and MARKER not in json.dumps(report)


class PerTableLive(SchemaFake):
    """A SchemaFake whose live schema differs per table: `per_table` maps a fully qualified name to its columns."""

    def __init__(self, per_table, **kwargs):
        super().__init__(**kwargs)
        self.per_table = per_table

    def get_table(self, fq_name, retry=None, timeout=None):
        table = super().get_table(fq_name, retry=retry, timeout=timeout)
        table.schema = [_field(n, t) for n, t in self.per_table.get(fq_name, self.live).items()]
        return table


def test_strict_live_check_charges_a_correlated_name_to_the_table_layer_3_resolved(tmp_path):
    channels = {
        "id": "curated.channels_daily", "project": "acme-dwh", "dataset": "curated", "table": "channels_daily",
        "description": "Channel labels.",
        "columns": [{"name": "order_date", "personal_data": "none", "type": "DATE", "description": "Date"},
                    {"name": "channel_label", "personal_data": "none", "type": "STRING", "description": "Label"}],
    }
    label = {"name": "channel_label", "personal_data": "none", "type": "STRING", "description": "Channel label"}
    config = strict_config(tmp_path, columns=[label], tables=[channels])
    live = {ORDERS: dict(LIVE, channel_label="RECORD"),  # drifted on the outer table only
            "acme-dwh.curated.channels_daily": {"order_date": "DATE", "channel_label": "STRING"}}
    out = (("order_date", "DATE", "NULLABLE"), ("label", "STRING", "NULLABLE"))
    bq = PerTableLive(live, output=out, rows=[{"order_date": "2026-11-02", "label": "web"}])
    rt = GatewayRuntime(config, bq_client=bq)
    # BigQuery resolves the unqualified name in the subquery to its own (flat) table first.
    inner = ("SELECT order_date, (SELECT MAX(channel_label) FROM channels_daily c WHERE c.order_date = o.order_date) "
             f"AS label FROM orders_daily o WHERE {WINDOW}")
    assert rt.run_query(inner)["rows"] == [{"order_date": "2026-11-02", "label": "web"}]
    # Reading the outer table's drifted column is still refused.
    outer = ("SELECT order_date, (SELECT MAX(c.order_date) FROM channels_daily c WHERE c.order_date = o.order_date) "
             f"AS label FROM orders_daily o WHERE {WINDOW} AND o.channel_label IS NOT NULL")
    with pytest.raises(ToolError, match="not one flat scalar value in the warehouse"):
        rt.run_query(outer)


@pytest.mark.parametrize(("partition", "unscoped_shows"), [("card_number", False), ("buyer_email_hash", True)])
def test_exported_skills_name_a_partition_field_only_when_it_is_served(tmp_path, partition, unscoped_shows):
    keys = {"partition_field": partition, "require_partition_filter": False}
    config = strict_config(tmp_path, table_keys=keys)
    engine = semantic.SemanticEngine(config, PolicyEngine(config))

    def partition_cell(skill):
        approved = skill.split("## Approved Tables", 1)[1]
        row = next(line for line in approved.splitlines() if line.startswith("| `curated.orders_daily`"))
        return row.split("|")[3].strip()

    assert partition_cell(engine.export_claude_skill(actor_groups=ANALYTICS)) == "—"
    # Unscoped: a tagged field is served to no one; a personal one is served to the exempt privacy group.
    assert (partition_cell(engine.export_claude_skill()) == f"`{partition}`") is unscoped_shows
    served = strict_config(tmp_path, table_keys=dict(keys, partition_field="order_date"))
    served_engine = semantic.SemanticEngine(served, PolicyEngine(served))
    assert partition_cell(served_engine.export_claude_skill(actor_groups=ANALYTICS)) == "`order_date`"
    relaxed = strict_config(tmp_path, strict=False, table_keys=keys)
    relaxed_engine = semantic.SemanticEngine(relaxed, PolicyEngine(relaxed))
    # Off: named unless no caller may read it (v0.3.2: the policy-tagged card_number is hidden in both profiles).
    shown = f"`{partition}`" if unscoped_shows else "—"
    assert partition_cell(relaxed_engine.export_claude_skill(actor_groups=ANALYTICS)) == shown


@pytest.mark.parametrize("error", [
    gexc.RetryError(f"Deadline of 60s exceeded {MARKER}", cause=None),
    gauth_exc.DefaultCredentialsError(f"Your default credentials were not found {MARKER}"),
    gexc.Forbidden(f"Access Denied: Table {MARKER}: no bigquery.tables.get"),
    gexc.NotFound(f"Not found: Table {MARKER}"),
], ids=lambda e: type(e).__name__)
def test_a_strict_metadata_read_a_query_needs_fails_with_the_classified_error_and_reference(tmp_path, caplog, error):
    class Unreadable(SchemaFake):
        def get_table(self, fq_name, retry=None, timeout=None):
            self.get_table_calls.append({"table": fq_name, "retry": retry, "timeout": timeout})
            raise error

    bq = Unreadable()
    rt = GatewayRuntime(strict_config(tmp_path), bq_client=bq)
    token = refdesk.server.current_rid.set("rid-strict-meta")
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            with pytest.raises(ToolError) as refused:
                rt.run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")
    finally:
        refdesk.server.current_rid.reset(token)
    message = str(refused.value)
    assert message.startswith("BigQuery error (") and message.endswith(" Reference: rid-strict-meta.")
    assert MARKER not in message + caplog.text and _executions(bq) == []
    (failure,) = [e for e in _events(caplog) if e["event"] == "query_error"]
    assert failure["reason"].startswith(f"BigQuery {type(error).__name__} ")
    # Catalog tools still degrade to contract metadata on the same failure.
    assert [t["table"] for t in rt.list_tables()["tables"]] == ["curated.orders_daily"]
    assert [c["name"] for c in rt.describe_table("orders_daily")["columns"]] == [
        "order_date", "orders", "sessions", "net_revenue_eur"]


# --- R3 regressions ---------------------------------------------------------------------------------------------------

REFUNDS = "acme-dwh.curated.Refunds_Daily"
# A declared table whose name has capitals: it is read, checked and verified by exactly that spelling.
REFUNDS_TABLE = {
    "id": "curated.Refunds_Daily", "project": "acme-dwh", "dataset": "curated", "table": "Refunds_Daily",
    "description": "Daily refunds.",
    "columns": [{"name": "order_date", "personal_data": "none", "type": "DATE", "description": "Date"},
                {"name": "refund_eur", "personal_data": "none", "type": "NUMERIC", "description": "Refunds"}],
}


def test_a_declared_name_with_capitals_is_read_checked_and_verified_by_its_exact_spelling(tmp_path):
    config = strict_config(tmp_path, tables=[REFUNDS_TABLE])
    assert config.find_physical("ACME-DWH", "curated", "Refunds_Daily").fq_name == REFUNDS  # only the project folds
    assert config.find_physical("acme-dwh", "curated", "refunds_daily") is None
    refunds_ref = SimpleNamespace(project="acme-dwh", dataset_id="curated", table_id="Refunds_Daily")
    bq = PerTableLive({REFUNDS: {"order_date": "DATE", "refund_eur": "NUMERIC"}}, referenced_tables=[refunds_ref])
    rt = GatewayRuntime(config, bq_client=bq)
    rt.run_query(f"SELECT refund_eur FROM curated.Refunds_Daily WHERE {WINDOW}")
    assert [c["table"] for c in bq.get_table_calls] == [REFUNDS]  # the strict live check reads that table
    assert rt.describe_table("Refunds_Daily")["fq_name"] == REFUNDS
    with pytest.raises(ToolError, match="differs only in letter case from a declared table"):
        rt.run_query(f"SELECT refund_eur FROM curated.refunds_daily WHERE {WINDOW}")
    warehouse = TagWarehouse({
        ORDERS: orders_table(), REFUNDS: _table([_flat("order_date", "DATE"), _flat("refund_eur", "NUMERIC")], name=REFUNDS),
    })
    code, report = run_verify(config, warehouse)
    assert warehouse.get_table_calls == [ORDERS, RAW, REFUNDS]
    assert {(c["table"], c["field"]): c["status"] for c in report["checks"]}[(REFUNDS, "refund_eur")] == "PASS"


@pytest.mark.parametrize("name", ["curated.ORDERS_DAILY", "Orders_Daily", "`acme-dwh.curated.orders_Daily`"])
def test_a_declared_table_named_in_another_letter_case_is_refused_never_read_as_undeclared(tmp_path, caplog, name):
    config = strict_config(tmp_path, strict=False)
    # A dataset-wide grant lets analytics read undeclared tables, which carry no contract and no column rules.
    grant = config_mod.PolicyRule("yaml.analytics_dataset", "permit", "dataset", None, principal_groups=ANALYTICS)
    config = dataclasses.replace(config, policies=(grant, *config.policies))
    bq = SchemaFake()
    rt = GatewayRuntime(config, bq_client=bq)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        with pytest.raises(ToolError, match="differs only in letter case from a declared table"):
            # Where dataset names ignore case, this is orders_daily's personal column, past its contract and rules.
            rt.run_query(f"SELECT buyer_email_hash FROM {name} WHERE {WINDOW}")
        with pytest.raises(ToolError, match="outside the approved datasets"):
            rt.run_query(f"SELECT orders FROM CURATED.orders_daily WHERE {WINDOW}")  # another dataset
    assert bq.executed_sql == [] and bq.get_table_calls == []
    refusals = [e for e in _events(caplog) if e["event"] in ("policy_denied", "query_rejected")]
    assert [(e["error_class"], e.get("policy_rule")) for e in refusals] == [
        ("policy_denied", "gateway.table_name_case"), ("outside_dataset", None)]
    # The declared spelling is still served.
    rt.run_query(f"SELECT orders FROM curated.orders_daily WHERE {WINDOW}")


def test_a_tagged_overlay_supersedes_its_contract_in_every_export(tmp_path):
    overlay = [{
        "project": "acme-analytics", "dataset": "curated_mart", "table": "orders_daily", "id": "dataset:commerce/orders_daily",
        "description": "Daily orders.", "partition_field": "order_date", "require_partition_filter": False,
        "columns": [
            {"name": "order_date", "personal_data": "none", "type": "DATE", "description": "UTC order date", "expected_policy_tag": TAG},
            {"name": "orders", "personal_data": "none", "type": "INT64", "description": "Orders"},
        ],
    }]
    path = acme_estate(tmp_path, strict=True, tables=overlay)
    # The overlay leaves net_revenue without its column and tags its date field: it cannot stay executable here.
    ossie = path.parent / "semantic" / "commerce.ossie.yaml"
    ossie.write_text(ossie.read_text(encoding="utf-8").replace("executable: true", "executable: false"), encoding="utf-8")
    config = load_gateway_config(path)
    assert [t.fq_name for t in config.tables].count(ACME_ORDERS) == 2  # the Stringline contract and its overlay
    engine = semantic.SemanticEngine(config, PolicyEngine(config))
    assert [t.fq_name for t in engine.policy_engine.visible_tables(ANALYTICS)].count(ACME_ORDERS) == 1
    for skill in (engine.export_claude_skill(), engine.export_claude_skill(actor_groups=ANALYTICS)):
        approved = skill.split("## Approved Tables", 1)[1]
        (row,) = [line for line in approved.splitlines() if line.startswith("| `curated_mart.orders_daily`")]
        assert row.split("|")[3].strip() == "—"  # the overlay tags the partition field: no caller is served it
        assert "order_date" not in skill
    (tables_md,) = [text for path, text in SkillCatalog(engine.build_skill_bundle()).files.items()
                    if path.endswith("/references/tables.md")]
    assert tables_md.count(ACME_ORDERS) == 1


def test_a_strict_metadata_read_that_times_out_is_a_timeout_with_its_reference_not_a_job_timeout(tmp_path, caplog):
    class Slow(SchemaFake):
        def get_table(self, fq_name, retry=None, timeout=None):
            self.get_table_calls.append({"table": fq_name, "retry": retry, "timeout": timeout})
            raise TimeoutError(f"read timed out {MARKER}")

    bq = Slow()
    rt = GatewayRuntime(strict_config(tmp_path), bq_client=bq)
    token = refdesk.server.current_rid.set("rid-strict-timeout")
    try:
        with caplog.at_level(logging.INFO, logger="refdesk"):
            with pytest.raises(ToolError) as refused:
                rt.run_query(f"SELECT orders FROM orders_daily WHERE {WINDOW}")
    finally:
        refdesk.server.current_rid.reset(token)
    message = str(refused.value)
    assert message.startswith("BigQuery error (timeout): ") and message.endswith(" Reference: rid-strict-timeout.")
    assert "did not finish within" not in message and "Narrow the date range" not in message
    assert "the query did not run" in message and MARKER not in message + caplog.text
    assert [c["timeout"] for c in bq.get_table_calls] == [refdesk.server.TABLE_METADATA_TIMEOUT_S]
    assert bq.executed_sql == []  # no dry run and no job
    (failure,) = [e for e in _events(caplog) if e["event"] == "query_error"]
    assert failure["error_class"] == "timeout" and failure.get("job_id") is None


# --- R4 regressions ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("dataset", "table"), [
    ("curated", "Orders_Daily"), ("Curated", "orders_daily"), ("CURATED", "ORDERS_DAILY"),
])
def test_declarations_whose_names_differ_only_in_letter_case_fail_the_load(tmp_path, dataset, table):
    # In a case-sensitive dataset these are two tables; in one created with `is_case_insensitive` they are one table
    # under two contracts and two sets of rules. Nothing in the configuration says which, so the load fails.
    twin = dict(REFUNDS_TABLE, id=f"{dataset}.{table}", dataset=dataset, table=table)
    message = rf"`acme-dwh\.curated\.orders_daily` and `acme-dwh\.{dataset}\.{table}` differ only in letter case"
    with pytest.raises(ValueError, match=message):
        strict_config(tmp_path, tables=[twin])
    with pytest.raises(ValueError, match=message):  # without the strict profile too
        strict_config(tmp_path, strict=False, tables=[twin])


SECRET_TABLE = {
    "id": "curated.secret_daily", "project": "acme-dwh", "dataset": "curated", "table": "secret_daily",
    "description": "Finance only.",
    "columns": [{"name": "order_date", "personal_data": "none", "type": "DATE", "description": "Date"},
                {"name": "margin_eur", "personal_data": "none", "type": "NUMERIC", "description": "Margin"}],
}


def _refusal(runtime: GatewayRuntime, table: str) -> str:
    """What the caller reads when `run_query` refuses a query of `table`."""
    with pytest.raises(ToolError) as refused:
        runtime.run_query(f"SELECT order_date FROM {table} WHERE {WINDOW}")
    return str(refused.value)


def test_a_case_variant_of_a_hidden_table_is_refused_like_a_table_that_does_not_exist(tmp_path, caplog):
    granted = strict_config(tmp_path, tables=[SECRET_TABLE])
    hidden = dataclasses.replace(  # analytics, the default group, holds no grant on secret_daily
        granted, policies=tuple(p for p in granted.policies if p.rule_id != "yaml.allow_secret_daily"))
    bq = SchemaFake()
    rt = GatewayRuntime(hidden, bq_client=bq)

    with caplog.at_level(logging.INFO, logger="refdesk"):
        variant, missing = _refusal(rt, "curated.SECRET_DAILY"), _refusal(rt, "curated.nothing_daily")
    # One answer, whether or not a declaration hides behind the spelling.
    assert variant.replace("SECRET_DAILY", "<table>") == missing.replace("nothing_daily", "<table>")
    assert "letter case" not in variant and "secret_daily" not in variant
    assert bq.executed_sql == [] and bq.get_table_calls == []
    # Only telemetry keeps the diagnosis.
    denials = [(e["denied_resource"], e["policy_rule"]) for e in _events(caplog) if e["event"] == "policy_denied"]
    assert denials == [("curated.SECRET_DAILY", "gateway.table_name_case"), ("curated.nothing_daily", "policy.default_deny")]
    # A caller who may query the declared table is told how to spell it.
    assert "differs only in letter case" in _refusal(GatewayRuntime(granted, bq_client=SchemaFake()), "curated.SECRET_DAILY")


@pytest.mark.parametrize("dataset_grant", [False, True], ids=["table-permit", "dataset-grant"])
def test_a_case_variant_of_a_table_the_strict_profile_hides_is_refused_like_a_table_that_does_not_exist(
    tmp_path, caplog, dataset_grant
):
    # raw_events is permitted to analytics but has no column contract, so the profile never serves it: `list_tables`
    # omits it and `describe_table` reports it missing. A case variant must not confirm it either.
    config = strict_config(tmp_path)
    if dataset_grant:  # an unknown table then passes policy and meets the profile's own refusal
        grant = config_mod.PolicyRule("yaml.analytics_dataset", "permit", "dataset", None, principal_groups=ANALYTICS)
        config = dataclasses.replace(config, policies=(grant, *config.policies))
    listed = GatewayRuntime(config, bq_client=SchemaFake()).list_tables()["tables"]
    assert "curated.raw_events" not in [t["table"] for t in listed]
    bq = SchemaFake()
    rt = GatewayRuntime(config, bq_client=bq)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        variant, missing = _refusal(rt, "curated.RAW_EVENTS"), _refusal(rt, "curated.nothing_daily")
    assert variant.replace("RAW_EVENTS", "<table>") == missing.replace("nothing_daily", "<table>")
    assert "letter case" not in variant and "raw_events" not in variant
    assert bq.executed_sql == [] and bq.get_table_calls == []
    denials = [(e["denied_resource"], e["policy_rule"]) for e in _events(caplog) if e["event"] == "policy_denied"]
    unknown_rule = "bigquery.strict_flat_schema" if dataset_grant else "policy.default_deny"
    assert denials == [("curated.RAW_EVENTS", "gateway.table_name_case"), ("curated.nothing_daily", unknown_rule)]
