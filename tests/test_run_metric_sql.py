"""Tests for `run_metric` returning readable executed SQL without filter masks, dropped first on size cap."""
from __future__ import annotations

import json
from dataclasses import replace

from types import SimpleNamespace

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient

from refdesk.config import ColumnSpec, GatewayConfig, MetricSpec, PolicyRule, TableSpec
from refdesk.mcp_common import MAX_RESULT_BYTES
from refdesk.server import GatewayRuntime, build_asgi_app
from refdesk.telemetry import current_actor_groups
from refdesk.wire import estimate_tool_result_bytes
from test_mcp_contract import ACME, GATEWAY_KEY, MAX_TOOLS_LIST_BYTES, VERSIONS, HttpWire, _call, _success
from test_metric_dimensions import DIM, FINANCE, MARKETING, NOV, estate, with_dimensions  # noqa: F401
from test_server_and_triage import FakeBQClient


class _MetricBQ(FakeBQClient):
    def __init__(
        self,
        rows: list[dict],
        *,
        ref: tuple[str, str, str] = ("acme-analytics", "curated_mart", "orders_daily"),
    ):
        super().__init__(rows=rows)
        self.sent: list[dict] = []
        self._ref = SimpleNamespace(project=ref[0], dataset_id=ref[1], table_id=ref[2])

    def query(self, sql, job_config=None, **kwargs):
        dry = bool(job_config and job_config.dry_run)
        params = list(job_config.query_parameters) if job_config and job_config.query_parameters else []
        self.sent.append({"sql": sql, "dry_run": dry, "parameters": params})
        job = super().query(sql, job_config=job_config, **kwargs)
        if dry:
            job.referenced_tables = [self._ref]
        return job


def test_run_metric_returns_readable_sql_without_masks_while_bq_keeps_parameters(estate):  # noqa: F811
    cfg = with_dimensions(
        estate,
        channel={**DIM},
        country={**DIM},
    )
    wh = _MetricBQ([{"metric_value": "420.50", "_refdesk_matched_rows": 3, "_refdesk_fmask_0": 1}])
    rt = GatewayRuntime(cfg, bq_client=wh)

    tok = current_actor_groups.set(FINANCE)
    try:
        res = rt.run_metric(
            "net_revenue",
            *NOV,
            filters=[
                {"column": "channel", "values": ["email", "O'Brien\\promo"]},
                {"column": "country", "value": "NL"},
            ],
        )
    finally:
        current_actor_groups.reset(tok)

    assert "sql" in res
    sql = res["sql"]
    # Readable literal values, properly escaped, no @p0 placeholders and no BIT_OR masking internals.
    assert "BIT_OR" not in sql
    assert "_refdesk_fmask" not in sql
    assert "@p0" not in sql and "@p1" not in sql
    assert "'email'" in sql
    assert "O\\'Brien" in sql or "O''Brien" in sql
    assert "'NL'" in sql
    assert "DATE '2026-11-01'" in sql and "DATE '2026-11-30'" in sql
    assert "`acme-analytics`.`curated_mart`.`orders_daily`" in sql
    # Unmatched value diagnostic still works alongside `sql`.
    assert res["unmatched_filter_values"] == {"channel": ["O'Brien\\promo"]}

    # Must-not-change: BigQuery STILL received parameterized SQL (never interpolated user strings).
    real_sent = [call for call in wh.sent if not call["dry_run"]]
    assert len(real_sent) == 1
    assert "@p0" in real_sent[0]["sql"] and "@p1" in real_sent[0]["sql"]
    assert "O'Brien" not in real_sent[0]["sql"]


def test_run_metric_grouped_and_date_grain_returns_readable_sql(estate):  # noqa: F811
    cfg = with_dimensions(estate)
    wh = _MetricBQ([{"date_bucket": "2026-11-02", "channel": "email", "metric_value": "100.00"}])
    rt = GatewayRuntime(cfg, bq_client=wh)
    tok = current_actor_groups.set(FINANCE)
    try:
        res = rt.run_metric(
            "net_revenue",
            *NOV,
            filters=[{"column": "channel", "value": "email"}],
            group_by=["channel"],
            date_grain="week",
        )
    finally:
        current_actor_groups.reset(tok)

    sql = res["sql"]
    assert "DATE_TRUNC(" in sql and "WEEK(MONDAY)" in sql
    assert "GROUP BY" in sql and "ORDER BY" in sql
    assert "`__refdesk_src`.`channel` = 'email'" in sql
    assert "BIT_OR" not in sql and "@p0" not in sql


def test_run_metric_drops_sql_first_when_answer_would_exceed_size_cap(estate):  # noqa: F811
    # 1. Scalar result near 64 KiB (large filter values echo + unmatched values): sql drops first, no ResponseTooLarge.
    cfg = with_dimensions(estate)
    big_values = [f"chan_{i:02d}_" + "x" * 290 for i in range(45)]
    wh = _MetricBQ([{"metric_value": "10.00", "_refdesk_matched_rows": 1, "_refdesk_fmask_0": 1}])
    rt = GatewayRuntime(cfg, bq_client=wh)
    tok = current_actor_groups.set(FINANCE)
    try:
        res = rt.run_metric("net_revenue", *NOV, filters=[{"column": "channel", "values": big_values}])
    finally:
        current_actor_groups.reset(tok)

    assert res["value"] == "10.00"
    assert estimate_tool_result_bytes(res, stamp_reserve=rt.stamp_reserve) <= MAX_RESULT_BYTES
    # Because `filters` + `unmatched_filter_values` + `sql` would exceed 64 KiB, `sql` is dropped first.
    assert "sql" not in res

    # 2. Grouped result hitting response_size_cap: `sql` is dropped first so it never costs a row.
    wide_rows = [{"channel": f"c{i:03d}_" + "v" * 200, "metric_value": "1.00"} for i in range(250)]
    wh_wide = _MetricBQ(wide_rows)
    rt_wide = GatewayRuntime(cfg, bq_client=wh_wide)
    tok = current_actor_groups.set(FINANCE)
    try:
        grouped = rt_wide.run_metric("net_revenue", *NOV, group_by=["channel"], max_rows=250)
    finally:
        current_actor_groups.reset(tok)

    assert grouped["truncated"] is True and grouped["truncated_reason"] == "response_size_cap"
    assert "sql" not in grouped
    assert estimate_tool_result_bytes(grouped, stamp_reserve=rt_wide.stamp_reserve) <= MAX_RESULT_BYTES


def test_run_metric_sql_never_exposes_denied_column_or_hidden_upstream_table():
    """Security: authorized view `sql` names only the permitted view, never its hidden physical base table;
    denied metrics/dimensions never return SQL."""
    view = TableSpec(
        dataset_id="curated.v_orders",
        project="acme-analytics",
        dataset="curated",
        table="v_orders",
        physical_type="view",
        columns=(
            ColumnSpec("order_date", "DATE", personal_data="none"),
            ColumnSpec("channel", "STRING", personal_data="none", semantic_type="dimension"),
            ColumnSpec("secret_col", "STRING", personal_data="direct", semantic_type="dimension"),
            ColumnSpec("orders", "INT64", personal_data="none"),
        ),
    )
    metric = MetricSpec(
        metric_id="metric:acme/orders_total",
        name="orders_total",
        display_name="Orders Total",
        description="",
        sql_expression="SUM(orders)",
        source_tables=("acme-analytics.curated.v_orders",),
        executable=True,
        date_field="order_date",
    )
    cfg = GatewayConfig(
        server_name="Acme",
        billing_project="acme-bill",
        data_project="acme-analytics",
        location="EU",
        default_dataset="curated",
        allowed_datasets=(("acme-analytics", "curated"),),
        authorized_view_upstream_datasets=(("acme-analytics", "private_raw"),),
        tables=(view,),
        metrics=(metric,),
        policies=(
            PolicyRule(
                rule_id="acme.allow_view",
                effect="permit",
                resource_kind="dataset",
                resource_id="curated.v_orders",
                principal_groups=("group:default/marketing",),
            ),
            PolicyRule(
                rule_id="acme.block_pii",
                effect="forbid",
                resource_kind="column",
                personal_data_ne_none=True,
                principal_groups=(),
            ),
        ),
    )

    rt = GatewayRuntime(
        cfg,
        bq_client=_MetricBQ(
            [{"metric_value": 123, "_refdesk_matched_rows": 5}],
            ref=("acme-analytics", "private_raw", "secret_base_orders"),
        ),
    )
    tok = current_actor_groups.set(MARKETING)
    try:
        res = rt.run_metric("orders_total", *NOV, filters=[{"column": "channel", "value": "web"}])
        assert "`acme-analytics`.`curated`.`v_orders`" in res["sql"]
        assert "private_raw" not in res["sql"]
        assert "secret_base_orders" not in res["sql"]
        assert "secret_col" not in res["sql"]

        # Requesting a restricted PII dimension refuses without returning SQL or column name.
        with pytest.raises(ToolError) as exc_info:
            rt.run_metric("orders_total", *NOV, filters=[{"column": "secret_col", "value": "x"}])
        assert "secret_col" not in str(exc_info.value)
        assert "SELECT" not in str(exc_info.value)
    finally:
        current_actor_groups.reset(tok)


@pytest.mark.parametrize("version", VERSIONS)
def test_run_metric_sql_validates_against_output_schema_and_tools_list_budget(version):
    cfg = replace(
        ACME,
        metrics=tuple(
            replace(m, executable=True, date_field="order_date") if m.name == "net_revenue" else m for m in ACME.metrics
        ),
    )
    wh = _MetricBQ([{"metric_value": "99.50", "_refdesk_matched_rows": 2}])
    keys_json = json.dumps({"acme": {"key": GATEWAY_KEY, "groups": ["group:default/marketing"]}})
    app, _ = build_asgi_app(cfg, bq_client=wh, keys_json=keys_json)
    with TestClient(app) as client:
        wire = HttpWire(client, version)
        listed = wire.send("tools/list", {})
        assert len(listed.raw) <= MAX_TOOLS_LIST_BYTES
        payload = _success(_call(wire, "run_metric", {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1]}))
        assert payload["value"] == "99.50"
        assert "SELECT SUM(`__refdesk_src`.`net_revenue_eur`)" in payload["sql"]


def test_run_metric_display_sql_formats_int_bool_and_date_literals():
    table = TableSpec(
        dataset_id="curated.orders_daily",
        project="acme-analytics",
        dataset="curated",
        table="orders_daily",
        columns=(
            ColumnSpec("order_date", "DATE", personal_data="none", semantic_type="dimension"),
            ColumnSpec("store_id", "INT64", personal_data="none", semantic_type="dimension"),
            ColumnSpec("is_promo", "BOOL", personal_data="none", semantic_type="dimension"),
            ColumnSpec("orders", "INT64", personal_data="none"),
        ),
    )
    metric = MetricSpec(
        metric_id="metric:acme/orders",
        name="orders",
        display_name="Orders",
        description="",
        sql_expression="SUM(orders)",
        source_tables=("acme-analytics.curated.orders_daily",),
        executable=True,
        date_field="order_date",
    )
    cfg = GatewayConfig(
        server_name="Acme",
        billing_project="acme-bill",
        data_project="acme-analytics",
        location="EU",
        default_dataset="curated",
        allowed_datasets=(("acme-analytics", "curated"),),
        tables=(table,),
        metrics=(metric,),
        default_allow_dataset=True,
    )
    wh = _MetricBQ([{"metric_value": 12, "_refdesk_matched_rows": 2, "_refdesk_fmask_0": 3}], ref=("acme-analytics", "curated", "orders_daily"))
    rt = GatewayRuntime(cfg, bq_client=wh)
    res = rt.run_metric(
        "orders",
        *NOV,
        filters=[
            {"column": "store_id", "values": [7, 42]},
            {"column": "is_promo", "value": True},
            {"column": "order_date", "value": "2026-11-15"},
        ],
    )
    sql = res["sql"]
    assert "`__refdesk_src`.`store_id` IN (7, 42)" in sql
    assert "`__refdesk_src`.`is_promo` = TRUE" in sql
    assert "`__refdesk_src`.`order_date` = DATE '2026-11-15'" in sql
    assert "BIT_OR" not in sql and "@p0" not in sql
