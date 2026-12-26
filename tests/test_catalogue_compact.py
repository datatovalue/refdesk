"""Tests for compact `list_tables` and `list_metrics` payloads (smaller catalogue)."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from dataclasses import replace
import pytest
from starlette.testclient import TestClient

from refdesk.config import ColumnSpec, GatewayConfig, MetricSpec, PolicyRule, TableSpec
from refdesk.server import (
    VIEW_METADATA_NOTE,
    VIEW_METADATA_NOTE_WITHOUT_QUERY,
    GatewayRuntime,
    build_asgi_app,
)
from refdesk.telemetry import current_actor_groups
from refdesk.wire import estimate_tool_result_bytes
from test_mcp_contract import ACME, GATEWAY_KEY, GATEWAY_KEYS_JSON, MODERN, VERSIONS, HttpWire, _call, _success
from test_server_and_triage import FakeBQClient


def _synthetic_27_views_config(*, include_metrics: bool = True) -> GatewayConfig:
    """A synthetic Acme estate with 27 curated views and 23 metrics (matching real-estate scale)."""
    tables = tuple(
        TableSpec(
            dataset_id=f"curated_mart.acme_view_{i:02d}",
            project="acme-analytics",
            dataset="curated_mart",
            table=f"acme_view_{i:02d}",
            physical_type="view",
            description=f"Daily curated Acme summary view {i:02d} for channel and region reporting.",
            instructions="" if i % 3 else "Filter report_date in UTC.",
            owner="" if i % 2 else "@acme/analytics",
            freshness="" if i % 2 else "Daily by 07:00 UTC",
            partition_field="report_date" if i % 4 == 0 else None,
            require_partition_filter=(i % 4 == 0),
            columns=(
                ColumnSpec("report_date", "DATE", personal_data="none", description="UTC date"),
                ColumnSpec("channel", "STRING", personal_data="none", semantic_type="dimension"),
                ColumnSpec("orders", "INT64", personal_data="none"),
            ),
        )
        for i in range(1, 28)
    )
    metrics = tuple(
        MetricSpec(
            metric_id=f"metric:acme/kpi_{i:02d}",
            name=f"kpi_{i:02d}",
            display_name=f"kpi_{i:02d}" if i % 3 == 0 else f"Acme KPI {i:02d}",
            description="" if i % 4 == 0 else f"Governed KPI {i:02d} over acme_view_01.",
            sql_expression="SUM(orders)",
            source_tables=("acme-analytics.curated_mart.acme_view_01",),
            synonyms=() if i % 2 == 0 else (f"kpi {i:02d}",),
            owner="" if i % 2 == 0 else "@acme/analytics",
            executable=(i <= 10),
            date_field="report_date" if i <= 10 else "",
        )
        for i in range(1, 24)
    ) if include_metrics else ()
    policies = (
        PolicyRule(
            rule_id="acme.allow_all",
            effect="permit",
            resource_kind="dataset",
            resource_id=None,
            principal_groups=("group:default/analytics",),
        ),
    )
    return GatewayConfig(
        server_name="Acme Analytics",
        billing_project="acme-bill",
        data_project="acme-analytics",
        location="EU",
        default_dataset="curated_mart",
        allowed_datasets=(("acme-analytics", "curated_mart"),),
        tables=tables,
        metrics=metrics,
        policies=policies,
    )


class _MixedBQ(FakeBQClient):
    """Reports views as VIEW and tables as TABLE, recording every `tables.get` call."""

    def __init__(self, view_names: set[str] | None = None):
        super().__init__()
        self.view_names = view_names or set()
        self.get_table_calls: list[str] = []

    def get_table(self, fq_name: str, **kwargs):
        self.get_table_calls.append(fq_name)
        meta = super().get_table(fq_name, **kwargs)
        is_view = fq_name.split(".")[-1] in self.view_names
        meta.table_type = "VIEW" if is_view else "TABLE"
        meta.time_partitioning = None
        meta.require_partition_filter = False
        meta.modified = datetime(2026, 12, 20, 8, 30, tzinfo=timezone.utc)
        return meta


def test_list_tables_27_views_emits_view_note_once_and_omits_null_empty_defaults():
    cfg = _synthetic_27_views_config()
    bq = _MixedBQ(view_names={t.table for t in cfg.tables})
    rt = GatewayRuntime(cfg, bq_client=bq)
    tok = current_actor_groups.set(("group:default/analytics",))
    try:
        listing = rt.list_tables()
    finally:
        current_actor_groups.reset(tok)

    assert listing["metadata_note"] == VIEW_METADATA_NOTE
    assert listing["estate_notes"] == ""  # required by the 0.5.0 output schema: always sent
    assert len(listing["tables"]) == 27
    for entry in listing["tables"]:
        assert "metadata_note" not in entry
        assert "rows" not in entry
        assert "last_refreshed_utc" not in entry
        assert entry["physical_type"] == "view"
        # Dataset ID equal to `table` is redundant and omitted.
        assert "dataset_id" not in entry
        for key, value in entry.items():
            assert value is not None, (entry["table"], key)
            assert value != "", (entry["table"], key)
            if key == "require_partition_filter":
                assert value is True

    # Non-default values are still preserved.
    by_name = {t["table"]: t for t in listing["tables"]}
    assert by_name["curated_mart.acme_view_04"]["partition_field"] == "report_date"
    assert by_name["curated_mart.acme_view_04"]["require_partition_filter"] is True
    assert "partition_field" not in by_name["curated_mart.acme_view_01"]
    assert "require_partition_filter" not in by_name["curated_mart.acme_view_01"]

    # Roughly half the old ~39.6 KB doubled wire size (18.1 KB raw JSON -> ~8.7 KB raw JSON) for 27 views.
    wire_bytes = estimate_tool_result_bytes(listing, stamp_reserve=rt.stamp_reserve)
    assert wire_bytes < 22_000, f"expected compact 27-view listing < 22 KB, got {wire_bytes}"


def test_list_metrics_omits_empty_and_redundant_fields():
    cfg = _synthetic_27_views_config()
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient())
    tok = current_actor_groups.set(("group:default/analytics",))
    try:
        metrics = rt.list_metrics()
    finally:
        current_actor_groups.reset(tok)

    by_name = {m["name"]: m for m in metrics}
    assert len(by_name) == 23
    # Redundant display_name (equal to name) and empty owner/synonyms/description omitted.
    assert "display_name" not in by_name["kpi_03"]
    assert by_name["kpi_01"]["display_name"] == "Acme KPI 01"
    assert "synonyms" not in by_name["kpi_02"]
    assert by_name["kpi_01"]["synonyms"] == ["kpi 01"]
    assert "owner" not in by_name["kpi_02"]
    assert by_name["kpi_01"]["owner"] == "@acme/analytics"
    assert "description" not in by_name["kpi_04"]
    # Executable metric with an eligible dimension still lists dimensions.
    assert by_name["kpi_01"]["executable"] is True
    assert by_name["kpi_01"]["dimensions"] == ["channel"]

    # Executable metric with NO eligible dimensions omits empty `dimensions`.
    no_dims_table = replace(
        cfg.tables[0],
        columns=(
            ColumnSpec("report_date", "DATE", personal_data="none"),
            ColumnSpec("orders", "INT64", personal_data="none"),
        ),
    )
    no_dims_cfg = replace(cfg, tables=(no_dims_table,), metrics=(cfg.metrics[0],))
    rt_no_dims = GatewayRuntime(no_dims_cfg, bq_client=FakeBQClient())
    tok = current_actor_groups.set(("group:default/analytics",))
    try:
        listed = rt_no_dims.list_metrics()
    finally:
        current_actor_groups.reset(tok)
    assert listed[0]["executable"] is True
    assert "dimensions" not in listed[0]


def test_physical_tables_only_listing_has_no_metadata_note_and_keeps_live_stats():
    table = TableSpec(
        dataset_id="dataset:commerce/orders_daily",
        project="acme-analytics",
        dataset="curated_mart",
        table="orders_daily",
        physical_type="table",
        description="Daily orders.",
        owner="@acme/analytics",
        freshness="24h",
        partition_field="order_date",
        require_partition_filter=True,
        columns=(ColumnSpec("order_date", "DATE", personal_data="none"),),
    )
    cfg = GatewayConfig(
        server_name="Acme",
        billing_project="acme-bill",
        data_project="acme-analytics",
        location="EU",
        default_dataset="curated_mart",
        allowed_datasets=(("acme-analytics", "curated_mart"),),
        tables=(table,),
        default_allow_dataset=True,
    )
    rt = GatewayRuntime(cfg, bq_client=_MixedBQ())
    listing = rt.list_tables()
    assert "metadata_note" not in listing
    entry = listing["tables"][0]
    assert "physical_type" not in entry  # default "table" omitted
    assert entry["dataset_id"] == "dataset:commerce/orders_daily"  # distinct from table short_name
    assert entry["rows"] == 6723
    assert entry["last_refreshed_utc"]
    assert entry["partition_field"] == "order_date"
    assert entry["require_partition_filter"] is True


def test_describe_table_contract_unchanged_for_views():
    """Must-not-change: single-table describe_table still carries metadata_note, rows=None, last_refreshed_utc=None."""
    cfg = _synthetic_27_views_config(include_metrics=False)
    rt = GatewayRuntime(cfg, bq_client=_MixedBQ(view_names={t.table for t in cfg.tables}))
    tok = current_actor_groups.set(("group:default/analytics",))
    try:
        described = rt.describe_table("curated_mart.acme_view_01")
    finally:
        current_actor_groups.reset(tok)
    assert described["metadata_note"] == VIEW_METADATA_NOTE
    assert described["rows"] is None
    assert described["last_refreshed_utc"] is None
    assert described["physical_type"] == "view"


@pytest.mark.parametrize("version", VERSIONS)
def test_list_tables_paging_emits_view_note_only_on_pages_with_views(version):
    """Multi-page list_tables: page 1 (physical tables) omits metadata_note; page 2 (views) includes it once."""
    phys = tuple(
        TableSpec(
            dataset_id=f"dataset:acme/phys_{i:02d}",
            project="acme-analytics",
            dataset="curated_mart",
            table=f"phys_{i:02d}",
            physical_type="table",
            description=("Physical table details " + "x" * 340)[:380],
            instructions=("Filter carefully " + "y" * 340)[:380],
            owner="@acme/analytics",
            freshness="Daily by 07:00 UTC",
            partition_field="order_date",
            require_partition_filter=True,
            columns=(ColumnSpec("order_date", "DATE", personal_data="none"),),
        )
        for i in range(1, 36)
    )
    views = tuple(
        TableSpec(
            dataset_id=f"dataset:acme/view_{i:02d}",
            project="acme-analytics",
            dataset="curated_mart",
            table=f"view_{i:02d}",
            physical_type="view",
            description=("View summary details " + "z" * 340)[:380],
            owner="@acme/analytics",
            columns=(ColumnSpec("order_date", "DATE", personal_data="none"),),
        )
        for i in range(1, 6)
    )
    cfg = GatewayConfig(
        server_name="Acme Paging",
        billing_project="acme-bill",
        data_project="acme-analytics",
        location="EU",
        default_dataset="curated_mart",
        allowed_datasets=(("acme-analytics", "curated_mart"),),
        tables=phys + views,
        default_allow_dataset=True,
    )
    bq = _MixedBQ(view_names={v.table for v in views})
    keys_json = json.dumps({"acme": {"key": GATEWAY_KEY, "groups": ["group:default/analytics"]}})
    app, _ = build_asgi_app(cfg, bq_client=bq, keys_json=keys_json)
    with TestClient(app) as client:
        wire = HttpWire(client, version)
        pages = []
        cursor = ""
        while True:
            payload = _success(_call(wire, "list_tables", {"cursor": cursor} if cursor else {}))
            pages.append(payload)
            cursor = payload.get("next_cursor", "")
            if not cursor:
                break

    assert len(pages) >= 2
    assert all(t.get("physical_type") != "view" for t in pages[0]["tables"])
    assert "metadata_note" not in pages[0]
    assert any(t.get("physical_type") == "view" for t in pages[-1]["tables"])
    assert pages[-1]["metadata_note"] == VIEW_METADATA_NOTE
    assert all("metadata_note" not in t for p in pages for t in p["tables"])
    # Every listed table appears exactly once across all pages.
    seen = [t["table"] for p in pages for t in p["tables"]]
    assert len(seen) == 40 and len(set(seen)) == 40


def test_list_tables_metrics_only_uses_without_query_view_note():
    cfg = replace(ACME, disable_run_query=True)
    app, _ = build_asgi_app(cfg, bq_client=FakeBQClient(), keys_json=GATEWAY_KEYS_JSON)
    with TestClient(app) as client:
        wire = HttpWire(client, MODERN)
        payload = _success(_call(wire, "list_tables", {}))
    assert payload["metadata_note"] == VIEW_METADATA_NOTE_WITHOUT_QUERY
    assert all("metadata_note" not in t for t in payload["tables"])
    # Output stays valid JSON with non-empty estate_notes preserved when configured.
    assert payload["estate_notes"]
    assert json.loads(json.dumps(payload)) == payload


def test_list_tables_says_what_a_missing_field_means():
    """In the output schema: the tool description has no room left when it also explains whats_new and known_gaps."""
    app, _ = build_asgi_app(ACME, bq_client=FakeBQClient(), keys_json=GATEWAY_KEYS_JSON)
    with TestClient(app) as client:
        listed = json.loads(HttpWire(client, MODERN).send("tools/list", {}).raw)["result"]["tools"]
    tool = next(tool for tool in listed if tool["name"] == "list_tables")
    assert "left out" in tool["outputSchema"]["properties"]["tables"]["description"]
    assert set(tool["outputSchema"]["required"]) == {"estate_notes", "tables"}  # as in 0.5.0


@pytest.mark.parametrize("version", VERSIONS)
def test_list_metrics_says_what_a_missing_field_means(version):
    """An executable metric without `dimensions`, or one without `display_name`, must not leave the agent guessing."""
    app, _ = build_asgi_app(ACME, bq_client=FakeBQClient(), keys_json=GATEWAY_KEYS_JSON)
    with TestClient(app) as client:
        listed = json.loads(HttpWire(client, version).send("tools/list", {}).raw)["result"]["tools"]
    tool = next(tool for tool in listed if tool["name"] == "list_metrics")
    assert tool["outputSchema"]["properties"]["metrics"]["description"] == (
        "A field left out is empty, false or the same as `name`."
    )
    assert set(tool["outputSchema"]["required"]) == {"metrics"}  # as in 0.5.0
