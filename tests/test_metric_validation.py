"""Executable metric checks around the compiled query (0.4): every column is qualified with a source alias, so none
reads as the source table itself, and a config with an invalid executable metric still loads for the offline and triage
commands while serving and spec-check refuse it.

Every module is imported whole and each new name is looked up inside the test, so each test fails on its own on a
gateway without these changes.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from test_server_and_triage import FakeBQClient
from test_triage_live import FakeBigQuery

import refdesk.cli
from refdesk import query_guard, semantic, spec as spec_mod
from refdesk.auth import current_actor_groups
from refdesk.config import load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.server import GatewayRuntime

ROOT = Path(__file__).resolve().parents[1]
ANALYTICS = ("group:default/analytics",)
NOV = ("2026-11-01", "2026-11-30")
BROKEN = {
    "name": "broken_revenue", "description": "An executable metric on a column the contract does not declare.",
    "sql": "SUM(no_such_column)", "source_tables": ["acme-analytics.curated_mart.orders_daily"],
    "executable": True, "date_field": "order_date",
}


def standalone(tmp_path: Path, columns: list[dict], metric: dict, table: str = "daily") -> Path:
    """A one-table standalone gateway.yaml on `acme-dwh.curated.<table>`, partitioned on `metric`'s date_field."""
    doc = {
        "server": {"name": "Acme metrics"},
        "bigquery": {
            "billing_project": "acme-refdesk", "data_project": "acme-dwh", "location": "EU",
            "default_dataset": "curated", "allowed_datasets": ["acme-dwh.curated"],
        },
        "tables": [{
            "id": f"curated.{table}", "table": table, "description": "Daily rows.", "owner": "@acme/analytics",
            "partition_field": metric["date_field"], "require_partition_filter": True,
            "columns": [{"personal_data": "none", "description": c["name"], **c} for c in columns],
        }],
        "metrics": [{"description": "A metric.", "source_tables": [f"acme-dwh.curated.{table}"], **metric}],
        "policies": [{
            "id": "yaml.allow_analytics", "effect": "permit", "resource_kind": "dataset",
            "resource_id": f"curated.{table}", "groups": list(ANALYTICS),
        }],
        "auth": {"default_groups": list(ANALYTICS)},
    }
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def acme_with_broken_metric(tmp_path: Path) -> Path:
    """The Acme commerce estate plus one executable metric that cannot run (its column is not contracted)."""
    estate = tmp_path / "acme"
    shutil.copytree(ROOT / "examples" / "acme-commerce", estate)
    gateway = estate / "gateway.yaml"
    doc = yaml.safe_load(gateway.read_text(encoding="utf-8"))
    doc["metrics"] = [BROKEN]
    gateway.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return gateway


def run_metric(cfg, rows, *args):
    bq = FakeBQClient(
        rows=rows, referenced_tables=[SimpleNamespace(project="acme-dwh", dataset_id="curated", table_id="daily")],
    )
    token = current_actor_groups.set(ANALYTICS)
    try:
        return GatewayRuntime(cfg, bq_client=bq).run_metric(*args), bq
    finally:
        current_actor_groups.reset(token)


# --- A column named like its table ------------------------------------------------------------------------------

@pytest.mark.parametrize("columns, metric, reads", [
    # The aggregated column is named like the table.
    ([{"name": "day", "type": "DATE"}, {"name": "daily", "type": "INT64"}],
     {"name": "daily_total", "sql": "SUM(daily)", "executable": True, "date_field": "day"}, {"day", "daily"}),
    # The date field is named like the table.
    ([{"name": "daily", "type": "DATE"}, {"name": "orders", "type": "INT64"}],
     {"name": "orders_total", "sql": "SUM(orders)", "executable": True, "date_field": "daily"}, {"daily", "orders"}),
    # A conditional aggregate whose condition reads it.
    ([{"name": "day", "type": "DATE"}, {"name": "daily", "type": "STRING"}, {"name": "orders", "type": "INT64"}],
     {"name": "web_orders", "sql": "SUM(IF(daily = 'web', orders, 0))", "executable": True, "date_field": "day"},
     {"day", "daily", "orders"}),
])
def test_a_column_named_like_its_table_is_read_as_the_column(tmp_path, columns, metric, reads):
    cfg = load_gateway_config(standalone(tmp_path, columns, metric))
    compiled = query_guard.check_executable_metrics(cfg)[f"metric:{metric['name']}"]
    sql = compiled.sql(dt.date(2026, 11, 1), dt.date(2026, 11, 30))
    assert "FROM `acme-dwh`.`curated`.`daily` AS `__refdesk_src`" in sql
    for column in reads:
        assert f"`__refdesk_src`.`{column}`" in sql
    # The guard resolves every read to a column of the one table: no whole-row read of `daily`.
    facts = query_guard.analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
    key = ("acme-dwh", "curated", "daily")
    assert tuple(facts.direct_tables) == (key,) and not facts.star_tables
    assert set(facts.table_columns[key]) == reads
    query_guard.check_ast_and_policies(
        facts, cfg, PolicyEngine(cfg), ANALYTICS, now_utc=dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc),
    )

    result, bq = run_metric(cfg, [{"metric_value": 42, "_refdesk_matched_rows": 1}], metric["name"], *NOV)
    assert result["value"] == 42
    assert [text for dry, text in bq.executed_sql if not dry] == [sql]


def test_the_source_alias_never_names_a_column_of_its_table(tmp_path):
    columns = [
        {"name": "day", "type": "DATE"}, {"name": "__refdesk_src", "type": "INT64"},
        {"name": "__REFDESK_SRC_1", "type": "INT64"},
    ]
    metric = {"name": "odd", "sql": "SUM(__refdesk_src) + SUM(__REFDESK_SRC_1)", "executable": True, "date_field": "day"}
    cfg = load_gateway_config(standalone(tmp_path, columns, metric))
    compiled = query_guard.check_executable_metrics(cfg)["metric:odd"]
    assert compiled.source_alias == "__refdesk_src_2"
    sql = compiled.sql(dt.date(2026, 11, 1), dt.date(2026, 11, 30))
    assert "AS `__refdesk_src_2` WHERE `__refdesk_src_2`.`day` >= DATE '2026-11-01'" in sql
    assert "SUM(`__refdesk_src_2`.`__refdesk_src`) + SUM(`__refdesk_src_2`.`__REFDESK_SRC_1`)" in sql


# --- validate_executable_metrics and lenient loading ------------------------------------------------------------

def test_an_invalid_executable_metric_is_listed_not_raised_only_when_asked(tmp_path):
    gateway = acme_with_broken_metric(tmp_path)
    with pytest.raises(ValueError, match="no_such_column"):
        load_gateway_config(gateway)  # the default fails closed, as before
    cfg = load_gateway_config(gateway, allow_invalid_metrics=True)
    valid, invalid = query_guard.validate_executable_metrics(cfg)
    assert list(valid) == ["metric:commerce/net_revenue"] and [(m.metric_id, "no_such_column" in why) for m, why in invalid] == [
        ("metric:broken_revenue", True),
    ]
    # Serving and spec-check refuse it whatever the loader was told.
    with pytest.raises(ValueError, match="no_such_column"):
        query_guard.check_executable_metrics(cfg)
    with pytest.raises(ValueError, match="no_such_column"):
        semantic.SemanticEngine(cfg, PolicyEngine(cfg))
    with pytest.raises(ValueError, match="no_such_column"):
        GatewayRuntime(cfg, bq_client=FakeBQClient())
    with pytest.raises(ValueError, match="no_such_column"):
        spec_mod.check_spec_pre({}, cfg)
    # Rebuilding it (as `--billing-project` does) keeps it lenient; the flag never reaches the digest.
    assert dataclasses.replace(cfg, billing_project="acme-other").allow_invalid_metrics is True
    assert cfg.config_digest == dataclasses.replace(cfg, allow_invalid_metrics=False, metrics=()).config_digest
    with pytest.raises(ValueError, match="allow_invalid_metrics"):
        dataclasses.replace(cfg, allow_invalid_metrics="yes")


def test_every_invalid_executable_metric_is_listed_with_its_reason(tmp_path):
    gateway = acme_with_broken_metric(tmp_path)
    doc = yaml.safe_load(gateway.read_text(encoding="utf-8"))
    doc["metrics"].append({**BROKEN, "name": "grammar", "sql": "SUM(order)"})
    doc["metrics"].append({**BROKEN, "name": "fine", "sql": "SUM(net_revenue_eur)"})
    gateway.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    valid, invalid = query_guard.validate_executable_metrics(load_gateway_config(gateway, allow_invalid_metrics=True))
    assert list(valid) == ["metric:commerce/net_revenue", "metric:fine"]
    assert [m.name for m, _ in invalid] == ["broken_revenue", "grammar"]
    assert "order is not allowed" in invalid[1][1]


def cli(capsys, *argv):
    with pytest.raises(SystemExit) as result:
        refdesk.cli.main(list(argv))
    captured = capsys.readouterr()
    return result.value.code, captured.out, captured.err


def test_inspect_lists_invalid_executable_metrics_and_still_succeeds(tmp_path, capsys):
    code, out, err = cli(capsys, "inspect", "--config", str(acme_with_broken_metric(tmp_path)))
    assert code == 0
    payload = json.loads(out)
    assert [(m["id"], m["name"]) for m in payload["invalid_executable_metrics"]] == [
        ("metric:broken_revenue", "broken_revenue"),
    ]
    assert "no_such_column" in payload["invalid_executable_metrics"][0]["reason"]
    assert any("broken_revenue" in w and "refdesk serve" in w for w in payload["warnings"])
    assert "Warning: Executable metric `broken_revenue`" in err
    # A valid estate reports none.
    code, out, _ = cli(capsys, "inspect", "--config", str(ROOT / "examples" / "acme-commerce" / "gateway.yaml"))
    assert code == 0 and json.loads(out)["invalid_executable_metrics"] == []


def test_offline_and_triage_commands_still_run_with_an_invalid_executable_metric(tmp_path, capsys, monkeypatch):
    gateway = str(acme_with_broken_metric(tmp_path))
    feedback = str(ROOT / "examples" / "acme-commerce" / "sample_feedback_discount_code.json")

    code, out, _ = cli(capsys, "synth-ticket", "--config", gateway, "--feedback-json", feedback, "--format", "json")
    assert code == 0 and json.loads(out)["feedback_ids"] == ["fb_cac4e9037251d8b6"]

    code, out, _ = cli(capsys, "spec", "--config", gateway, "--feedback-json", feedback, "--format", "json")
    assert code == 0 and json.loads(out)["feedback_ids"] == ["fb_cac4e9037251d8b6"]

    monkeypatch.setattr(refdesk.cli, "_bq", lambda cfg: FakeBigQuery([]))
    code, out, _ = cli(capsys, "demand", "--config", gateway, "--format", "json")
    assert code == 0 and json.loads(out) == []

    monkeypatch.setattr(refdesk.cli.bigquery, "Client", lambda **_: FakeBigQuery([]))
    code, out, _ = cli(capsys, "triage", "--config", gateway, "--format", "json")
    assert code == 0 and json.loads(out) == []


def test_serving_commands_refuse_an_invalid_executable_metric(tmp_path, capsys):
    gateway = acme_with_broken_metric(tmp_path)
    with pytest.raises(ValueError, match="no_such_column"):
        refdesk.cli.main(["export-skill", "--config", str(gateway)])
    # A spec written from the valid estate: spec-check judges it there, and cannot evaluate it with the broken metric.
    acme = str(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
    feedback = str(ROOT / "examples" / "acme-commerce" / "sample_feedback_discount_code.json")
    spec_file = tmp_path / "spec.json"
    assert cli(capsys, "spec", "--config", acme, "--feedback-json", feedback, "--out", str(spec_file))[0] == 0
    check = ("spec-check", "--spec", str(spec_file), "--stage", "pre", "--offline-trust-spec")
    code, out, _ = cli(capsys, *check, "--config", acme)
    assert code in (0, 2) and json.loads(out)["status"] in ("pass", "refused")
    code, out, err = cli(capsys, *check, "--config", str(gateway))
    assert (code, json.loads(out)["status"]) == (1, "error") and "no_such_column" in err


def test_notify_shipped_never_shows_an_invalid_executable_metric_and_judges_the_rest(tmp_path):
    from refdesk import notify
    from refdesk.shipped import ShippedEntry

    cfg = load_gateway_config(acme_with_broken_metric(tmp_path), allow_invalid_metrics=True)
    def shipped(metric):
        entry = ShippedEntry(id="dc_0123456789abcdef", shipped=dt.date(2026, 12, 1),
                             change_type="add_canonical_metric", tables=("curated_mart.orders_daily",), metric=metric)
        return notify.entry_visible(cfg, entry)

    assert shipped("broken_revenue") is False
    assert shipped("net_revenue") is True
