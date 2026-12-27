"""0.3.3: `bigquery.project_map` / REFDESK_PROJECT_MAP and the `refdesk inspect` cross-project warning.

One Stringline estate written for `acme-prod` is served from `acme-dev`: every project reference (data_project,
allowed and upstream datasets, contracts, Ossie sources, metric source tables, 3-part policies and shipped entries) is
rewritten before any access check, and anything that could collide with or widen into a mapped project fails the load.

Each new name is looked up inside the test, so each test fails on its own on a gateway without the feature.
"""
from __future__ import annotations

import dataclasses
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from mcp.server.mcpserver.exceptions import ToolError
from test_server_and_triage import FakeBQClient
from test_spec import ACME, CONTRACT, NEW_COLUMN, Estate, _git
from test_verify_isolation import IsolationWarehouse

from refdesk import cli, notify
from refdesk import config as config_mod
from refdesk import spec as spec_mod
from refdesk import verify_isolation as vi
from refdesk.auth import current_actor_groups
from refdesk.config import GatewayConfig, TableSpec, load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.server import GatewayRuntime
from refdesk.shipped import add_entry, entry_visible

ANALYTICS, MARKETING = ("group:default/analytics",), ("group:default/marketing",)
PROD_VIEW, DEV_VIEW = "acme-prod.serving.v_orders_daily", "acme-dev.serving.v_orders_daily"
DEV_BASE = "acme-dev.curated.orders_daily"
MAP = {"acme-prod": "acme-dev"}
NOV = ("2026-11-01", "2026-11-30")

COLUMNS = """\
    properties:
      - {name: order_date, physicalType: DATE, customProperties: [{property: personalData, value: none}]}
      - {name: channel, physicalType: STRING, customProperties: [{property: personalData, value: none}]}
      - {name: orders, physicalType: INT64, customProperties: [{property: personalData, value: none}]}
      - {name: customer_email, physicalType: STRING, customProperties: [{property: personalData, value: direct}]}
"""
CEDAR = """\
@id("sales.analytics_read")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:sales/v_orders_daily"
);

@id("sales.marketing_read_by_name")
permit (
  principal in Acme::Group::"group:default/marketing",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"acme-prod.serving.v_orders_daily"
);

@id("global.personal_data_restricted")
forbid (
  principal,
  action == Acme::Action::"query",
  resource is Acme::Column
)
when { resource.personalData != "none" }
unless { principal in Acme::Group::"group:default/privacy" };
"""


def _contract(cid: str, table: str, *, project: str | None, dataset: str, physical_type: str = "table") -> str:
    props = "\n".join(
        f"  - {{property: {key}, value: {value}}}"
        for key, value in (("owner", '"group:default/analytics"'), ("bigqueryProject", project), ("bigqueryDataset", dataset))
        if value
    )
    return (
        f"apiVersion: v3.2.0\nkind: DataContract\nid: dataset:sales/{cid}\ndomain: sales\nname: {cid}\nversion: 1.0.0\n"
        f"status: active\ndescription: {{purpose: Daily orders per channel.}}\ncustomProperties:\n{props}\n"
        f"schema:\n  - name: {table}\n    physicalName: {table}\n    physicalType: {physical_type}\n{COLUMNS}"
    )


def write_estate(root: Path, *, gateway: dict | None = None, contracts=(), shipped_tables=(PROD_VIEW,)) -> Path:
    """A Stringline estate written for `acme-prod`: the serving view `v_orders_daily` (contract, Ossie source and an
    executable metric naming it as `acme-prod.serving.v_orders_daily`), Cedar policies with a Stringline-ID permit,
    a 3-part warehouse-name permit and a personal-data column forbid, and a shipped entry. `contracts` adds
    `(id, table, project or None, dataset)` contracts; `gateway` is merged into gateway.yaml's top level."""
    (root / "contracts" / "sales").mkdir(parents=True)
    (root / "semantic").mkdir()
    (root / "policies").mkdir()
    (root / "stringline.yaml").write_text("org: acme\n", encoding="utf-8")
    (root / "contracts" / "sales" / "v_orders_daily.odcs.yaml").write_text(
        _contract("v_orders_daily", "v_orders_daily", project="acme-prod", dataset="serving", physical_type="view"),
        encoding="utf-8",
    )
    for cid, table, project, dataset in contracts:
        (root / "contracts" / "sales" / f"{cid}.odcs.yaml").write_text(
            _contract(cid, table, project=project, dataset=dataset), encoding="utf-8")
    (root / "semantic" / "sales.ossie.yaml").write_text(
        "name: sales\n"
        "datasets:\n"
        "  - name: v_orders_daily\n"
        "    source: {kind: table, identifier: [acme-prod, serving, v_orders_daily]}\n"
        "metrics:\n"
        "  - name: total_orders\n"
        "    display_name: Total Orders\n"
        "    description: Non-cancelled orders in the period.\n"
        "    expression: {sql: SUM(orders)}\n"
        "    datatype: Integer\n"
        "    nonportable_extensions:\n"
        "      - vendor_name: acme\n"
        "        data:\n"
        "          source_tables: [acme-prod.serving.v_orders_daily]\n"
        "          executable: true\n"
        "          date_field: order_date\n",
        encoding="utf-8",
    )
    (root / "policies" / "sales.cedar").write_text(CEDAR, encoding="utf-8")
    if shipped_tables:
        (root / "shipped.yaml").write_text(yaml.safe_dump({"refdesk_shipped_version": 1, "entries": [{
            "id": "dc_0123456789abcdef", "shipped": "2026-12-01", "change_type": "add_canonical_metric",
            "tables": list(shipped_tables), "metric": "total_orders",
        }]}, sort_keys=False), encoding="utf-8")
    doc = {
        "server": {"name": "Acme sales"},
        "bigquery": {
            "billing_project": "acme-refdesk", "data_project": "acme-prod", "location": "EU",
            "default_dataset": "serving", "allowed_datasets": ["acme-prod.serving"],
            "authorized_view_upstream_datasets": ["acme-prod.curated"],
        },
        "stringline": {"estate_dir": "."},
        "auth": {"default_groups": list(ANALYTICS)},
    }
    for key, value in (gateway or {}).items():
        doc[key] = {**doc[key], **value} if isinstance(value, dict) and isinstance(doc.get(key), dict) else value
    path = root / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def standalone(tmp_path: Path, *, bigquery: dict | None = None, tables=None, policies=None, metrics=None,
               shipped_tables=()) -> Path:
    """A standalone gateway.yaml for `acme-prod.curated.orders` (2 contracted columns), merged with the overrides."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    doc = {
        "server": {"name": "Acme standalone"},
        "bigquery": {
            "billing_project": "acme-refdesk", "data_project": "acme-prod", "location": "EU",
            "default_dataset": "curated", "allowed_datasets": ["acme-prod.curated"], **(bigquery or {}),
        },
        "tables": tables if tables is not None else [{
            "project": "acme-prod", "dataset": "curated", "table": "orders", "description": "Daily orders.",
            "columns": [
                {"name": "order_date", "type": "DATE", "personal_data": "none"},
                {"name": "orders", "type": "INT64", "personal_data": "none"},
            ],
        }],
    }
    if policies is not None:
        doc["policies"] = policies
    if metrics is not None:
        doc["metrics"] = metrics
    if shipped_tables:
        (tmp_path / "shipped.yaml").write_text(yaml.safe_dump({"refdesk_shipped_version": 1, "entries": [{
            "id": "dc_fedcba9876543210", "shipped": "2026-12-01", "change_type": "other", "tables": list(shipped_tables),
        }]}, sort_keys=False), encoding="utf-8")
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


CONFIG_ENV = (
    "REFDESK_BILLING_PROJECT", "REFDESK_DATA_PROJECT", "REFDESK_LOCATION", "REFDESK_DEFAULT_DATASET",
    "REFDESK_ACTOR_HASH_SALT", "REFDESK_ALLOWED_HOSTS", "REFDESK_PROJECT_MAP",
)


@pytest.fixture(autouse=True)
def _no_environment_overrides(monkeypatch):
    for name in CONFIG_ENV:
        monkeypatch.delenv(name, raising=False)


def as_groups(groups, fn, *args, **kwargs):
    token = current_actor_groups.set(groups)
    try:
        return fn(*args, **kwargs)
    finally:
        current_actor_groups.reset(token)


def inspect(path: Path, capsys) -> tuple[dict, str]:
    with pytest.raises(SystemExit) as exc:
        cli.main(["inspect", "--config", str(path)])
    assert exc.value.code == 0  # a cross-project table is a warning, never an error
    captured = capsys.readouterr()
    return json.loads(captured.out), captured.err


def _refs(*names: str) -> list[SimpleNamespace]:
    return [SimpleNamespace(project=p, dataset_id=d, table_id=t) for p, d, t in (n.split(".") for n in names)]


# --- One estate, two environments ---------------------------------------------------------------------------------

def test_one_estate_inspects_queries_runs_metrics_and_verifies_isolation_in_the_mapped_project(
    tmp_path, monkeypatch, capsys,
):
    plain = write_estate(tmp_path / "plain")
    mapped_in_yaml = write_estate(tmp_path / "yaml", gateway={"bigquery": {"project_map": MAP}})

    # Without a map, pointing the gateway at acme-dev keeps the estate's acme-prod tables, and inspect says so.
    monkeypatch.setenv("REFDESK_DATA_PROJECT", "acme-dev")
    unmapped, err = inspect(plain, capsys)
    assert [t["fq_name"] for t in unmapped["tables"]] == [PROD_VIEW]
    assert unmapped["project_map"] == {} and len(unmapped["warnings"]) == 1
    assert PROD_VIEW in unmapped["warnings"][0] and "`acme-dev`" in unmapped["warnings"][0]
    assert "bigquery.project_map" in unmapped["warnings"][0] and "REFDESK_PROJECT_MAP" in unmapped["warnings"][0]
    warning_lines = [line for line in err.splitlines() if line.startswith("Warning:")]
    assert warning_lines == [f"Warning: {unmapped['warnings'][0]}"]

    # Terraform's deployment: REFDESK_DATA_PROJECT and REFDESK_PROJECT_MAP, gateway.yaml untouched.
    monkeypatch.setenv("REFDESK_PROJECT_MAP", json.dumps(MAP))
    mapped, err = inspect(plain, capsys)
    assert [t["fq_name"] for t in mapped["tables"]] == [DEV_VIEW]
    assert mapped["data_project"] == "acme-dev" and mapped["allowed_datasets"] == ["acme-dev.serving"]
    assert mapped["project_map"] == MAP and mapped["warnings"] == []
    assert not [line for line in err.splitlines() if line.startswith("Warning:")]
    env_cfg = load_gateway_config(plain)
    monkeypatch.delenv("REFDESK_PROJECT_MAP")
    monkeypatch.delenv("REFDESK_DATA_PROJECT")
    yaml_cfg = load_gateway_config(mapped_in_yaml)
    assert dataclasses.replace(yaml_cfg, stringline_root="") == dataclasses.replace(env_cfg, stringline_root="")
    cfg = env_cfg
    assert cfg.authorized_view_upstream_datasets == (("acme-dev", "curated"),)
    assert [(r.rule_id, r.resource_id) for r in cfg.policies][:2] == [
        ("sales.analytics_read", "dataset:sales/v_orders_daily"), ("sales.marketing_read_by_name", DEV_VIEW),
    ]
    (metric,) = cfg.metrics
    assert metric.source_tables == (DEV_VIEW,)
    (entry,) = cfg.shipped
    assert entry.tables == (DEV_VIEW,)
    engine = PolicyEngine(cfg)
    visible = {t.fq_name.lower() for t in engine.visible_tables(ANALYTICS)}
    assert entry_visible(cfg, entry, ANALYTICS, visible, engine, lambda m: True)

    # run_query: dry run and job against acme-dev; the estate's own acme-prod name is outside the boundary.
    bq = FakeBQClient(rows=[{"order_date": "2026-11-01", "orders": 3}], referenced_tables=_refs(DEV_VIEW, DEV_BASE))
    rt = GatewayRuntime(cfg, bq_client=bq)
    for groups in (ANALYTICS, MARKETING):  # the Stringline-ID permit and the 3-part permit both follow the view
        result = as_groups(groups, rt.run_query, "SELECT order_date, orders FROM serving.v_orders_daily")
        assert result["rows"] == [{"order_date": "2026-11-01", "orders": 3}]
    assert bq.executed_sql and all("`acme-dev`" in sql and "acme-prod" not in sql for _, sql in bq.executed_sql)
    assert {is_dry for is_dry, _ in bq.executed_sql} == {True, False}
    assert {c.default_dataset.project for c in bq.job_configs} == {"acme-dev"}
    sent = len(bq.executed_sql)
    with pytest.raises(ToolError, match="outside the approved datasets"):
        as_groups(ANALYTICS, rt.run_query, f"SELECT order_date FROM `{PROD_VIEW}`")
    assert len(bq.executed_sql) == sent  # refused before any BigQuery call

    # run_metric compiles against acme-dev.
    bq = FakeBQClient(rows=[{"metric_value": 42, "_refdesk_matched_rows": 1}], referenced_tables=_refs(DEV_VIEW, DEV_BASE))
    result = as_groups(ANALYTICS, GatewayRuntime(cfg, bq_client=bq).run_metric, "total_orders", *NOV)
    assert result["value"] == 42
    assert all("FROM `acme-dev`.`serving`.`v_orders_daily`" in sql for _, sql in bq.executed_sql)

    # verify-isolation probes the mapped view and the acme-dev base table behind it.
    wh = IsolationWarehouse({DEV_VIEW: [DEV_VIEW, DEV_BASE]})
    code, report = vi.summarize(vi.verify_isolation(wh, cfg), vi.phase3_groups(cfg))
    assert code == 0, report
    assert {(c["kind"], c["table"], c["status"]) for c in report["checks"]} == {
        ("view", DEV_VIEW, "PASS"), ("direct", DEV_BASE, "PASS"), ("gateway", DEV_BASE, "PASS"),
    }
    assert {table for _, _, table in wh.queries} == {DEV_VIEW, DEV_BASE}


def test_the_unmapped_estate_never_reaches_the_mapped_project(tmp_path):
    """The map is what moves the estate: without it the same gateway refuses acme-dev and serves acme-prod."""
    cfg = load_gateway_config(write_estate(tmp_path))
    bq = FakeBQClient(rows=[{"orders": 1}], referenced_tables=_refs(PROD_VIEW))
    with pytest.raises(ToolError, match="outside the approved datasets"):
        as_groups(ANALYTICS, GatewayRuntime(cfg, bq_client=bq).run_query, f"SELECT orders FROM `{DEV_VIEW}`")
    assert bq.executed_sql == []


# --- Map syntax and shape -------------------------------------------------------------------------------------------

def _load_map(tmp_path: Path, project_map, monkeypatch=None, env: str | None = None) -> GatewayConfig:
    bigquery = {} if project_map is ... else {"project_map": project_map}
    if env is not None:
        monkeypatch.setenv("REFDESK_PROJECT_MAP", env)
    return load_gateway_config(standalone(tmp_path, bigquery=bigquery))


@pytest.mark.parametrize("project_map", [
    {"acme-prod": "acme-dev", "acme-other": "acme-dev"},
    {"acme-prod": "acme-dev", "acme-other": "ACME-DEV"},
    {"acme-prod": "acme-dev", "ACME-PROD": "acme-test"},
    {"acme-prod": "acme-dev", "acme-dev": "acme-test"},
    {"acme-prod": "acme-dev", "acme-dev": "acme-prod"},
    {"acme-prod": "acme-prod", "acme-other": "acme-prod"},
    {"acme-prod": "ACME-PROD", "acme-other": "acme-prod"},
])
def test_shared_targets_case_duplicates_chains_and_swaps_fail_closed(tmp_path, monkeypatch, project_map):
    with pytest.raises(ValueError, match="bigquery.project_map"):
        _load_map(tmp_path / "yaml", project_map)
    with pytest.raises(ValueError, match="REFDESK_PROJECT_MAP"):
        _load_map(tmp_path / "env", ..., monkeypatch, json.dumps(project_map))
    with pytest.raises(ValueError, match="project_map"):
        GatewayConfig("s", "acme-refdesk", "acme-dev", "EU", "curated", project_map=project_map)


@pytest.mark.parametrize("env", [
    '{"acme-prod": "acme-dev", "acme-prod": "acme-test"}',
    '{"acme-prod": "acme-dev", "ACME-PROD": "acme-dev"}',
])
def test_a_key_given_twice_in_the_environment_fails_before_json_keeps_the_last(tmp_path, monkeypatch, env):
    with pytest.raises(ValueError, match="REFDESK_PROJECT_MAP lists project .* twice"):
        _load_map(tmp_path, ..., monkeypatch, env)


def test_an_identity_entry_is_a_no_op(tmp_path):
    base = load_gateway_config(standalone(tmp_path / "base"))
    cfg = _load_map(tmp_path / "identity", {"acme-prod": "acme-prod"})
    assert cfg.project_map == {"acme-prod": "acme-prod"}
    assert dataclasses.replace(cfg, project_map={}) == base


def test_an_identity_entry_in_another_letter_case_rewrites_no_spelling(tmp_path):
    bigquery = {"allowed_datasets": ["acme-prod.curated"], "authorized_view_upstream_datasets": ["acme-prod.staging"]}
    base = load_gateway_config(standalone(tmp_path / "base", bigquery=bigquery, policies=POLICIES))
    cfg = load_gateway_config(standalone(
        tmp_path / "identity", bigquery={**bigquery, "project_map": {"acme-prod": "ACME-PROD"}}, policies=POLICIES))
    assert cfg.project_map == {"acme-prod": "ACME-PROD"}
    assert cfg.data_project == "acme-prod"
    assert (cfg.allowed_datasets, cfg.authorized_view_upstream_datasets) == (
        (("acme-prod", "curated"),), (("acme-prod", "staging"),))
    assert [t.fq_name for t in cfg.tables] == ["acme-prod.curated.orders"]
    assert dataclasses.replace(cfg, project_map={}) == base


DUPLICATE_KEY_GATEWAY = """\
bigquery:
  billing_project: acme-refdesk
  data_project: acme-prod
  default_dataset: curated
  allowed_datasets: [acme-prod.curated]
  project_map:
    acme-prod: acme-dev
    acme-prod: acme-test
tables:
  - project: acme-prod
    dataset: curated
    table: orders
    columns: [{name: orders, type: INT64, personal_data: none}]
"""


@pytest.mark.parametrize("env", [None, "{}", '{"acme-prod": "acme-dev"}'])
def test_a_source_given_twice_in_gateway_yaml_fails_even_under_an_environment_map(tmp_path, monkeypatch, env):
    """PyYAML would keep the last of two keys; the loader refuses the second before any map is built, whatever
    REFDESK_PROJECT_MAP says."""
    if env is not None:
        monkeypatch.setenv("REFDESK_PROJECT_MAP", env)
    path = tmp_path / "gateway.yaml"
    path.write_text(DUPLICATE_KEY_GATEWAY, encoding="utf-8")
    with pytest.raises(ValueError, match=r"gateway\.yaml line 8: bigquery\.project_map gives key 'acme-prod' twice"):
        load_gateway_config(path)
    path.write_text(DUPLICATE_KEY_GATEWAY.replace("    acme-prod: acme-test\n", ""), encoding="utf-8")
    assert load_gateway_config(path).tables[0].fq_name == ("acme-prod" if env == "{}" else "acme-dev") + ".curated.orders"


@pytest.mark.parametrize("replace, message", [
    # Quoting does not make a second key.
    (("    acme-prod: acme-test\n", '    "acme-prod": acme-test\n'), r"line 8: bigquery\.project_map gives key 'acme-prod'"),
    # A key merged in with `<<` and given again.
    (("  project_map:\n    acme-prod: acme-dev\n    acme-prod: acme-test\n",
      "  base_map: &base {acme-prod: acme-dev}\n  project_map:\n    <<: *base\n    acme-prod: acme-test\n"),
     r"bigquery\.project_map gives key 'acme-prod'"),
    # A second `project_map:` under `bigquery`.
    (("    acme-prod: acme-test\n", "  project_map: {acme-prod: acme-test}\n"),
     r"line 8: bigquery gives key 'project_map' twice"),
    # A second top-level `bigquery:`.
    (("    acme-prod: acme-test\n", "bigquery: {billing_project: acme-refdesk, default_dataset: curated}\n"),
     r"line 8: the top level gives key 'bigquery' twice"),
])
def test_every_route_to_a_second_project_map_entry_fails_the_load(tmp_path, monkeypatch, replace, message):
    monkeypatch.setenv("REFDESK_PROJECT_MAP", "{}")
    path = tmp_path / "gateway.yaml"
    path.write_text(DUPLICATE_KEY_GATEWAY.replace(*replace), encoding="utf-8")
    # The merge case also adds `base_map`, not a gateway.yaml key: the duplicate must fail before the unknown key.
    with pytest.raises(ValueError, match=message):
        load_gateway_config(path)


def test_a_repeated_key_outside_the_project_map_still_keeps_the_last(tmp_path):
    path = tmp_path / "gateway.yaml"
    path.write_text(
        DUPLICATE_KEY_GATEWAY.replace("    acme-prod: acme-test\n", "")
        + "server: {name: First}\nserver: {name: Second}\n",
        encoding="utf-8",
    )
    assert load_gateway_config(path).server_name == "Second"


def test_yaml_anchors_aliases_and_merge_keys_still_load(tmp_path):
    path = tmp_path / "gateway.yaml"
    path.write_text(
        "bigquery:\n"
        "  billing_project: acme-refdesk\n"
        "  data_project: acme-prod\n"
        "  default_dataset: curated\n"
        "  allowed_datasets: [acme-prod.curated]\n"
        "tables:\n"
        "  - &orders {project: acme-prod, dataset: curated, table: orders,\n"
        "             columns: [&count {name: orders, type: INT64, personal_data: none}]}\n"
        "  - <<: *orders\n"
        "    table: orders_by_day\n"
        "    columns: [*count]\n",
        encoding="utf-8",
    )
    cfg = load_gateway_config(path)
    assert [(t.fq_name, [c.name for c in t.columns]) for t in cfg.tables] == [
        ("acme-prod.curated.orders", ["orders"]), ("acme-prod.curated.orders_by_day", ["orders"])]


@pytest.mark.parametrize("bad", [
    "acme prod", " acme-prod", "acme-prod\n", "acme.prod", "acme`prod", "acme'prod", 'acme"prod', "example.com:acme",
    "acme:prod", "acme/prod", "", "-acme", "acmé-prod", "a" * 129, 123, True, None, ["acme-dev"],
])
def test_a_value_that_is_not_a_project_id_fails_the_load(tmp_path, monkeypatch, bad):
    with pytest.raises(ValueError, match="bigquery.project_map"):
        _load_map(tmp_path / "value", {"acme-prod": bad})
    if isinstance(bad, (str, int)) and not isinstance(bad, bool):
        with pytest.raises(ValueError, match="bigquery.project_map"):
            _load_map(tmp_path / "key", {bad: "acme-dev"})
    with pytest.raises(ValueError, match="REFDESK_PROJECT_MAP"):
        _load_map(tmp_path / "env", ..., monkeypatch, json.dumps({"acme-prod": bad}))


@pytest.mark.parametrize("value", [None, [], "acme-prod: acme-dev", ["acme-prod", "acme-dev"]])
def test_a_null_or_non_mapping_project_map_fails_the_load(tmp_path, value):
    with pytest.raises(ValueError, match="`bigquery.project_map` must be a mapping"):
        _load_map(tmp_path, value)


@pytest.mark.parametrize("env", ["", "   ", "[]", '"acme-dev"', "null", "{", '{"acme-prod": {"x": "y"}}'])
def test_a_blank_or_non_object_environment_map_fails_closed(tmp_path, monkeypatch, env):
    with pytest.raises(ValueError, match="REFDESK_PROJECT_MAP"):
        _load_map(tmp_path, ..., monkeypatch, env)


def test_an_empty_environment_map_overrides_gateway_yaml_but_never_hides_a_broken_one(tmp_path, monkeypatch):
    cfg = _load_map(tmp_path / "ok", MAP, monkeypatch, "{}")
    assert cfg.project_map == {} and cfg.data_project == "acme-prod"
    assert [t.fq_name for t in cfg.tables] == ["acme-prod.curated.orders"]
    with pytest.raises(ValueError, match="bigquery.project_map"):
        _load_map(tmp_path / "broken", {"acme-prod": "acme dev"}, monkeypatch, "{}")
    with pytest.raises(ValueError, match="bigquery.project_map"):
        _load_map(tmp_path / "null", None, monkeypatch, json.dumps(MAP))


# --- Collisions and widening ---------------------------------------------------------------------------------------

def test_two_contracts_that_map_to_one_table_fail_the_load(tmp_path):
    path = write_estate(tmp_path, gateway={"bigquery": {"project_map": MAP}}, contracts=[
        ("orders_prod", "orders", "acme-prod", "curated"), ("orders_dev", "orders", "acme-dev", "curated"),
    ])
    with pytest.raises(ValueError, match=r"acme-dev\.curated\.orders.*names project `acme-dev`"):
        load_gateway_config(path)
    tables = [
        {"project": project, "dataset": "curated", "table": "orders", "columns": [{"name": "orders", "type": "INT64", "personal_data": "none"}]}
        for project in ("acme-prod", "acme-dev")
    ]
    with pytest.raises(ValueError, match="names project `acme-dev`"):
        load_gateway_config(standalone(tmp_path / "standalone", bigquery={"project_map": MAP}, tables=tables))


def test_a_mapped_dataset_never_widens_into_an_unmapped_table_of_the_target_project(tmp_path):
    secret = {"project": "acme-dev", "dataset": "curated", "table": "secret",
              "columns": [{"name": "token", "type": "STRING", "personal_data": "none"}]}
    unmapped = load_gateway_config(standalone(tmp_path / "unmapped", tables=[secret]))
    assert not PolicyEngine(unmapped).can_access_table(ANALYTICS, unmapped.tables[0]).allowed
    with pytest.raises(ValueError, match=r"acme-dev\.curated\.secret.*names project `acme-dev`.*maps `acme-prod`"):
        load_gateway_config(standalone(tmp_path / "mapped", bigquery={"project_map": MAP}, tables=[secret]))


@pytest.mark.parametrize("setting", ["allowed_datasets", "authorized_view_upstream_datasets"])
def test_two_datasets_that_map_to_one_fail_the_load(tmp_path, setting):
    bigquery = {"project_map": MAP, setting: ["acme-prod.curated", "acme-dev.curated"]}
    if setting == "authorized_view_upstream_datasets":
        bigquery["allowed_datasets"] = ["acme-prod.serving", "acme-prod.curated"]
    with pytest.raises(ValueError, match=rf"`bigquery.{setting}`: `acme-prod.curated` and `acme-dev.curated` both map"):
        load_gateway_config(standalone(tmp_path, bigquery=bigquery))
    ok = load_gateway_config(standalone(tmp_path / "ok", bigquery={**bigquery, setting: ["acme-prod.curated", "ACME-PROD.curated"]}))
    assert getattr(ok, setting) == (("acme-dev", "curated"),)


@pytest.mark.parametrize("allowed, upstream", [
    (["acme-prod.curated", "acme-prod.staging"], ["acme-dev.staging"]),
    (["acme-prod.curated", "acme-dev.staging"], ["acme-prod.staging"]),
])
def test_a_direct_and_an_upstream_dataset_that_map_to_one_fail_the_load(tmp_path, allowed, upstream):
    """Checked separately, each list is fine, but the upstream-only dataset would merge into a directly allowed one."""
    bigquery = {"project_map": MAP, "allowed_datasets": allowed, "authorized_view_upstream_datasets": upstream}
    with pytest.raises(ValueError, match=(
        r"`bigquery.allowed_datasets` and `bigquery.authorized_view_upstream_datasets`: "
        r"`acme-(prod|dev)\.staging` and `acme-(prod|dev)\.staging` both map to `acme-dev\.staging`"
    )):
        load_gateway_config(standalone(tmp_path, bigquery=bigquery))


def test_one_source_dataset_may_sit_in_both_dataset_lists(tmp_path):
    cfg = load_gateway_config(standalone(tmp_path, bigquery={
        "project_map": MAP, "allowed_datasets": ["acme-prod.curated", "acme-prod.staging"],
        "authorized_view_upstream_datasets": ["ACME-PROD.staging", "acme-prod.raw"],
    }))
    assert cfg.allowed_datasets == (("acme-dev", "curated"), ("acme-dev", "staging"))
    assert cfg.authorized_view_upstream_datasets == (("acme-dev", "staging"), ("acme-dev", "raw"))


# --- Policies, metrics and shipped entries follow their tables ----------------------------------------------------

POLICIES = [
    {"id": "yaml.analytics_orders", "effect": "permit", "resource_id": "acme-prod.curated.orders", "groups": list(ANALYTICS)},
    {"id": "yaml.marketing_everything", "effect": "permit", "groups": list(MARKETING)},
    {"id": "yaml.marketing_never_orders", "effect": "forbid", "resource_id": "acme-prod.curated.orders",
     "groups": list(MARKETING)},
]


def test_three_part_permits_and_forbids_stay_bound_to_the_mapped_table(tmp_path):
    cfg = load_gateway_config(standalone(tmp_path, bigquery={"project_map": MAP}, policies=POLICIES))
    (orders,) = cfg.tables
    assert orders.fq_name == "acme-dev.curated.orders"
    assert [r.resource_id for r in cfg.policies] == ["acme-dev.curated.orders", None, "acme-dev.curated.orders"]
    engine = PolicyEngine(cfg)
    assert engine.can_access_table(ANALYTICS, orders).rule_id == "yaml.analytics_orders"
    denied = engine.can_access_table(MARKETING, orders)
    assert (denied.allowed, denied.rule_id) == (False, "yaml.marketing_never_orders")


def test_an_unmapped_three_part_policy_naming_the_target_project_fails_the_load(tmp_path):
    policies = [*POLICIES, {"id": "yaml.dev_forbid", "effect": "forbid", "resource_id": "acme-dev.curated.orders"}]
    with pytest.raises(ValueError, match="Policy `yaml.dev_forbid` resource `acme-dev.curated.orders` names project"):
        load_gateway_config(standalone(tmp_path, bigquery={"project_map": MAP}, policies=policies))


# A table whose 3-part `id` is an alias, not its physical name: rules may name it by that alias.
ALIASED_ORDERS = {
    "id": "acme-prod.curated.orders_v1", "project": "acme-prod", "dataset": "curated", "table": "orders",
    "description": "Daily orders.",
    "columns": [
        {"name": "order_date", "type": "DATE", "personal_data": "none"},
        {"name": "email", "type": "STRING", "personal_data": "direct"},
    ],
}
ALIAS_PERMIT = {"id": "yaml.orders_read", "effect": "permit", "resource_id": "acme-prod.curated.orders",
                "groups": [*ANALYTICS, *MARKETING]}


def _aliased(tmp_path: Path, project_map, policies, alias: str = ALIASED_ORDERS["id"]) -> tuple[TableSpec, PolicyEngine, str]:
    """The table aliased `alias`, its policy engine, and the project it should land in."""
    bigquery = {"project_map": project_map} if project_map else {}
    table = {**ALIASED_ORDERS, "id": alias}
    cfg = load_gateway_config(standalone(tmp_path, bigquery=bigquery, tables=[table], policies=policies))
    (orders,) = cfg.tables
    return orders, PolicyEngine(cfg), project_map["acme-prod"] if project_map else "acme-prod"


@pytest.mark.parametrize("project_map", [None, MAP])
def test_a_dataset_forbid_on_a_three_part_id_alias_stays_enforced(tmp_path, project_map):
    forbid = {"id": "yaml.marketing_never_v1", "effect": "forbid", "resource_id": "acme-prod.curated.orders_v1",
              "groups": list(MARKETING)}
    orders, engine, project = _aliased(tmp_path, project_map, [ALIAS_PERMIT, forbid])
    assert engine.can_access_table(ANALYTICS, orders).rule_id == "yaml.orders_read"
    denied = engine.can_access_table(MARKETING, orders)
    assert (denied.allowed, denied.rule_id) == (False, "yaml.marketing_never_v1")
    assert (orders.fq_name, orders.dataset_id) == (f"{project}.curated.orders", f"{project}.curated.orders_v1")


@pytest.mark.parametrize("project_map", [None, MAP])
def test_a_column_forbid_on_a_three_part_id_alias_stays_enforced(tmp_path, project_map):
    forbid = {"id": "yaml.no_email_v1", "effect": "forbid", "resource_kind": "column",
              "resource_id": "acme-prod.curated.orders_v1", "columns": ["email"]}
    orders, engine, project = _aliased(tmp_path, project_map, [ALIAS_PERMIT, forbid])
    assert [(c.name, d.rule_id) for c, d in engine.restricted_columns(ANALYTICS, orders)] == [
        ("email", "yaml.no_email_v1")]
    assert (orders.fq_name, orders.dataset_id) == (f"{project}.curated.orders", f"{project}.curated.orders_v1")


@pytest.mark.parametrize("project_map", [None, MAP])
@pytest.mark.parametrize("alias", ["`acme-prod.curated.orders_v1`", "acme-prod..orders_v1", "acme-prod.curated."])
def test_a_forbid_spelled_like_an_odd_alias_keeps_its_decision_under_the_map(tmp_path, project_map, alias):
    """The policy engine compares an alias and a rule as written, so the map must read both alike: wrapped in
    backticks, or with an empty part, they matched before mapping and must match after it."""
    forbids = [
        {"id": "yaml.marketing_never", "effect": "forbid", "resource_id": alias, "groups": list(MARKETING)},
        {"id": "yaml.no_email", "effect": "forbid", "resource_kind": "column", "resource_id": alias,
         "columns": ["email"]},
    ]
    orders, engine, _ = _aliased(tmp_path, project_map, [ALIAS_PERMIT, *forbids], alias=alias)
    denied = engine.can_access_table(MARKETING, orders)
    assert (denied.allowed, denied.rule_id) == (False, "yaml.marketing_never")
    assert engine.can_access_table(ANALYTICS, orders).rule_id == "yaml.orders_read"
    assert [(c.name, d.rule_id) for c, d in engine.restricted_columns(ANALYTICS, orders)] == [
        ("email", "yaml.no_email")]


def _alias_permit_decision(tmp_path: Path, project_map, alias: str, resource_id: str):
    permit = {"id": "yaml.alias_read", "effect": "permit", "resource_id": resource_id, "groups": list(ANALYTICS)}
    orders, engine, _ = _aliased(tmp_path, project_map, [permit], alias=alias)
    decision = engine.can_access_table(ANALYTICS, orders)
    return decision.allowed, decision.rule_id


@pytest.mark.parametrize("project_map, alias", [
    # A source project spelled in capitals in the alias: GCP project IDs are lowercase, so the permit names it.
    (None, "ACME-PROD.curated.orders_v1"),
    (MAP, "ACME-PROD.curated.orders_v1"),
    # A target project spelled in capitals: the alias and the rule both move to it and still match.
    (None, "acme-prod.curated.orders_v1"),
    ({"acme-prod": "ACME-DEV"}, "acme-prod.curated.orders_v1"),
])
def test_an_alias_permit_matches_the_project_in_any_letter_case_mapped_or_not(tmp_path, project_map, alias):
    assert _alias_permit_decision(tmp_path, project_map, alias, "acme-prod.curated.orders_v1") == (
        True, "yaml.alias_read")


@pytest.mark.parametrize("project_map", [None, MAP, {"acme-prod": "ACME-DEV"}])
def test_an_alias_permit_still_needs_the_exact_dataset_and_table_spelling(tmp_path, project_map):
    assert _alias_permit_decision(tmp_path, project_map, "acme-prod.curated.orders_v1", "acme-prod.curated.Orders_V1") == (
        False, "policy.default_deny")


def test_a_three_part_id_alias_naming_the_target_project_fails_the_load(tmp_path):
    """Unmapped, the alias matches no rule. Mapped, the `permit` on `acme-prod.curated.orders` would become
    `acme-dev.curated.orders` and grant the unrelated table that only carries that name as its alias."""
    vault = {"id": "acme-dev.curated.orders", "project": "acme-shared", "dataset": "vault", "table": "secret",
             "columns": [{"name": "token", "type": "STRING", "personal_data": "none"}]}
    tables = [{**ALIASED_ORDERS, "id": "curated.orders"}, vault]
    bigquery = {"allowed_datasets": ["acme-prod.curated", "acme-shared.vault"]}
    permit = {**ALIAS_PERMIT, "groups": list(ANALYTICS)}
    unmapped = load_gateway_config(standalone(tmp_path / "unmapped", bigquery=bigquery, tables=tables, policies=[permit]))
    secret = next(t for t in unmapped.tables if t.table == "secret")
    assert not PolicyEngine(unmapped).can_access_table(ANALYTICS, secret).allowed
    with pytest.raises(ValueError, match=(
        r"Table `acme-shared\.vault\.secret` id `acme-dev\.curated\.orders` names project `acme-dev`, "
        r"which `project_map` maps `acme-prod` to"
    )):
        load_gateway_config(standalone(
            tmp_path / "mapped", bigquery={**bigquery, "project_map": MAP}, tables=tables, policies=[permit]))


METRIC = {"name": "orders_total", "sql": "SUM(orders)", "executable": True, "date_field": "order_date"}


def test_three_part_metric_sources_and_shipped_tables_follow_the_map(tmp_path):
    cfg = load_gateway_config(standalone(
        tmp_path, bigquery={"project_map": MAP}, metrics=[{**METRIC, "source_tables": ["acme-prod.curated.orders"]}],
        shipped_tables=["acme-prod.curated.orders", "curated.orders"],
    ))
    assert cfg.metrics[0].source_tables == ("acme-dev.curated.orders",)
    assert cfg.shipped[0].tables == ("acme-dev.curated.orders", "curated.orders")
    from refdesk.query_guard import check_executable_metrics

    assert check_executable_metrics(cfg)["metric:orders_total"].table.fq_name == "acme-dev.curated.orders"


@pytest.mark.parametrize("where", ["metric", "shipped"])
def test_an_unmapped_three_part_reference_naming_the_target_project_fails_the_load(tmp_path, where):
    kwargs = (
        {"metrics": [{**METRIC, "executable": False, "source_tables": ["`acme-dev.curated.orders`"]}]}
        if where == "metric" else {"shipped_tables": ["acme-dev.curated.orders"]}
    )
    with pytest.raises(ValueError, match="`acme-dev.curated.orders` names project `acme-dev`"):
        load_gateway_config(standalone(tmp_path, bigquery={"project_map": MAP}, **kwargs))


def test_notify_shipped_and_spec_check_read_three_part_entries_through_the_map(tmp_path):
    """The siblings that read shipped.yaml themselves name the mapped tables too, as the What's New notice does."""
    repo, key = tmp_path / "repo", spec_mod.cluster_key("column:curated_mart.web_sessions_daily.checkout_completes")
    shutil.copytree(ACME, repo / "estate", ignore=shutil.ignore_patterns("shipped.yaml"))
    estate = Estate(repo=repo, estate=repo / "estate", base="")
    doc = yaml.safe_load(estate.gateway.read_text(encoding="utf-8"))
    doc["bigquery"]["project_map"] = {"acme-analytics": "acme-dev"}
    estate.gateway.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    _git(repo, "init", "-q", "-b", "main")
    estate.base = estate.commit("base")
    estate.edit(CONTRACT, lambda text: text + NEW_COLUMN)
    add_entry(estate.estate / "shipped.yaml", entry_id=key, change_type="expose_existing_column",
              tables=["acme-analytics.curated_mart.web_sessions_daily"], column="checkout_completes")
    head = estate.commit("ship checkout_completes")

    result = notify.notify_shipped(estate.gateway, base=estate.base, head=head, dry_run=True)
    assert result["visible_to_default_groups"] == 1
    assert result["messages"] == [
        "Shipped: Column checkout_completes is now available on acme-dev.curated_mart.web_sessions_daily."
    ]
    spec = {"cluster_key": key, "change_type": "expose_existing_column", "feedback_ids": [], "target": {
        "table": "curated_mart.web_sessions_daily", "column": "checkout_completes", "metric": "", "related_tables": [],
    }}
    (tmp_path / "base").mkdir()
    assert spec_mod._shipped_diff(spec, tmp_path / "base", estate.estate, estate.config()) == []


# --- Estates spanning projects, and the deployment patterns ---------------------------------------------------------

def test_only_the_mapped_project_moves_and_inspect_warns_about_the_rest(tmp_path, monkeypatch, capsys):
    path = write_estate(tmp_path, gateway={"bigquery": {
        "project_map": MAP, "allowed_datasets": ["acme-prod.serving", "acme-shared.reference"],
    }}, contracts=[("countries", "countries", "acme-shared", "reference")])
    cfg = load_gateway_config(path)
    assert sorted(t.fq_name for t in cfg.tables) == ["acme-dev.serving.v_orders_daily", "acme-shared.reference.countries"]
    assert cfg.allowed_datasets == (("acme-dev", "serving"), ("acme-shared", "reference"))
    payload, err = inspect(path, capsys)
    assert len(payload["warnings"]) == 1 and "`acme-shared.reference.countries`" in payload["warnings"][0]
    assert "acme-dev.serving" not in err and err.count("Warning: ") == 1


def test_a_dev_gateway_yaml_over_the_prod_estate(tmp_path):
    """gateway.dev.yaml: the dev data project and dataset named outright, the estate's own tables mapped into it."""
    cfg = load_gateway_config(write_estate(tmp_path, gateway={"bigquery": {
        "data_project": "acme-dev", "allowed_datasets": ["acme-dev.serving"],
        "authorized_view_upstream_datasets": ["acme-dev.curated"], "project_map": MAP,
    }}))
    assert cfg.data_project == "acme-dev" and cfg.allowed_datasets == (("acme-dev", "serving"),)
    assert [t.fq_name for t in cfg.tables] == [DEV_VIEW]
    assert PolicyEngine(cfg).can_access_table(MARKETING, cfg.tables[0]).rule_id == "sales.marketing_read_by_name"


def test_an_unqualified_overlay_follows_its_contract_when_terraform_sets_the_data_project(tmp_path, monkeypatch):
    overlay = {"dataset": "serving", "table": "v_orders_daily", "physical_type": "view", "description": "Overlay.",
               "columns": [{"name": "order_date", "type": "DATE", "personal_data": "none"},
                           {"name": "orders", "type": "INT64", "personal_data": "none"}]}
    path = write_estate(tmp_path, gateway={"tables": [overlay]},
                        contracts=[("returns_daily", "returns_daily", None, "serving")])
    monkeypatch.setenv("REFDESK_DATA_PROJECT", "acme-dev")
    monkeypatch.setenv("REFDESK_PROJECT_MAP", json.dumps(MAP))
    cfg = load_gateway_config(path)
    served = cfg.physical_tables()
    assert sorted(served) == ["acme-dev.serving.returns_daily", "acme-dev.serving.v_orders_daily"]
    assert served["acme-dev.serving.v_orders_daily"].description == "Overlay."  # one table, the overlay wins
    # Without the map, the same environment names acme-dev outright: the overlay is a second, acme-dev table.
    monkeypatch.delenv("REFDESK_PROJECT_MAP")
    assert sorted(load_gateway_config(path).physical_tables()) == [
        "acme-dev.serving.returns_daily", "acme-dev.serving.v_orders_daily", "acme-prod.serving.v_orders_daily",
    ]
    # Pointed at a target the file's data_project does not map to, unqualified declarations stay ambiguous.
    monkeypatch.setenv("REFDESK_PROJECT_MAP", json.dumps({"acme-prod": "acme-dev", "acme-qa": "acme-test"}))
    monkeypatch.setenv("REFDESK_DATA_PROJECT", "acme-test")
    with pytest.raises(ValueError, match="names project `acme-test`"):
        load_gateway_config(path)


# --- Config plumbing -----------------------------------------------------------------------------------------------

def test_project_map_is_trailing_digested_and_reviewed_by_spec_check(tmp_path, monkeypatch):
    names = [f.name for f in dataclasses.fields(GatewayConfig)]
    assert names[-7:] == [
        "project_map", "allow_invalid_metrics", "gaps", "questions_config", "questions", "covers", "source_status",
    ]
    assert "project_map" in config_mod._DIGEST_FIELDS
    base = load_gateway_config(standalone(tmp_path / "base"))
    old = [getattr(base, name) for name in names[:names.index("allow_static_keys_with_oauth")]]  # a 0.2.0 call
    assert GatewayConfig(*old).project_map == {}
    assert dataclasses.replace(base, project_map=MAP).config_digest != base.config_digest
    assert dataclasses.replace(base, project_map={}).config_digest == base.config_digest

    head_path = standalone(tmp_path / "head", bigquery={"project_map": MAP})
    head = load_gateway_config(head_path)
    assert "project_map" in spec_mod._CONFIG_FIELDS
    assert "changed:project_map" in spec_mod._semantic_diff({}, base, head, None)
    # spec-check compares the committed files (`env={}`): an environment map would rewrite base and head alike.
    monkeypatch.setenv("REFDESK_PROJECT_MAP", json.dumps({"acme-prod": "acme-test"}))
    assert load_gateway_config(head_path, env={}).project_map == MAP
    assert load_gateway_config(head_path).project_map == {"acme-prod": "acme-test"}  # the default reads os.environ
    assert os.environ["REFDESK_PROJECT_MAP"] == '{"acme-prod": "acme-test"}'


def test_inspect_lists_the_map_and_no_warnings_for_a_single_project_estate(tmp_path, capsys):
    payload, err = inspect(write_estate(tmp_path), capsys)
    assert payload["project_map"] == {} and payload["warnings"] == []
    assert not [line for line in err.splitlines() if line.startswith("Warning:")]
