"""v0.3.2 R1: a contracted column without an explicit `personalData` label is served to no one.

An omitted, null, empty or blank label is refused in both loaders (standalone `personal_data`, ODCS `personalData`),
in both profiles (`strict_flat_schema` off and on), for every caller: a group exempt from the personal-data `forbid`
(which reads `direct` and `indirect` columns) is still refused, and no `unless` exception can serve it. Every surface
follows: run_query, run_metric (an executable metric over one fails the load), describe_table, the MCP skill,
`export-skill`, triage acceptance SQL and spec-check. An explicit `none` keeps working.

Every module is imported whole and every new name is looked up inside the test, so each test fails on its own on a
gateway without this feature.
"""
from __future__ import annotations

import copy
import dataclasses
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient
from test_mcp_scoping import Wire
from test_mcp_skills import LEGACY, _files
from test_policy_tags_strict import SchemaFake
from test_spec import CONTRACT, NEW_COLUMN, PROBE, _column_cluster, _ship, estate  # noqa: F401  (estate: fixture)

from refdesk import cli
from refdesk import config as config_mod
from refdesk import spec as S
from refdesk import stringline_loader
from refdesk.auth import current_actor_groups
from refdesk.config import ColumnSpec, MetricSpec, load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.server import GatewayRuntime, build_asgi_app
from refdesk.triage import _readable_columns

ROOT = Path(__file__).resolve().parents[1]
STANDALONE = yaml.safe_load((ROOT / "examples" / "standalone" / "gateway.yaml").read_text(encoding="utf-8"))
ACME_DIR = ROOT / "examples" / "acme-commerce"
ANALYTICS = ("group:default/analytics",)
PRIVACY = ("group:default/analytics", "group:default/privacy")  # exempt from both estates' personal-data forbid
UNLABELLED = ("omitted", "null", "empty", "blank")
STANDALONE_LABELS = {"null": None, "empty": "", "blank": "   "}
ODCS_LABELS = {"null": "null", "empty": '""', "blank": '"   "'}
STANDALONE_ORDERS = "acme-dwh.curated.orders_daily"
ACME_ORDERS = "acme-analytics.curated_mart.orders_daily"
STANDALONE_WINDOW = "order_date >= DATE '2026-11-01' AND order_date <= DATE '2026-11-30'"
ACME_WINDOW = "order_date BETWEEN DATE '2026-11-01' AND DATE '2026-11-30'"
RULE = "policy.unlabelled_personal_data"
DESCRIPTION = "Orders keyed by promo_code for campaign reporting."


def _standalone(tmp_path: Path, label: str, *, strict: bool) -> Path:
    """examples/standalone plus `promo_code` (labelled `label`), a `direct` column and a metric reading promo_code."""
    doc = copy.deepcopy(STANDALONE)
    doc["bigquery"]["strict_flat_schema"] = strict
    doc["bigquery"]["limits"]["result_cache_s"] = 0
    orders = doc["tables"][0]
    orders["description"] = DESCRIPTION
    promo = {"name": "promo_code", "type": "STRING", "description": "Promotion code."}
    if label != "omitted":  # a named unlabelled case, else the raw YAML value
        promo["personal_data"] = STANDALONE_LABELS.get(label, label) if isinstance(label, str) else label
    orders["columns"] += [promo, {"name": "buyer_phone", "type": "STRING", "personal_data": "direct",
                                  "description": "Buyer phone number."}]
    doc["metrics"].append({"name": "promo_orders", "display_name": "Promo orders", "description": "Orders by code.",
                           "sql": "COUNT(DISTINCT promo_code)", "source_tables": [STANDALONE_ORDERS]})
    path = tmp_path / "standalone" / "gateway.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _odcs_column(label: str) -> str:
    column = '      - {name: promo_code, logicalType: string, physicalType: STRING, description: "Promotion code."'
    if label == "omitted":
        return column + "}\n"
    value = ODCS_LABELS.get(label, label)  # a named unlabelled case, else the raw YAML text
    return column + f",\n         customProperties: [{{property: personalData, value: {value}, vendor: acme}}]}}\n"


def _acme(tmp_path: Path, label: str, *, strict: bool) -> Path:
    """The acme-commerce estate with `promo_code` (labelled `label`) on orders_daily, which privacy may query."""
    root = tmp_path / "acme"
    shutil.copytree(ACME_DIR, root, ignore=shutil.ignore_patterns("shipped.yaml"))
    contract = root / "contracts" / "commerce" / "orders_daily.odcs.yaml"
    text = contract.read_text(encoding="utf-8").replace(
        "purpose: Daily order counts", f"purpose: {DESCRIPTION} Daily order counts")
    contract.write_text(text + _odcs_column(label), encoding="utf-8")
    path = root / "gateway.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["bigquery"]["strict_flat_schema"] = strict
    doc["bigquery"]["limits"]["result_cache_s"] = 0
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


LOADERS = {"standalone": (_standalone, STANDALONE_ORDERS), "odcs": (_acme, ACME_ORDERS)}


def _config(tmp_path, loader, label, strict):
    build, orders_fq = LOADERS[loader]
    config = load_gateway_config(build(tmp_path, label, strict=strict))
    return config, config.find_table(orders_fq)


def _as(groups, fn, *args, **kwargs):
    token = current_actor_groups.set(groups)
    try:
        return fn(*args, **kwargs)
    finally:
        current_actor_groups.reset(token)


# --- Load: never defaulted to `none` ------------------------------------------------------------------------------

@pytest.mark.parametrize("loader", LOADERS)
@pytest.mark.parametrize("label", UNLABELLED)
def test_an_unlabelled_column_loads_unlabelled_never_as_none(tmp_path, loader, label):
    _, orders = _config(tmp_path, loader, label, strict=False)
    assert orders.column_map()["promo_code"].personal_data == ""


@pytest.mark.parametrize("loader", LOADERS)
def test_a_label_is_stripped_and_an_explicit_none_is_kept(tmp_path, loader):
    _, orders = _config(tmp_path, loader, "'  none  '" if loader == "odcs" else "  none  ", strict=False)
    assert orders.column_map()["promo_code"].personal_data == "none"


@pytest.mark.parametrize("value", ["true", "0", "[none]", "{a: b}"])
def test_a_label_that_is_not_text_fails_the_load_in_both_loaders(tmp_path, value):
    with pytest.raises(ValueError, match=r"tables\[1\]\.columns\[6\]\.personal_data.*must be a label"):
        load_gateway_config(_standalone(tmp_path, yaml.safe_load(value), strict=False))  # a bool, int, list or map
    with pytest.raises(ValueError, match=r"promo_code.*personalData.*must be a label"):
        load_gateway_config(_acme(tmp_path, value, strict=False))


def test_column_spec_defaults_to_unlabelled_and_rejects_a_label_that_is_not_text():
    assert ColumnSpec("c").personal_data == ""
    for bad in (None, True, 0, ["none"]):
        with pytest.raises(ValueError, match="personal_data"):
            ColumnSpec("c", personal_data=bad)


def test_a_null_custom_property_reads_empty_never_the_text_none():
    props = [{"property": "owner", "value": None}, {"property": "personalData", "value": None}]
    assert stringline_loader._extract_custom_prop(props, "owner") == ""
    assert stringline_loader._extract_custom_prop(props, "personalData") == ""
    assert config_mod.personal_data_label(None, "x") == ""


# --- Policy: refused to everyone, exempt groups included -----------------------------------------------------------

@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("loader", LOADERS)
@pytest.mark.parametrize("label", UNLABELLED)
def test_an_unlabelled_column_is_refused_to_every_caller_in_both_profiles(tmp_path, loader, label, strict):
    config, orders = _config(tmp_path, loader, label, strict)
    engine = PolicyEngine(config)
    promo = orders.column_map()["promo_code"]
    for groups in (ANALYTICS, PRIVACY, ()):
        decision = engine.can_access_column(groups, orders, promo)
        assert not decision.allowed
        if engine.can_access_table(groups, orders).allowed:
            assert decision.rule_id == RULE and "personalData: none" in decision.reason
    assert engine.gateway_denial(orders, promo).rule_id == RULE
    assert engine.unconditional_denial(orders, promo).rule_id == RULE
    assert promo.name in {c.name for c, _ in engine.restricted_columns(PRIVACY, orders)}


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("loader", LOADERS)
def test_the_exempt_group_reads_direct_and_indirect_columns_but_never_an_unlabelled_one(tmp_path, loader, strict):
    config, orders = _config(tmp_path, loader, "omitted", strict)
    engine = PolicyEngine(config)
    if loader == "standalone":
        personal = [(orders, orders.column_map()[name]) for name in ("buyer_email_hash", "buyer_phone")]
    else:
        events = config.find_table("acme-analytics.staging.customer_events")
        personal = [(events, events.column_map()[name]) for name in ("customer_email", "customer_id")]
    assert {c.personal_data for _, c in personal} == {"direct", "indirect"}
    for table, column in personal:
        assert not engine.can_access_column(ANALYTICS, table, column).allowed  # the forbid applies
        assert engine.can_access_column(PRIVACY, table, column).allowed      # and the exemption lifts it
    assert not engine.can_access_column(PRIVACY, orders, orders.column_map()["promo_code"]).allowed


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("loader", LOADERS)
def test_an_explicit_none_label_is_served(tmp_path, loader, strict):
    config, orders = _config(tmp_path, loader, "none", strict)
    engine = PolicyEngine(config)
    promo = orders.column_map()["promo_code"]
    assert engine.gateway_denial(orders, promo) is None
    assert engine.can_access_column(ANALYTICS, orders, promo).allowed
    assert engine.can_access_column(PRIVACY, orders, promo).allowed


# --- Every surface ----------------------------------------------------------------------------------------------

def _runtime(config, loader, column="promo_code"):
    ref = (SimpleNamespace(project="acme-dwh", dataset_id="curated", table_id="orders_daily") if loader == "standalone"
           else SimpleNamespace(project="acme-analytics", dataset_id="curated_mart", table_id="orders_daily"))
    live = {"order_date": "DATE", "orders": "INT64", "promo_code": "STRING", "buyer_email_hash": "STRING"}
    bq = SchemaFake(output=((column, "STRING", "NULLABLE"),), rows=[{column: "x"}], referenced_tables=[ref], live=live)
    return GatewayRuntime(config, bq_client=bq), bq


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("loader", LOADERS)
@pytest.mark.parametrize("label", ["omitted", "blank"])
def test_run_query_and_describe_table_refuse_an_unlabelled_column_to_the_exempt_group(tmp_path, loader, label, strict):
    config, orders = _config(tmp_path, loader, label, strict)
    window = STANDALONE_WINDOW if loader == "standalone" else ACME_WINDOW
    rt, bq = _runtime(config, loader)
    with pytest.raises(ToolError, match="has no `personalData` label"):
        _as(PRIVACY, rt.run_query, f"SELECT promo_code FROM {orders.short_name} WHERE {window}")
    with pytest.raises(ToolError, match="has no `personalData` label"):
        _as(PRIVACY, rt.run_query, f"SELECT COUNT(DISTINCT promo_code) AS n FROM {orders.short_name} WHERE {window}")
    assert list(bq.job_configs) == []  # refused before any BigQuery job ran
    described = _as(PRIVACY, rt.describe_table, orders.short_name)
    assert "promo_code" not in [c["name"] for c in described["columns"]]
    assert described["restricted_column_count"] >= 1
    # The control: the same caller reads a contracted, labelled column of the same table.
    ok, _ = _runtime(config, loader, column="order_date")
    assert _as(PRIVACY, ok.run_query, f"SELECT order_date FROM {orders.short_name} WHERE {window}")["rows"]


def test_run_query_serves_an_explicit_none_label(tmp_path):
    config, orders = _config(tmp_path, "standalone", "none", strict=True)
    rt, _ = _runtime(config, "standalone")
    assert _as(ANALYTICS, rt.run_query, f"SELECT promo_code FROM orders_daily WHERE {STANDALONE_WINDOW}")["rows"]
    assert "promo_code" in [c["name"] for c in _as(ANALYTICS, rt.describe_table, "orders_daily")["columns"]]


@pytest.mark.parametrize("loader", LOADERS)
@pytest.mark.parametrize("label", UNLABELLED)
def test_an_executable_metric_reading_an_unlabelled_column_fails_the_load(tmp_path, loader, label):
    if loader == "standalone":  # the example's executable conversion_rate reads `sessions`
        doc = copy.deepcopy(STANDALONE)
        sessions = next(c for c in doc["tables"][0]["columns"] if c["name"] == "sessions")
        sessions.pop("personal_data")
        if label != "omitted":
            sessions["personal_data"] = STANDALONE_LABELS[label]
        path = tmp_path / "gateway.yaml"
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        with pytest.raises(ValueError, match=rf"conversion_rate.*sessions.*never serves \({RULE}\)"):
            load_gateway_config(path)
    else:
        config, orders = _config(tmp_path, loader, label, strict=False)
        metric = MetricSpec(
            metric_id="metric:commerce/promo_orders", name="promo_orders", display_name="Promo orders",
            description="Orders by code.", sql_expression="COUNT(DISTINCT promo_code)", source_tables=(ACME_ORDERS,),
            executable=True, date_field="order_date",
        )
        with pytest.raises(ValueError, match=rf"promo_orders.*promo_code.*never serves \({RULE}\)"):
            dataclasses.replace(config, metrics=(*config.metrics, metric))
        labelled, _ = _config(tmp_path / "labelled", loader, "none", strict=False)
        assert dataclasses.replace(labelled, metrics=(*labelled.metrics, metric))  # the control loads


@pytest.mark.parametrize("strict", [False, True])
def test_metrics_and_skills_never_offer_an_unlabelled_column_to_any_caller(tmp_path, strict):
    config, orders = _config(tmp_path, "standalone", "omitted", strict)
    engine = SemanticEngine(config, PolicyEngine(config))
    promo = next(m for m in config.metrics if m.name == "promo_orders")
    assert not engine.is_metric_visible(promo, PRIVACY) and not engine.is_metric_visible(promo, None)
    for skill in (engine.export_claude_skill(), engine.export_claude_skill(actor_groups=PRIVACY)):
        assert "promo_code" not in skill and "promo_orders" not in skill
        assert "conversion_rate" in skill  # the control: a metric over labelled columns is listed
    assert "promo_code" not in _readable_columns(orders, PolicyEngine(config), PRIVACY)
    assert "buyer_email_hash" in _readable_columns(orders, PolicyEngine(config), PRIVACY)


def test_export_skill_cli_leaves_an_unlabelled_column_out_scoped_or_not(tmp_path, capsys):
    path = _standalone(tmp_path, "empty", strict=False)
    for groups in ([], ["--groups", ",".join(PRIVACY)]):
        assert cli.cmd_export_skill(cli.argparse.Namespace(
            config=str(path), groups=groups[1] if groups else None, zip=None, out=None)) == 0
        out = capsys.readouterr().out
        assert "promo_code" not in out and "promo_orders" not in out and "conversion_rate" in out


def test_the_mcp_skill_names_no_unlabelled_column_even_to_the_exempt_group(tmp_path):
    config = load_gateway_config(_standalone(tmp_path, "omitted", strict=False))
    keys = json.dumps({"exempt": {"key": "test-key-unlabelled-exempt-0123", "groups": list(PRIVACY)}})
    app, _ = build_asgi_app(config, bq_client=SchemaFake(), keys_json=keys)
    with TestClient(app) as client:
        files = _files(Wire(client, LEGACY, headers={"Authorization": "Bearer test-key-unlabelled-exempt-0123"}))
    text = "\n".join(files.values())
    assert files and "promo_code" not in text and "promo_orders" not in text and DESCRIPTION not in text
    assert "conversion_rate" in text  # the control: the exempt caller is served the skill


# --- Demand: spec and spec-check ---------------------------------------------------------------------------------

UNLABELLED_NEW_COLUMN = NEW_COLUMN.split(",\n")[0] + "}\n"


def test_spec_check_post_refuses_an_unlabelled_new_column(estate):  # noqa: F811
    spec = S.build_spec(_column_cluster(), estate.config(), probe=PROBE)
    estate.edit(CONTRACT, lambda text: text + UNLABELLED_NEW_COLUMN)
    _ship(estate, spec)
    estate.commit()
    reasons = estate.check(spec)
    assert "new_column_personal" in reasons and "new_column_groups_mismatch" in reasons


def test_a_contracted_unlabelled_column_is_unclassified_and_policy_restricted_in_a_spec(estate):  # noqa: F811
    issue = S.render_issue(S.build_spec(_column_cluster(), estate.config(), probe=PROBE))
    assert "Label it `personalData: none` explicitly" in issue and "unset" not in issue
    estate.edit(CONTRACT, lambda text: text + UNLABELLED_NEW_COLUMN)
    spec = S.build_spec(_column_cluster(), estate.config(), probe=PROBE)
    assert [c["personal_data"] for c in spec["schema_facts"]["columns"]] == ["unclassified"]
    assert spec["root_cause"] == "policy_restricted" and spec["change_type"] == "none"


def test_triage_still_reads_an_uncontracted_column_as_demand_never_as_an_unlabelled_refusal(tmp_path):
    """A guard, not a new behaviour: an uncontracted warehouse column has no label to review yet, so triage still
    calls it an unexposed existing column (a contract edit), never a policy restriction."""
    from refdesk.triage import ColumnLocation, FeedbackInput, TelemetryEvidence, synthesize_ticket

    config, _ = _config(tmp_path, "standalone", "none", strict=False)
    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="data_gap", urgency="normal", summary="We need the coupon.",
        missing_entity="coupon", related_tables=("curated.orders_daily",),
    )
    found = ColumnLocation("acme-dwh", "curated", "orders_daily", "coupon", "STRING", "curated", "unclassified")
    ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=[found])
    assert ticket.root_cause == "unexposed_existing_column"


# --- v0.3.2 R1 review: diagnostics, triage advice, layout hints, label syntax -----------------------------------

@pytest.mark.parametrize("loader", LOADERS)
def test_inspect_names_every_unlabelled_column(tmp_path, capsys, loader):
    """The documented upgrade check: `refdesk inspect` names each column every caller is refused for want of a label."""
    build, orders_fq = LOADERS[loader]
    for label, expected in (("omitted", ["promo_code"]), ("none", [])):
        with pytest.raises(SystemExit) as exit_info:
            cli.main(["inspect", "--config", str(build(tmp_path / label, label, strict=False))])
        assert exit_info.value.code == 0
        out = json.loads(capsys.readouterr().out)
        (orders,) = [t for t in out["tables"] if t["fq_name"] == orders_fq]
        assert orders["unlabelled_columns"] == expected
        assert out["unlabelled_column_count"] == len(expected)


@pytest.mark.parametrize(("overlay_label", "expected"), [("none", []), ("omitted", ["promo_code"])])
def test_inspect_counts_only_the_declaration_the_gateway_serves(tmp_path, capsys, overlay_label, expected):
    """A `gateway.yaml` overlay supersedes its table's ODCS contract: labelled there, the column is served and not
    counted; unlabelled in both, it is one column, counted once."""
    path = _acme(tmp_path, "omitted", strict=False)
    promo = {"name": "promo_code", "type": "STRING", "description": "Promotion code."}
    if overlay_label != "omitted":
        promo["personal_data"] = overlay_label
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["tables"] = [{
        "project": "acme-analytics", "dataset": "curated_mart", "table": "orders_daily",
        "id": "dataset:commerce/orders_daily", "columns": [
            {"name": "order_date", "type": "DATE", "personal_data": "none", "description": "UTC order date"},
            {"name": "orders", "type": "INT64", "personal_data": "none", "description": "Orders"},
            # The executable net_revenue metric reads it.
            {"name": "net_revenue_eur", "type": "NUMERIC", "personal_data": "none", "description": "Net revenue"},
            promo,
        ],
    }]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    assert [t.fq_name for t in load_gateway_config(path).tables].count(ACME_ORDERS) == 2  # contract and overlay
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["inspect", "--config", str(path)])
    assert exit_info.value.code == 0
    out = json.loads(capsys.readouterr().out)
    assert [t["unlabelled_columns"] for t in out["tables"] if t["fq_name"] == ACME_ORDERS] == [expected]
    assert out["unlabelled_column_count"] == len(expected)


def _ticket(config, orders, *, telemetry=None, matches=None):
    from refdesk.triage import ColumnLocation, FeedbackInput, TelemetryEvidence, synthesize_ticket

    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="data_gap", urgency="normal", summary="We need promo codes.",
        missing_entity="promo_code", related_tables=(orders.short_name,), actor_groups=PRIVACY,
    )
    found = ColumnLocation(orders.project, orders.dataset, orders.table, "promo_code", "STRING", "curated",
                           "unclassified")
    return synthesize_ticket(config=config, feedback=feedback, telemetry=telemetry or TelemetryEvidence(),
                             warehouse_matches=[found] if matches is None else matches)


@pytest.mark.parametrize("loader", LOADERS)
def test_triage_proposes_labelling_an_unlabelled_column_never_a_group_permit(tmp_path, loader):
    """No group grant can serve an unlabelled column: the ticket asks for a reviewed label in its contract."""
    from refdesk.triage import TelemetryEvidence

    config, orders = _config(tmp_path, loader, "omitted", strict=False)
    ticket = _ticket(config, orders)
    assert ticket.root_cause == "policy_restricted"
    assert ticket.title.startswith("Label column `promo_code`")
    (change,) = ticket.proposed_changes
    if loader == "standalone":
        assert change["file"] == "gateway.yaml" and "        personal_data: none\n" in change["snippet"]
    else:
        assert change["file"] == orders.contract_file
        assert "          - property: personalData\n            value: none\n" in change["snippet"]
    assert "policies/*.cedar" != change["file"] and "permit specific group" not in change["snippet"]
    assert "SELECT `promo_code`" in ticket.acceptance_sql
    # Refused for that reason in telemetry alone, with no warehouse match: still a label, never a permit.
    (change,) = _ticket(config, orders, telemetry=TelemetryEvidence(policy_rules_hit=(RULE,)), matches=[]).proposed_changes
    assert change["file"] != "policies/*.cedar" and change["snippet"].startswith("      - name: <column>\n")


@pytest.mark.parametrize("loader", LOADERS)
def test_triage_keeps_the_label_proposal_beside_a_policy_review_under_mixed_telemetry(tmp_path, loader):
    """Another rule in telemetry is reviewed in policies/*.cedar beside the label, never instead of it."""
    from refdesk.triage import TelemetryEvidence

    config, orders = _config(tmp_path, loader, "omitted", strict=False)
    other = "global.personal_data_restricted"
    for rules, matches in (
        ((RULE, other), []),     # both rules in telemetry, no warehouse match
        ((RULE, other), None),   # both rules, and the live target column contracted without a label
        ((other,), None),        # only the other rule, but the live target column is unlabelled
    ):
        ticket = _ticket(config, orders, telemetry=TelemetryEvidence(policy_rules_hit=rules), matches=matches)
        assert ticket.root_cause == "policy_restricted"
        assert ticket.title.startswith("Label column `promo_code`")
        label, review = ticket.proposed_changes
        if loader == "standalone":
            assert label["file"] == "gateway.yaml" and "        personal_data: none\n" in label["snippet"]
        else:
            assert label["file"] == orders.contract_file
            assert "          - property: personalData\n            value: none\n" in label["snippet"]
        assert review["file"] == "policies/*.cedar" and f"`{other}`" in review["action"]


def test_triage_expose_snippets_label_the_new_column_so_it_is_served(tmp_path):
    from refdesk.triage import ColumnLocation, FeedbackInput, TelemetryEvidence, synthesize_ticket

    config, _ = _config(tmp_path, "standalone", "none", strict=False)
    label = "        customProperties:\n          - property: personalData\n            value: none"
    on_target = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="data_gap", urgency="normal", summary="We need the coupon.",
        missing_entity="coupon", related_tables=("curated.orders_daily",),
    )
    # As the probe reports a column no contract labels.
    found = ColumnLocation("acme-dwh", "curated", "orders_daily", "coupon", "STRING", "curated", "unclassified",
                           labelled=False)
    ticket = synthesize_ticket(config=config, feedback=on_target, telemetry=TelemetryEvidence(), warehouse_matches=[found])
    assert ticket.root_cause == "unexposed_existing_column"
    (contract,) = ticket.proposed_changes
    assert contract["snippet"].endswith(label)
    # Found upstream, outside every declared table: the contract snippet labels the column too.
    anywhere = dataclasses.replace(on_target, related_tables=())
    upstream = ColumnLocation("acme-dwh", "staging", "orders_raw", "coupon", "STRING", "staging", "unclassified",
                              labelled=False)
    ticket = synthesize_ticket(config=config, feedback=anywhere, telemetry=TelemetryEvidence(), warehouse_matches=[upstream])
    assert ticket.root_cause == "unexposed_existing_column"
    _model, contract = ticket.proposed_changes
    assert contract["snippet"].endswith(label)


class _LayoutBQ(SchemaFake):
    """orders_daily partitioned and clustered on promo_code, as BigQuery reports its live layout."""

    def get_table(self, fq_name, retry=None, timeout=None):
        table = super().get_table(fq_name, retry=retry, timeout=timeout)
        table.time_partitioning = SimpleNamespace(field="promo_code")
        table.clustering_fields = ["promo_code", "order_date"]
        return table


LIVE_ORDERS = {"order_date": "DATE", "orders": "INT64", "sessions": "INT64", "net_revenue_eur": "NUMERIC",
               "buyer_email_hash": "STRING", "promo_code": "STRING", "buyer_phone": "STRING"}


def _partitioned_on_promo(tmp_path, label, strict):
    """`_standalone`, its orders_daily declared as partitioned on promo_code (not required) and described without it."""
    path = _standalone(tmp_path, label, strict=strict)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["tables"][0].update(description="Daily orders.", partition_field="promo_code", require_partition_filter=False)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return load_gateway_config(path)


@pytest.mark.parametrize("strict", [False, True])
def test_no_catalog_or_skill_names_an_unlabelled_partition_or_clustering_column(tmp_path, strict):
    config = _partitioned_on_promo(tmp_path, "omitted", strict)
    rt = GatewayRuntime(config, bq_client=_LayoutBQ(live=LIVE_ORDERS))
    listed = _as(PRIVACY, rt.list_tables)
    described = _as(PRIVACY, rt.describe_table, "orders_daily")
    (entry,) = [t for t in listed["tables"] if t["fq_name"] == STANDALONE_ORDERS]
    assert entry["partition_field"] is None and described["partitioned_by"] is None
    assert described["clustered_by"] == ["order_date"]
    engine = SemanticEngine(config, PolicyEngine(config))
    keys = json.dumps({"exempt": {"key": "test-key-unlabelled-layout-0123", "groups": list(PRIVACY)}})
    app, _ = build_asgi_app(config, bq_client=_LayoutBQ(live=LIVE_ORDERS), keys_json=keys)
    with TestClient(app) as client:
        files = _files(Wire(client, LEGACY, headers={"Authorization": "Bearer test-key-unlabelled-layout-0123"}))
    assert files
    text = "\n".join([json.dumps(listed), json.dumps(described), engine.export_claude_skill(),
                      engine.export_claude_skill(actor_groups=PRIVACY), *files.values()])
    assert "promo_code" not in text
    # The control: labelled `none`, the same column is named as the partition and clustering field.
    labelled = _partitioned_on_promo(tmp_path / "labelled", "none", strict)
    described = _as(PRIVACY, GatewayRuntime(labelled, bq_client=_LayoutBQ(live=LIVE_ORDERS)).describe_table, "orders_daily")
    assert described["partitioned_by"] == "promo_code" and described["clustered_by"] == ["promo_code", "order_date"]
    assert "| `promo_code` |" in SemanticEngine(labelled, PolicyEngine(labelled)).export_claude_skill(actor_groups=PRIVACY)


def _acme_promo(tmp_path: Path, custom_properties: str) -> Path:
    """The acme-commerce estate with a `promo_code` column on orders_daily whose customProperties are given verbatim."""
    root = tmp_path / "acme"
    shutil.copytree(ACME_DIR, root, ignore=shutil.ignore_patterns("shipped.yaml"))
    contract = root / "contracts" / "commerce" / "orders_daily.odcs.yaml"
    column = ('      - {name: promo_code, logicalType: string, physicalType: STRING, description: "Promotion code.",\n'
              f"         customProperties: [{custom_properties}]}}\n")
    contract.write_text(contract.read_text(encoding="utf-8") + column, encoding="utf-8")
    return root / "gateway.yaml"


def test_a_personal_data_label_given_twice_with_different_values_fails_the_load(tmp_path):
    """Neither the first nor the last of two contradicting labels is the reviewed one."""
    twice = "{property: personalData, value: none}, {property: personalData, value: direct}"
    with pytest.raises(ValueError, match="more than once with different labels"):
        load_gateway_config(_acme_promo(tmp_path / "twice", twice))
    same = "{property: personalData, value: none}, {property: personalData, value: ' none '}"
    config = load_gateway_config(_acme_promo(tmp_path / "same", same))
    assert config.find_table(ACME_ORDERS).column_map()["promo_code"].personal_data == "none"


def test_a_label_with_a_zero_width_character_fails_the_load_in_both_loaders(tmp_path):
    """`none` plus U+200B prints like `none` but is no label any rule compares equal: it fails closed at load."""
    zero_width = "none\u200b"
    with pytest.raises(ValueError, match="personal_data"):
        load_gateway_config(_standalone(tmp_path / "standalone", zero_width, strict=False))
    with pytest.raises(ValueError, match="personalData"):
        load_gateway_config(_acme_promo(tmp_path / "odcs", '{property: personalData, value: "none\\u200b"}'))
    with pytest.raises(ValueError, match="personal_data"):
        ColumnSpec("promo_code", personal_data=zero_width)
    with pytest.raises(ValueError, match="personal_data"):
        ColumnSpec("promo_code", personal_data="x" * 33)
    assert ColumnSpec("promo_code", personal_data="indirect").personal_data == "indirect"  # the control
