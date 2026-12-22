import json
from pathlib import Path
from zipfile import ZipFile

import jsonschema
import pytest
import yaml

from refdesk import spec as spec_mod
from refdesk.cli import _read_feedback_json, main
from refdesk.config import load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.shipped import load_shipped
from refdesk.triage import ColumnLocation, synthesize_ticket

ROOT = Path(__file__).resolve().parents[1]
ESTATE = ROOT / "examples" / "acme-commerce"
GATEWAY = ESTATE / "gateway.yaml"
FEEDBACK = ESTATE / "sample_feedback_discount_code.json"
EVENTS = "staging.customer_events"
PERSONAL_DATA_RULE = "global.personal_data_restricted"


def run_cli(command, *args):
    with pytest.raises(SystemExit) as result:
        main([command, "--config", str(GATEWAY), *args])
    return result.value.code


def read_schema(name):
    return json.loads((ROOT / "schemas" / f"{name}.v1.schema.json").read_text(encoding="utf-8"))


def test_load_acme_stringline_catalog():
    config = load_gateway_config(GATEWAY)
    assert config.org == "acme"
    assert {table.fq_name for table in config.tables} == {
        "acme-analytics.curated_mart.orders_daily",
        "acme-analytics.curated_mart.web_sessions_daily",
        "acme-analytics.staging.customer_events",
    }
    assert {concept.concept_id for concept in config.concepts} == {
        "concept:commerce/net_revenue", "concept:commerce/session",
    }
    assert all(concept.agent_rules and concept.not_to_be_confused_with for concept in config.concepts)
    assert PERSONAL_DATA_RULE in {policy.rule_id for policy in config.policies}

    metrics = {metric.name for metric in config.metrics}
    assert metrics == {"net_revenue", "aov", "conversion_rate"}
    semantic = SemanticEngine(config, PolicyEngine(config))
    assert {metric["name"] for metric in semantic.list_metrics(["group:default/marketing"])} == metrics
    conv = semantic.get_metric_detail("conversion_rate", ["group:default/marketing"])
    assert conv is not None
    assert "COALESCE(SUM(orders_daily.orders), 0)" in conv["canonical_sql"]


@pytest.mark.parametrize(
    "group,sql,error,rule",
    [
        ("marketing", "SELECT orders FROM orders_daily WHERE order_date BETWEEN DATE '2026-01-01' AND DATE '2026-03-31'", None, None),
        ("marketing", "SELECT sessions FROM web_sessions_daily", None, None),
        ("marketing", f"SELECT event_name FROM {EVENTS}", "policy_denied", "policy.default_deny"),
        ("analytics", f"SELECT event_name FROM {EVENTS}", None, None),
        ("analytics", f"SELECT customer_email FROM {EVENTS}", "policy_denied", PERSONAL_DATA_RULE),
        ("analytics", f"SELECT customer_id FROM {EVENTS}", "policy_denied", PERSONAL_DATA_RULE),
        ("analytics", f"SELECT * FROM {EVENTS}", "select_star_restricted", PERSONAL_DATA_RULE),
        ("privacy", f"SELECT customer_email FROM {EVENTS}", None, None),
        ("marketing", "SELECT orders FROM orders_daily WHERE order_date >= DATE '2020-01-01'", "partition_span_exceeded", None),
        ("marketing", "SELECT orders FROM orders_daily WHERE order_date BETWEEN DATE '2026-01-01' AND DATE '2026-04-01'", "partition_span_exceeded", None),
    ],
)
def test_acme_check_query(group, sql, error, rule, capsys):
    status = run_cli("check-query", "--groups", f"group:default/{group}", "--sql", sql)
    result = json.loads(capsys.readouterr().out)
    if error is None:
        assert status == 0
        assert result["status"] == "allowed_local_guards"
    else:
        assert status == 1
        assert (result["error_class"], result["policy_rule"]) == (error, rule)


def test_acme_export_skill_zip(tmp_path):
    archive_path = tmp_path / "acme-skill.zip"
    assert run_cli("export-skill", "--groups", "group:default/marketing", "--zip", str(archive_path)) == 0
    with ZipFile(archive_path) as archive:
        member, = archive.namelist()
        assert member.endswith("/SKILL.md")
        skill = archive.read(member).decode("utf-8")
    assert all(f"metric:commerce/{metric}" in skill for metric in ("net_revenue", "aov", "conversion_rate"))
    assert "customer_events" not in skill


def test_acme_synthesize_ticket_with_upstream_match():
    event = json.loads(FEEDBACK.read_text(encoding="utf-8"))
    jsonschema.validate(event, read_schema("feedback"))
    feedback, telemetry = _read_feedback_json(str(FEEDBACK))
    assert (feedback.goal, feedback.impact) == ("Q4 promo margin analysis", "blocked")
    ticket = synthesize_ticket(
        config=load_gateway_config(GATEWAY),
        feedback=feedback,
        telemetry=telemetry,
        warehouse_matches=[
            ColumnLocation("acme-analytics", "staging", "customer_events", "discount_code", "STRING", "staging"),
        ],
    )
    assert ticket.root_cause == "unexposed_existing_column"
    jsonschema.validate(ticket.to_dict(), read_schema("ticket"))


def test_acme_synth_ticket_runs_offline(capsys):
    assert run_cli("synth-ticket", "--feedback-json", str(FEEDBACK), "--format", "json") == 0
    ticket = json.loads(capsys.readouterr().out)
    jsonschema.validate(ticket, read_schema("ticket"))


def test_acme_demand_and_whats_new_settings():
    config = load_gateway_config(GATEWAY)
    assert config.demand.issue_repo == "acme/commerce-estate"
    assert config.demand.auto_factory_ready is False
    assert config.demand.allow_expose_columns == ("discount_code",)
    assert (config.whats_new.max_age_days, config.whats_new.max_entries) == (14, 5)


def test_acme_shipped_yaml_is_valid_and_names_real_targets():
    raw = yaml.safe_load((ESTATE / "shipped.yaml").read_text(encoding="utf-8"))
    jsonschema.validate(raw, read_schema("shipped"))
    config = load_gateway_config(GATEWAY)
    entries = load_shipped(ESTATE / "shipped.yaml")
    assert config.shipped == entries and len(entries) == 2
    tables = {f"{t.dataset}.{t.table}": t for t in config.tables}
    metrics = {metric.name for metric in config.metrics}
    for entry in entries:
        assert set(entry.tables) <= set(tables)
        if entry.change_type == "expose_existing_column":
            assert entry.id == spec_mod.cluster_key(f"column:{entry.tables[0]}.{entry.column}")
            assert entry.column in {c.name for c in tables[entry.tables[0]].columns}
        else:
            assert entry.change_type == "add_canonical_metric"
            assert entry.id == spec_mod.cluster_key(f"metric:{entry.metric}")
            assert entry.metric in metrics


def test_acme_discount_code_on_orders_daily_is_tier_a_with_a_probe():
    config = load_gateway_config(GATEWAY)
    target = "curated_mart.orders_daily.discount_code"
    cluster = spec_mod.ClusterEvidence(
        cluster_key=spec_mod.cluster_key(f"column:{target}"), demand_type="column", target=target,
        feedback_ids=("fb_cac4e9037251d8b6",), distinct_actors_28d=4,
    )
    probe = spec_mod.ColumnProbe(probed=True, columns=(
        spec_mod.ProbedColumn("acme-analytics", "curated_mart", "orders_daily", "discount_code", "STRING", ()),
    ))
    spec = spec_mod.build_spec(cluster, config, probe=probe)
    assert spec["cluster_key"] == "dc_434e31678e645ee0"
    assert spec["risk_tier"] == spec_mod.TIER_A, spec["tier_reasons"]
    assert spec["change_type"] == "expose_existing_column"
    assert spec_mod.check_spec_pre(spec, config, probe=probe) == []
    assert spec_mod.build_spec(cluster, config)["risk_tier"] == spec_mod.TIER_B  # no probe, no Tier A


# --- export-skill without --groups ---------------------------------------------------------------------------------

UNSCOPED_WARNING = "Warning: no --groups given"


def _skill_from(archive_path: Path) -> str:
    with ZipFile(archive_path) as archive:
        (member,) = archive.namelist()
        return archive.read(member).decode("utf-8")


@pytest.mark.parametrize("output", ["stdout", "out", "zip"])
def test_export_skill_without_groups_warns_on_stderr_and_keeps_the_output(output, tmp_path, capsys):
    config = load_gateway_config(GATEWAY)
    expected = SemanticEngine(config, PolicyEngine(config)).export_claude_skill(actor_groups=None)
    target = tmp_path / ("skill.zip" if output == "zip" else "SKILL.md")
    assert run_cli("export-skill", *({"stdout": (), "out": ("--out", str(target)), "zip": ("--zip", str(target))}[output])) == 0
    captured = capsys.readouterr()
    assert captured.err.startswith(UNSCOPED_WARNING) and "--groups" in captured.err
    assert UNSCOPED_WARNING not in captured.out
    if output == "stdout":
        assert captured.out == expected + "\n"
    elif output == "out":
        assert target.read_text(encoding="utf-8") == expected
    else:
        assert _skill_from(target) == expected


@pytest.mark.parametrize("groups", ["group:default/marketing", ""])
def test_export_skill_with_groups_stays_scoped_and_quiet(groups, tmp_path, capsys):
    config = load_gateway_config(GATEWAY)
    semantic = SemanticEngine(config, PolicyEngine(config))
    expected = semantic.export_claude_skill(actor_groups=tuple(g for g in groups.split(",") if g))
    archive_path = tmp_path / "skill.zip"
    assert run_cli("export-skill", "--groups", groups, "--zip", str(archive_path)) == 0
    assert capsys.readouterr().err == ""
    assert _skill_from(archive_path) == expected
    if not groups:
        # An explicitly empty group list is scoped to nothing, never the unscoped catalog.
        assert expected != semantic.export_claude_skill(actor_groups=None)
        assert "metric:commerce/net_revenue" not in expected


def test_export_skill_without_policies_needs_no_warning(monkeypatch, capsys):
    from dataclasses import replace

    config = replace(load_gateway_config(GATEWAY), policies=())
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _: config)
    assert run_cli("export-skill") == 0
    assert capsys.readouterr().err == ""
