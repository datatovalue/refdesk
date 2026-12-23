"""`refdesk views --print`: the packaged view SQL is the SQL Terraform Stage 3 installs (terraform/views.tf), rendered
for one billing project and the two sink datasets."""
from __future__ import annotations

import re
from importlib import resources

import pytest
from test_server_and_triage import ROOT

from evals.warehouse.sink import parse_ri_views_sql, view_definitions
from refdesk import cli
from refdesk.views import (
    DEFAULT_FEEDBACK_DATASET,
    DEFAULT_TELEMETRY_DATASET,
    VIEW_NAMES,
    VIEWS,
    create_view_statements,
    render_view,
    view_sql,
)

TERRAFORM_VIEWS = ROOT / "terraform" / "views.tf"
TF_BILLING = "${var.billing_project_id}"
ACME_CONFIG = ROOT / "examples" / "acme-commerce" / "gateway.yaml"
STATEMENT = re.compile(r"CREATE OR REPLACE VIEW `([^`]+)` AS\n")


def _normalized(sql: str) -> str:
    return "\n".join(line.rstrip() for line in sql.strip("\n").split("\n")) + "\n"


def test_every_packaged_view_matches_terraform_byte_for_byte():
    terraform = parse_ri_views_sql(TERRAFORM_VIEWS.read_text(encoding="utf-8"))
    assert list(terraform) == list(VIEW_NAMES)  # same views, same (dependency) order
    for name in VIEW_NAMES:
        assert _normalized(render_view(name, billing_project=TF_BILLING)) == _normalized(terraform[name]), name


def test_each_view_lives_in_the_dataset_terraform_installs_it_in():
    defaults = {"telemetry": DEFAULT_TELEMETRY_DATASET, "feedback": DEFAULT_FEEDBACK_DATASET}
    installed = {view.key: (view.dataset, view.table_id) for view in view_definitions("acme-billing")}
    assert installed == {name: (defaults[role], name) for name, role in VIEWS}


def test_views_are_listed_in_dependency_order():
    for position, name in enumerate(VIEW_NAMES):
        read = set(re.findall(r"\}\.(v_[a-z_]+)`", view_sql(name)))
        assert read <= set(VIEW_NAMES[:position]), (name, read)


def test_the_package_ships_exactly_the_view_templates_with_only_the_three_placeholders():
    files = sorted(p.name for p in resources.files("refdesk").joinpath("_views").iterdir() if p.is_file())
    assert files == sorted(f"{name}.sql" for name in VIEW_NAMES)
    for name in VIEW_NAMES:
        sql = view_sql(name)
        assert set(re.findall(r"\{([A-Za-z_]+)\}", sql)) <= {"billing_project", "telemetry_dataset", "feedback_dataset"}
        assert "{billing_project}" in sql and "mcp_telemetry" not in sql and "mcp_feedback" not in sql
        assert sql.isascii() and sql.endswith("\n")


def test_statements_cover_every_view_and_leave_no_placeholder():
    sql = create_view_statements("acme-billing")
    targets = STATEMENT.findall(sql)
    datasets = {"telemetry": "mcp_telemetry", "feedback": "mcp_feedback"}
    assert targets == [f"acme-billing.{datasets[role]}.{name}" for name, role in VIEWS]
    assert sql.count(";\n") >= len(VIEW_NAMES) and sql.endswith(";\n")
    assert "{" + "billing_project}" not in sql and "_dataset}" not in sql
    assert "`acme-billing.mcp_telemetry.run_googleapis_com_stdout`" in sql
    assert "`acme-billing.mcp_feedback.run_googleapis_com_stdout`" in sql


def test_custom_datasets_replace_every_dataset_reference():
    sql = create_view_statements("example.com:acme-billing", telemetry_dataset="tel_x", feedback_dataset="FB_y")
    assert "mcp_telemetry" not in sql and "mcp_feedback" not in sql
    assert "`example.com:acme-billing.tel_x.v_events` AS\n" in sql
    assert "FROM `example.com:acme-billing.FB_y.v_feedback`" in sql


def test_selected_views_print_in_dependency_order():
    sql = create_view_statements("acme-billing", views=["v_demand_clusters", "v_events", "v_events"])
    assert STATEMENT.findall(sql) == ["acme-billing.mcp_telemetry.v_events", "acme-billing.mcp_telemetry.v_demand_clusters"]


@pytest.mark.parametrize(("kwargs", "message"), [
    ({"billing_project": "Acme_Billing"}, "Invalid billing project"),
    ({"billing_project": "acme-billing`; DROP"}, "Invalid billing project"),
    ({"billing_project": ""}, "Invalid billing project"),
    ({"billing_project": "acme-billing", "telemetry_dataset": "mcp-telemetry"}, "Invalid telemetry dataset"),
    ({"billing_project": "acme-billing", "feedback_dataset": "1feedback"}, "Invalid feedback dataset"),
    ({"billing_project": "acme-billing", "feedback_dataset": "a" * 1025}, "Invalid feedback dataset"),
    ({"billing_project": "acme-billing", "views": ["v_nope"]}, "Unknown view v_nope; valid views: v_events"),
])
def test_invalid_names_are_refused(kwargs, message):
    with pytest.raises(ValueError, match=re.escape(message)):
        create_view_statements(**kwargs)


def _run(capsys, *argv: str) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["views", *argv])
    out, err = capsys.readouterr()
    return exit_info.value.code, out, err


def test_cli_prints_every_view_for_a_billing_project(capsys):
    code, out, err = _run(capsys, "--billing-project", "acme-billing", "--print")
    assert (code, err) == (0, "") and out == create_view_statements("acme-billing")


def test_cli_reads_the_billing_project_from_config_and_the_flag_overrides_it(capsys, monkeypatch):
    monkeypatch.delenv("REFDESK_BILLING_PROJECT", raising=False)
    code, out, _ = _run(capsys, "--config", str(ACME_CONFIG), "--view", "v_events")
    assert code == 0 and STATEMENT.findall(out) == ["acme-analytics-mcp.mcp_telemetry.v_events"]
    code, out, _ = _run(capsys, "--config", str(ACME_CONFIG), "--billing-project", "acme-other", "--view", "v_events")
    assert code == 0 and STATEMENT.findall(out) == ["acme-other.mcp_telemetry.v_events"]


def test_cli_passes_datasets_and_repeated_views(capsys):
    code, out, _ = _run(capsys, "--billing-project", "acme-billing", "--telemetry-dataset", "tel_x",
                        "--feedback-dataset", "fb_y", "--view", "v_feedback_inbox", "--view", "v_feedback")
    assert code == 0 and STATEMENT.findall(out) == ["acme-billing.fb_y.v_feedback", "acme-billing.fb_y.v_feedback_inbox"]


@pytest.mark.parametrize(("argv", "error"), [
    (["--billing-project", "acme-billing", "--view", "v_nope"], "invalid choice: 'v_nope' (choose from v_events, v_feedback"),
    ([], "--billing-project (or REFDESK_BILLING_PROJECT) is required without --config"),
    (["--billing-project", "Not_A_Project"], "must be a valid GCP project ID"),
    (["--billing-project", "acme-billing", "--telemetry-dataset", "bad-name"], "Invalid telemetry dataset 'bad-name'"),
])
def test_cli_refuses_bad_arguments_with_exit_2(capsys, monkeypatch, argv, error):
    monkeypatch.delenv("REFDESK_BILLING_PROJECT", raising=False)
    code, out, err = _run(capsys, *argv)
    assert code == 2 and out == "" and error in err


def test_cli_without_config_reads_the_billing_project_from_the_environment(capsys, monkeypatch):
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "acme-env-billing")
    code, out, _ = _run(capsys, "--print", "--view", "v_events")
    assert code == 0 and STATEMENT.findall(out) == ["acme-env-billing.mcp_telemetry.v_events"]
    code, out, _ = _run(capsys, "--billing-project", "acme-flag", "--view", "v_events")  # the flag still wins
    assert code == 0 and STATEMENT.findall(out) == ["acme-flag.mcp_telemetry.v_events"]
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "Not_A_Project")
    code, out, err = _run(capsys, "--view", "v_events")
    assert code == 2 and out == "" and "REFDESK_BILLING_PROJECT must be a valid GCP project ID" in err
