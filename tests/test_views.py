"""`refdesk views --print`: the packaged view SQL is the SQL Terraform installs (terraform/views.tf), rendered for one
billing project and the sink datasets; `--include-questions` adds the four answers views."""
from __future__ import annotations

import re
import shutil
from importlib import resources

import pytest
from test_server_and_triage import ROOT

from evals.warehouse.sink import parse_ri_views_sql, parse_views_local, view_definitions
from refdesk import cli
from refdesk.views import (
    DEFAULT_FEEDBACK_DATASET,
    DEFAULT_TELEMETRY_DATASET,
    QUESTION_VIEW_NAMES,
    QUESTION_VIEWS,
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


def test_every_packaged_question_view_matches_terraform_byte_for_byte():
    terraform = parse_views_local(TERRAFORM_VIEWS.read_text(encoding="utf-8"), "question_views_sql")
    assert list(terraform) == list(QUESTION_VIEW_NAMES)  # same views, same (dependency) order
    for name in QUESTION_VIEW_NAMES:
        rendered = render_view(name, billing_project=TF_BILLING, questions_dataset="mcp_questions",
                               questions_read_dataset="mcp_questions_read")
        assert _normalized(rendered) == _normalized(terraform[name]), name


def test_each_view_lives_in_the_dataset_terraform_installs_it_in():
    defaults = {"telemetry": DEFAULT_TELEMETRY_DATASET, "feedback": DEFAULT_FEEDBACK_DATASET,
                "questions": "mcp_questions", "questions_read": "mcp_questions_read"}
    installed = {view.key: (view.dataset, view.table_id) for view in view_definitions("acme-billing")}
    assert installed == {name: (defaults[role], name) for name, role in VIEWS + QUESTION_VIEWS}


def test_views_are_listed_in_dependency_order():
    for names in (VIEW_NAMES, QUESTION_VIEW_NAMES):
        for position, name in enumerate(names):
            read = set(re.findall(r"\}\.(v_[a-z_]+)`", view_sql(name)))
            assert read <= set(names[:position]), (name, read)


def test_the_package_ships_exactly_the_view_templates_with_only_their_placeholders():
    files = sorted(p.name for p in resources.files("refdesk").joinpath("_views").iterdir() if p.is_file())
    assert files == sorted(f"{name}.sql" for name in VIEW_NAMES + QUESTION_VIEW_NAMES)
    for name in VIEW_NAMES:
        sql = view_sql(name)
        assert set(re.findall(r"\{([A-Za-z_]+)\}", sql)) <= {"billing_project", "telemetry_dataset", "feedback_dataset"}
        assert "{billing_project}" in sql and "mcp_telemetry" not in sql and "mcp_feedback" not in sql
        assert sql.isascii() and sql.endswith("\n")
    for name in QUESTION_VIEW_NAMES:
        sql = view_sql(name)
        assert set(re.findall(r"\{([A-Za-z_]+)\}", sql)) == {"billing_project", "questions_dataset"}
        assert "mcp_questions" not in sql and sql.isascii() and sql.endswith("\n")


def test_the_public_view_reads_the_sink_table_in_one_hop_and_projects_only_impersonal_columns():
    sql = view_sql("v_question_answers_public")
    assert re.findall(r"FROM `([^`]+)`", sql) == ["{billing_project}.{questions_dataset}.run_googleapis_com_stdout"]
    body = "\n".join(line for line in sql.splitlines() if not line.startswith("--"))
    for private in ("requester_email", "actor_id", "actor_groups", "client", "rid", "trace_id"):
        assert not re.search(rf"\b{private}\b", body), private
    outer = body[:body.index("FROM (")]
    projected = [line.strip().rstrip(",") for line in outer.splitlines()[1:] if line.strip()]
    assert projected == [
        "timestamp", "answer_id", "question_id", "question_revision", "question_digest_at_submit", "choice_id",
        "choice_label_snapshot", "self_reported_name", "identity_basis", "owner_token",
        "IF(identity_basis = 'oauth', explanation, NULL) AS explanation",
    ]
    assert "'__schema_init__'" in body


def test_include_questions_appends_the_answers_views_and_the_manual_grants():
    default = create_view_statements("acme-billing")
    assert create_view_statements("acme-billing", include_questions=False) == default
    assert len(STATEMENT.findall(default)) == 9 and "v_question_" not in default  # the nine views, unchanged
    sql = create_view_statements("acme-billing", include_questions=True)
    assert sql.startswith(default)
    assert STATEMENT.findall(sql)[9:] == [
        "acme-billing.mcp_questions.v_question_answers", "acme-billing.mcp_questions.v_question_answers_latest",
        "acme-billing.mcp_questions.v_question_respondents", "acme-billing.mcp_questions_read.v_question_answers_public",
    ]
    tail = sql[sql.rindex(";\n") + 2:]
    assert "authorize the view\n-- `acme-billing.mcp_questions_read.v_question_answers_public` on the dataset\n" in tail
    assert "roles/bigquery.dataViewer on `acme-billing.mcp_questions_read` only" in tail
    assert all(line.startswith("--") for line in tail.strip().splitlines())
    assert "{" + "questions_dataset}" not in sql and "{" + "billing_project}" not in sql


def test_custom_questions_datasets_replace_every_questions_reference():
    sql = create_view_statements("acme-billing", include_questions=True, questions_dataset="ans_x",
                                 questions_read_dataset="ans_read_y")
    assert "mcp_questions" not in sql
    assert "FROM `acme-billing.ans_x.run_googleapis_com_stdout`" in sql
    assert "CREATE OR REPLACE VIEW `acme-billing.ans_read_y.v_question_answers_public` AS\n" in sql
    assert "FROM `acme-billing.ans_x.v_question_answers_latest`" in sql


def test_a_selected_questions_view_prints_alone_and_the_grants_only_with_the_public_view():
    latest = create_view_statements("acme-billing", include_questions=True, views=["v_question_answers_latest"])
    assert STATEMENT.findall(latest) == ["acme-billing.mcp_questions.v_question_answers_latest"]
    assert "Authorized views" not in latest
    public = create_view_statements("acme-billing", include_questions=True, views=["v_question_answers_public"])
    assert STATEMENT.findall(public) == ["acme-billing.mcp_questions_read.v_question_answers_public"]
    assert "Authorized views" in public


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
    ({"billing_project": "acme-billing", "views": ["v_question_answers"]},
     "v_question_answers: the questions views print only with --include-questions."),
    ({"billing_project": "acme-billing", "include_questions": True, "questions_dataset": "mcp-questions"},
     "Invalid questions dataset"),
    ({"billing_project": "acme-billing", "include_questions": True, "questions_read_dataset": "9read"},
     "Invalid questions read dataset"),
    ({"billing_project": "acme-billing", "include_questions": True, "questions_dataset": "same",
      "questions_read_dataset": "same"}, "must differ"),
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


def test_cli_include_questions_reads_the_questions_datasets_from_config_and_flags(capsys, monkeypatch, tmp_path):
    monkeypatch.delenv("REFDESK_BILLING_PROJECT", raising=False)
    code, out, _ = _run(capsys, "--config", str(ACME_CONFIG), "--print")
    assert code == 0 and "v_question_" not in out and len(STATEMENT.findall(out)) == 9
    code, out, _ = _run(capsys, "--config", str(ACME_CONFIG), "--include-questions")
    assert code == 0 and out == create_view_statements("acme-analytics-mcp", include_questions=True)
    acme = tmp_path / "acme"
    shutil.copytree(ACME_CONFIG.parent, acme)
    with (acme / "gateway.yaml").open("a", encoding="utf-8") as handle:
        handle.write("\nquestions:\n  dataset: acme_answers\n  read_dataset: acme_answers_read\n")
    code, out, _ = _run(capsys, "--config", str(acme / "gateway.yaml"), "--billing-project", "acme-other",
                        "--include-questions", "--view", "v_question_answers_public")
    assert code == 0 and STATEMENT.findall(out) == ["acme-other.acme_answers_read.v_question_answers_public"]
    assert "FROM `acme-other.acme_answers.run_googleapis_com_stdout`" in out
    code, out, _ = _run(capsys, "--config", str(acme / "gateway.yaml"), "--include-questions",
                        "--questions-read-dataset", "flag_read", "--view", "v_question_answers_public")
    assert code == 0 and STATEMENT.findall(out) == ["acme-analytics-mcp.flag_read.v_question_answers_public"]
    code, out, err = _run(capsys, "--billing-project", "acme-billing", "--view", "v_question_respondents")
    assert code == 2 and out == "" and "print only with --include-questions" in err


def test_cli_without_config_reads_the_billing_project_from_the_environment(capsys, monkeypatch):
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "acme-env-billing")
    code, out, _ = _run(capsys, "--print", "--view", "v_events")
    assert code == 0 and STATEMENT.findall(out) == ["acme-env-billing.mcp_telemetry.v_events"]
    code, out, _ = _run(capsys, "--billing-project", "acme-flag", "--view", "v_events")  # the flag still wins
    assert code == 0 and STATEMENT.findall(out) == ["acme-flag.mcp_telemetry.v_events"]
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "Not_A_Project")
    code, out, err = _run(capsys, "--view", "v_events")
    assert code == 2 and out == "" and "REFDESK_BILLING_PROJECT must be a valid GCP project ID" in err
