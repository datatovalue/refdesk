"""0.5 maintainer tooling for data-team questions: `refdesk questions` (every answer that counts, disagreement and
stale-revision flags, a data-free `--share` nudge) and `refdesk verify-isolation`'s answers-storage checks.

`refdesk.question_report` and the new `verify_isolation` checks are looked up inside each test, so each test fails on
its own against a gateway without them.
"""
from __future__ import annotations

import copy
import datetime as dt
import importlib
import json
from types import SimpleNamespace
from typing import Any

import pytest
import requests
from google.api_core import exceptions as gexc
from google.auth import exceptions as gauth_exc
from test_questions import QID, RESOLUTION, entry, estate
from test_verify_isolation import HASH1, MARKER, TABLE_IN_SQL, VIEW, IsolationWarehouse, _config

from refdesk import cli
from refdesk.config import load_gateway_config

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
OLD_REVISION = "rev_000000000000"
PROJECT = "acme-analytics-mcp"
LATEST = f"`{PROJECT}.mcp_questions.v_question_answers_latest`"
PUBLIC = f"{PROJECT}.mcp_questions_read.v_question_answers_public"
PRIVATE = [f"{PROJECT}.mcp_questions.{name}" for name in (
    "run_googleapis_com_stdout", "v_question_answers", "v_question_answers_latest", "v_question_respondents")]
ESC = "\x1b[31m"  # a terminal colour escape a stored explanation must never carry to the screen


def report_mod():
    return importlib.import_module("refdesk.question_report")


def vi():
    return importlib.import_module("refdesk.verify_isolation")


def latest_row(n: int, *, question: str = QID, revision: str | None = None, choice: str = "geoip_bug_backfill",
               basis: str = "oauth", name: str = "", explanation: str = "Edge ops rolled back the GeoIP table.",
               minutes: float = 10) -> dict[str, Any]:
    return {
        "timestamp": NOW - dt.timedelta(minutes=minutes), "answer_id": f"ans_{n:024x}", "question_id": question,
        "question_revision": revision, "choice_id": choice, "choice_label_snapshot": f"Label of {choice}",
        "explanation": explanation, "self_reported_name": name or None, "identity_basis": basis,
    }


class LatestBQ:
    """`bigquery.Client` for `refdesk questions`: every query answered with `rows`, or NotFound when `missing`, or
    `error` raised."""

    def __init__(self, rows=(), missing: bool = False, error: BaseException | None = None):
        self.rows, self.missing, self.error, self.queries = list(rows), missing, error, []

    def query(self, sql, job_config=None, timeout=None):
        self.queries.append(SimpleNamespace(sql=sql, config=job_config, timeout=timeout))
        if self.missing:
            raise gexc.NotFound(f"Not found: Table {LATEST} {MARKER}")
        if self.error is not None:
            raise self.error
        return SimpleNamespace(result=lambda timeout=None: list(self.rows))


def run_cli(monkeypatch, capsys, argv: list[str], bq=None) -> tuple[int, str, str]:
    def client(project=None, location=None):
        if bq is None:
            raise AssertionError("no BigQuery client may be built")
        if isinstance(bq, BaseException):  # building the client fails (no credentials, say)
            raise bq
        return bq

    monkeypatch.setattr(cli.bigquery, "Client", client)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(argv)
    out, err = capsys.readouterr()
    return exit_info.value.code, out, err


def three_questions(tmp_path):
    return estate(
        tmp_path, entry(),
        entry(id="q_resolved", status="resolved", resolution=RESOLUTION),
        entry(id="q_dismissed", status="dismissed", dismissal_reason="Duplicate of the GeoIP incident review."),
    )


# --- refdesk questions ----------------------------------------------------------------------------------------------

def test_the_report_flags_disagreement_and_stale_answers(tmp_path):
    cfg = load_gateway_config(three_questions(tmp_path))
    revision = cfg.questions[0].revision
    rows = [
        latest_row(1, revision=revision, choice="geoip_bug_backfill", name="Zoë", minutes=5),
        latest_row(2, revision=revision, choice="keep_zz_privacy_change", basis="shared_key", name="Web Ops",
                   minutes=8),
        latest_row(3, revision=OLD_REVISION, basis="anonymous", minutes=90,
                   explanation=f"{ESC}Old\u202e answer\x07 before the prompt changed."),
        latest_row(4, question="q_resolved", revision=cfg.questions[1].revision),
    ]
    report = report_mod().build_report(cfg, rows)
    (open_q, resolved, dismissed) = report
    assert (open_q["runtime_state"], open_q["answer_count"], open_q["stale_answers"], open_q["disagreement"]) == (
        "answered", 2, 1, True)
    assert [a["answer_id"] for a in open_q["answers"]] == [rows[0]["answer_id"], rows[1]["answer_id"],
                                                         rows[2]["answer_id"]]
    assert [a["stale_for_current_revision"] for a in open_q["answers"]] == [False, False, True]
    assert [a["identity_basis"] for a in open_q["answers"]] == ["oauth", "shared_key", "anonymous"]
    assert open_q["answers"][2]["explanation"] == "Old answer before the prompt changed."  # escapes, bidi, bell gone
    assert open_q["answers"][0]["explanation"] == "Edge ops rolled back the GeoIP table."  # full text
    assert (resolved["runtime_state"], resolved["answer_count"], resolved["disagreement"]) == ("resolved", 1, False)
    assert (dismissed["runtime_state"], dismissed["answers"]) == ("dismissed", [])
    agreeing = report_mod().build_report(cfg, rows[:1] + [latest_row(5, revision=revision, minutes=3)])
    assert agreeing[0]["disagreement"] is False and agreeing[0]["answer_count"] == 2


@pytest.mark.parametrize(("status", "ids"), [
    ("all", [QID, "q_resolved", "q_dismissed"]), ("open", [QID]), ("resolved", ["q_resolved"]),
    ("dismissed", ["q_dismissed"]),
])
def test_the_report_filters_by_status(tmp_path, status, ids):
    cfg = load_gateway_config(three_questions(tmp_path))
    assert [item["id"] for item in report_mod().build_report(cfg, [], status)] == ids


def test_answered_means_open_with_an_answer_to_the_current_revision(tmp_path):
    cfg = load_gateway_config(three_questions(tmp_path))
    stale_only = [latest_row(1, revision=OLD_REVISION)]
    assert report_mod().build_report(cfg, stale_only, "answered") == []
    assert report_mod().build_report(cfg, stale_only, "open")[0]["runtime_state"] == "needs_reconfirmation"
    current = [latest_row(2, revision=cfg.questions[0].revision)]
    assert [i["id"] for i in report_mod().build_report(cfg, current, "answered")] == [QID]


@pytest.mark.parametrize("fmt", ["table", "json"])
def test_refdesk_questions_reads_the_latest_view_as_a_triage_viewer(tmp_path, monkeypatch, capsys, fmt):
    path = three_questions(tmp_path)
    revision = load_gateway_config(path).questions[0].revision
    bq = LatestBQ([latest_row(1, revision=revision, name="Zoë", explanation=f"{ESC}GeoIP rolled back on Oct 13.",
                              minutes=5),
                   latest_row(2, revision=revision, choice="keep_zz_privacy_change", basis="shared_key")])
    code, out, err = run_cli(monkeypatch, capsys, ["questions", "--config", str(path), "--format", fmt], bq)
    assert code == 0 and err == ""
    (query,) = bq.queries
    assert LATEST in query.sql and "requester_email" not in query.sql and "actor_id" not in query.sql
    assert [p.values for p in query.config.query_parameters] == [sorted([QID, "q_resolved", "q_dismissed"])]
    assert query.config.maximum_bytes_billed > 0
    assert "\x1b" not in out
    if fmt == "json":
        first = json.loads(out)[0]
        assert first["disagreement"] is True and first["answers"][0]["explanation"] == "GeoIP rolled back on Oct 13."
    else:
        assert "DISAGREEMENT" in out and "GeoIP rolled back on Oct 13." in out and "[shared_key]" in out
        assert f"{QID}  [open / answered]" in out


def test_refdesk_questions_explains_a_missing_view(tmp_path, monkeypatch, capsys):
    code, out, err = run_cli(monkeypatch, capsys, ["questions", "--config", str(three_questions(tmp_path))],
                             LatestBQ(missing=True))
    assert code == 1 and out == ""
    assert "mcp_questions.v_question_answers_latest" in err and "create_question_views" in err
    assert "Traceback" not in err and MARKER not in err


@pytest.mark.parametrize("error", [
    gexc.Forbidden(f"Access Denied: Table {LATEST}: {MARKER}", errors=[{"reason": "accessDenied"}]),
    gexc.ServiceUnavailable(f"Backend error {MARKER}"),
    TimeoutError(f"timed out {MARKER}"),
])
def test_refdesk_questions_reports_a_failed_read_in_one_line(tmp_path, monkeypatch, capsys, error):
    code, out, err = run_cli(monkeypatch, capsys, ["questions", "--config", str(three_questions(tmp_path))],
                             LatestBQ(error=error))
    assert code == 1 and out == ""
    assert err.count("\n") == 1 and err.startswith("refdesk questions: reading the answers failed (")
    assert "Traceback" not in err and MARKER not in err
    if isinstance(error, gexc.Forbidden):
        assert "(Forbidden, accessDenied)" in err


@pytest.mark.parametrize(("failure", "line"), [
    # No application-default credentials: building the client fails.
    (lambda: gauth_exc.DefaultCredentialsError(f"Your default credentials were not found {MARKER}"),
     "refdesk questions: no usable Google credentials (DefaultCredentialsError); sign in with gcloud auth "
     "application-default login and try again."),
    # An expired login: the read fails refreshing the token.
    (lambda: LatestBQ(error=gauth_exc.RefreshError(f"Reauthentication is needed {MARKER}")),
     "refdesk questions: no usable Google credentials (RefreshError); sign in with gcloud auth "
     "application-default login and try again."),
    (lambda: LatestBQ(error=requests.ConnectionError(f"Max retries exceeded {MARKER}")),
     "refdesk questions: reading the answers failed (ConnectionError); check the network and try again."),
    (lambda: OSError(f"Network is unreachable {MARKER}"),
     "refdesk questions: reading the answers failed (OSError); check the network and try again."),
])
def test_refdesk_questions_reports_credential_and_network_failures_in_one_line(
    tmp_path, monkeypatch, capsys, failure, line
):
    code, out, err = run_cli(monkeypatch, capsys, ["questions", "--config", str(three_questions(tmp_path))],
                             failure())
    assert code == 1 and out == ""
    assert err == line + "\n"


def test_the_report_orders_answers_by_instant_and_shows_the_choice_label(tmp_path, monkeypatch, capsys):
    """`12:00:00.000001Z` is after `12:00:00Z`, though as text it sorts first; each answer shows its choice label
    beside its id, cleaned like every stored string."""
    path = three_questions(tmp_path)
    revision = load_gateway_config(path).questions[0].revision
    second = NOW.replace(microsecond=0)
    earlier = {**latest_row(1, revision=revision), "timestamp": second, "answer_id": "ans_" + "f" * 24}
    later = {**latest_row(2, revision=revision, choice="keep_zz_privacy_change"),
             "timestamp": second + dt.timedelta(microseconds=1), "answer_id": "ans_" + "0" * 24,
             "choice_label_snapshot": f"{ESC}Keep\u202e ZZ"}
    report = report_mod().build_report(load_gateway_config(path), [earlier, later])
    assert [a["answer_id"] for a in report[0]["answers"]] == [later["answer_id"], earlier["answer_id"]]
    code, out, _ = run_cli(monkeypatch, capsys, ["questions", "--config", str(path)], LatestBQ([earlier, later]))
    assert code == 0 and "\x1b" not in out and "\u202e" not in out
    lines = [line for line in out.splitlines() if line.startswith("  - ")]
    assert lines[0].startswith("  - 2026-10-16T12:00:00.000001Z  keep_zz_privacy_change (Keep ZZ)  ")
    assert lines[1].startswith("  - 2026-10-16T12:00:00Z  geoip_bug_backfill (Label of geoip_bug_backfill)  ")


def test_share_prints_a_data_free_nudge_without_reading_answers(tmp_path, monkeypatch, capsys):
    path = three_questions(tmp_path)
    code, out, err = run_cli(monkeypatch, capsys, ["questions", "--config", str(path), "--share"])  # no client
    assert code == 0
    cfg = load_gateway_config(path)
    question = cfg.questions[0]
    assert f"- {QID}: {question.prompt}" in out and f"Who can answer: {question.who_can_answer}" in out
    assert "review_open_questions" in out and "q_resolved" not in out and "q_dismissed" not in out
    assert "group:" not in out and "Note:" not in out  # audiences go to the maintainer only
    assert f"{QID} is visible only to group:default/marketing, group:default/analytics" in err


def test_refdesk_questions_needs_questions(tmp_path, monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, ["questions", "--config", str(estate(tmp_path, absent=True))])
    assert code == 1 and "no questions are configured" in err


# --- verify-isolation -----------------------------------------------------------------------------------------------

def acme_questions(tmp_path):
    return load_gateway_config(estate(tmp_path))


def question_report(bq, cfg, **kwargs: Any) -> tuple[int, dict[str, Any], list[str]]:
    checks, warnings = vi().question_checks(bq, cfg, **kwargs)
    code, report = vi().summarize(checks, (), warnings)
    return code, report, warnings


def rows(report) -> list[tuple[str, str, str]]:
    return [(c["kind"], c["table"], c["reason"]) for c in report["checks"] if c["status"] != "PASS"]


def test_the_answers_storage_passes_when_only_the_public_view_is_readable(tmp_path):
    cfg = acme_questions(tmp_path)
    bq = IsolationWarehouse({PUBLIC: [PUBLIC]})
    code, report, warnings = question_report(bq, cfg)
    assert code == 0 and warnings == [] and rows(report) == []
    reasons = [(c["kind"], c["table"], c["reason"]) for c in report["checks"]]
    assert reasons == [
        ("questions", f"{PROJECT}.mcp_questions, {PROJECT}.mcp_questions_read", "questions_datasets_unserved"),
        ("questions", PUBLIC, "answers_view_readable"),
        *[("questions", table, "answers_table_denied") for table in PRIVATE],
        *[("gateway", table, "gateway_refused") for table in [PUBLIC, *PRIVATE]],
    ]
    assert all(cfg_.use_query_cache is False for _, cfg_, _ in bq.queries)
    assert [table for _, _, table in bq.queries].count(PUBLIC) == 2  # a dry run and a capped job
    assert MARKER not in json.dumps(report)


@pytest.mark.parametrize("readable", PRIVATE)
def test_a_readable_private_answers_table_fails(tmp_path, readable):
    code, report, _ = question_report(IsolationWarehouse({PUBLIC: [PUBLIC]}, job_readable=[readable]),
                                      acme_questions(tmp_path))
    assert code == 2 and rows(report) == [("questions", readable, "answers_table_readable")]


def test_an_unreadable_public_view_fails(tmp_path):
    code, report, _ = question_report(IsolationWarehouse({}), acme_questions(tmp_path))
    assert code == 2 and rows(report) == [("questions", PUBLIC, "answers_view_unreadable")]


def test_a_missing_public_view_warns_that_stage_2_is_pending(tmp_path):
    missing = gexc.NotFound(f"Not found: Table {PUBLIC} {MARKER}", errors=[{"reason": "notFound"}])
    code, report, warnings = question_report(IsolationWarehouse({}, errors={PUBLIC: missing}),
                                             acme_questions(tmp_path))
    assert code == 0 and rows(report) == []
    assert PUBLIC not in [c["table"] for c in report["checks"] if c["kind"] == "questions"]
    (warning,) = warnings
    assert warning.startswith(f"{PUBLIC} does not exist yet") and "create_question_views = true" in warning
    assert MARKER not in warning


def test_a_missing_public_view_fails_once_stage_2_is_required(tmp_path):
    missing = gexc.NotFound(f"Not found: Table {PUBLIC} {MARKER}", errors=[{"reason": "notFound"}])
    code, report, warnings = question_report(IsolationWarehouse({}, errors={PUBLIC: missing}),
                                             acme_questions(tmp_path), require_views=True)
    assert code == 2 and warnings == []
    assert rows(report) == [("questions", PUBLIC, "answers_view_missing")]
    assert MARKER not in json.dumps(report)


class NotFoundThenDenied(IsolationWarehouse):
    """The public view's dry run reports `notFound`, its job `accessDenied`."""

    def query(self, sql, job_config=None, timeout=None):
        if ".".join(TABLE_IN_SQL.search(sql).groups()) == PUBLIC and job_config.dry_run:
            self.queries.append((sql, job_config, PUBLIC))
            raise gexc.NotFound(f"Not found: Table {PUBLIC} {MARKER}", errors=[{"reason": "notFound"}])
        return super().query(sql, job_config=job_config, timeout=timeout)


def test_a_dry_run_not_found_beside_a_job_denial_is_a_denial_never_stage_2_pending(tmp_path):
    cfg = acme_questions(tmp_path)
    for require in (False, True):
        code, report, warnings = question_report(NotFoundThenDenied({}), cfg, require_views=require)
        assert code == 2 and warnings == []
        assert rows(report) == [("questions", PUBLIC, "answers_view_unreadable")]
        (public,) = [c for c in report["checks"] if c["kind"] == "questions" and c["table"] == PUBLIC]
        assert public["outcome"] == "error/denied"


def test_probe_keeps_each_phases_reason():
    from refdesk.verify_tags import probe

    sql = vi().probe_sql(tuple(PUBLIC.split(".")))
    result = probe(NotFoundThenDenied({}), sql, cap=10**9, purpose="verify_isolation")
    assert result.reasons == ("notFound", "accessDenied")
    missing = gexc.NotFound(f"Not found {MARKER}", errors=[{"reason": "notFound"}])
    result = probe(IsolationWarehouse({}, errors={PUBLIC: missing}), sql, cap=10**9, purpose="verify_isolation")
    assert result.reasons == ("notFound", "notFound")
    result = probe(IsolationWarehouse({PUBLIC: [PUBLIC]}), sql, cap=10**9, purpose="verify_isolation")
    assert result.reasons == ("", "")


def test_an_answers_probe_error_is_indeterminate(tmp_path):
    broken = gexc.InternalServerError(f"boom {MARKER}", errors=[{"reason": "backendError"}])
    code, report, _ = question_report(IsolationWarehouse({PUBLIC: [PUBLIC]}, errors={PRIVATE[1]: broken}),
                                      acme_questions(tmp_path))
    assert code == 1 and rows(report) == [("questions", PRIVATE[1], "probe_error")]


def test_a_served_questions_dataset_fails(tmp_path):
    cfg = copy.copy(acme_questions(tmp_path))  # the loader refuses this; the check holds without it
    object.__setattr__(cfg, "allowed_datasets", (*cfg.allowed_datasets, (PROJECT, "mcp_questions_read")))
    code, report, _ = question_report(IsolationWarehouse({PUBLIC: [PUBLIC]}), cfg)
    assert code == 2
    assert ("questions", f"{PROJECT}.mcp_questions_read", "questions_dataset_served") in rows(report)


def test_cli_checks_the_answers_storage_with_questions_or_the_flag(tmp_path, monkeypatch, capsys):
    (tmp_path / "views").mkdir()
    views_only = _config(tmp_path / "views")  # no questions; billing project acme-refdesk
    estate_path = estate(tmp_path / "questions")
    own_public = "acme-refdesk.mcp_questions_read.v_question_answers_public"

    def kinds(path, *extra) -> list[str]:
        bq = IsolationWarehouse({VIEW: [HASH1], own_public: [own_public], PUBLIC: [PUBLIC]})
        _, out, _ = run_cli(monkeypatch, capsys, ["verify-isolation", "--config", str(path), "--json", *extra], bq)
        return [c["kind"] for c in json.loads(out)["checks"]]

    assert "questions" not in kinds(views_only, "--view", "serving.v_orders")
    assert kinds(views_only, "--view", "serving.v_orders", "--check-questions").count("questions") == 6
    assert kinds(views_only, "--view", "serving.v_orders", "--require-question-views").count("questions") == 6
    assert kinds(estate_path).count("questions") == 6


def test_cli_require_question_views_fails_a_stage_1_deployment(tmp_path, monkeypatch, capsys):
    path = estate(tmp_path)
    missing = gexc.NotFound(f"Not found: Table {PUBLIC} {MARKER}", errors=[{"reason": "notFound"}])

    def verify(*extra: str) -> tuple[int, dict[str, Any]]:
        bq = IsolationWarehouse({}, errors={PUBLIC: missing})
        code, out, _ = run_cli(monkeypatch, capsys, ["verify-isolation", "--config", str(path), "--json", *extra], bq)
        return code, json.loads(out)

    code, report = verify()
    assert PUBLIC not in [c["table"] for c in report["checks"] if c["kind"] == "questions"]
    code_required, report_required = verify("--require-question-views")
    assert code_required == 2
    assert ("questions", PUBLIC, "answers_view_missing") in rows(report_required)
