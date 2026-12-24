"""notify-question-resolved: newly resolved questions between two commits, verified respondents, data-free DMs."""
from __future__ import annotations

import email.message
import http.client as http_client
import json
import os
import shutil
import urllib.error
import urllib.parse
from collections import Counter

import pytest
import yaml
from google.api_core.exceptions import Forbidden, NotFound
from google.auth.exceptions import RefreshError

from refdesk import notify, notify_questions
from test_spec import ACME, Estate, _git
from test_triage_live import FakeBigQuery

TOKEN = "xoxb-test-token-value"
QA, QB, QC, QD, QE = "q_alpha_spike", "q_bravo_gap", "q_charlie_mix", "q_delta_open", "q_echo_late"
# Authored free text that must never reach a message, an output or an error.
PROMPT = "PROMPT-SENTINEL: did the GeoIP refresh on Oct 5 move country ZZ to 19% of net revenue?"
SUMMARY = "SUMMARY-SENTINEL: backfilled Oct 5-13 from ERP billing country."
LABEL = "LABEL-SENTINEL edge GeoIP bug"
GLOSSARY = "GLOSSARY-SENTINEL fallback country code"
FACT = "FACT-SENTINEL share rose from 2.1% to 19.4%"
SENTINELS = ("SENTINEL", "GeoIP", "ERP", "@", "example.com", TOKEN)
VIEW = "acme-analytics-mcp.mcp_questions.v_question_respondents"


def entry(question_id: str, status: str = "open", **extra) -> dict:
    doc = {
        "id": question_id, "status": status, "created_at": "2026-10-16", "owner": "group:default/analytics",
        "audience_groups": ["group:default/marketing"], "tables": ["curated_mart.orders_daily"], "issue": 112,
        "prompt": PROMPT, "context": {"glossary": [{"term": "ZZ", "meaning": GLOSSARY}]},
        "evidence": {"facts": [{"statement": FACT, "certainty": "confirmed", "as_of_date": "2026-10-16"}]},
        "choices": [
            {"id": "geoip_bug_backfill", "label": LABEL, "what_it_changes": "Analytics backfills orders_daily."},
            {"id": "keep_zz", "label": "Keep ZZ", "what_it_changes": "Document ZZ in the contract."},
        ],
        "allow_other": True,
    }
    if status == "resolved":
        doc["resolution"] = {
            "decided_at": "2026-10-18", "decided_by": "group:default/analytics", "chosen_choice_id": "geoip_bug_backfill",
            "summary": SUMMARY, "answer_ids": ["ans_9c4e7a12f08b31d6a1b2c3d4"],
            "changed_refs": ["dataset:commerce/orders_daily", "issue:112"],
        }
    if status == "dismissed":
        doc["dismissal_reason"] = "Superseded by another question."
    for key, value in extra.items():
        if key == "resolution":
            doc["resolution"].update(value)
        else:
            doc[key] = value
    return doc


@pytest.fixture
def estate(tmp_path) -> Estate:
    repo = tmp_path / "repo"
    root = repo / "estate"
    shutil.copytree(ACME, root, ignore=shutil.ignore_patterns("questions.yaml"))
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return Estate(repo=repo, estate=root, base=_git(repo, "rev-parse", "HEAD"))


def write(estate: Estate, *entries: dict) -> None:
    doc = {"refdesk_questions_version": 1, "entries": list(entries)}
    (estate.estate / "questions.yaml").write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))


def commit(estate: Estate, *entries: dict) -> str:
    write(estate, *entries)
    return estate.commit()


class FakeSlack:
    """Slack's Web API: `users` maps an address (any case) to a user id; others get users_not_found."""

    def __init__(self, users=None, *, lookup=None, post_ok=True):
        self.users = {k.casefold(): v for k, v in (users or {}).items()}
        self.lookup = lookup
        self.post_ok = post_ok
        self.calls = []

    def __call__(self, method, url, *, headers, body=None):
        self.calls.append((method, url, headers, body))
        if url == notify.SLACK_API + "users.lookupByEmail":
            if self.lookup is not None:
                return self.lookup
            email = urllib.parse.parse_qs(body.decode())["email"][0]
            user_id = self.users.get(email.casefold())
            if user_id is None:
                return 200, b'{"ok": false, "error": "users_not_found"}'
            return 200, json.dumps({"ok": True, "user": {"id": user_id}}).encode()
        if url == notify.SLACK_API + "chat.postMessage":
            return 200, json.dumps({"ok": self.post_ok}).encode()
        raise AssertionError(f"unexpected request to {url}")

    def lookups(self) -> list[str]:
        return [urllib.parse.parse_qs(c[3].decode())["email"][0] for c in self.calls if c[1].endswith("lookupByEmail")]

    def posts(self) -> list[dict]:
        return [json.loads(c[3]) for c in self.calls if c[1].endswith("chat.postMessage")]


class NoBigQuery:
    def query(self, *args, **kwargs):
        raise AssertionError("BigQuery must not be read")


def run(estate: Estate, **kwargs):
    kwargs.setdefault("base", estate.base)
    return notify_questions.notify_question_resolved(estate.gateway, **kwargs)


def expected_text(question_id: str = QA, *, link: str = "<https://github.com/acme/commerce-estate/issues/112|#112>") -> str:
    return (
        f"A question you answered through Refdesk has been resolved: `{question_id}`.\n"
        "Decision: `geoip_bug_backfill`\n"
        "Changed: `dataset:commerce/orders_daily`, `issue:112`\n"
        f"Issue: {link}\n"
        "Thank you for answering. Ask your data team for the details."
    )


# ---------------------------------------------------------------------------
# Which questions count as newly resolved
# ---------------------------------------------------------------------------


def test_only_questions_newly_resolved_at_head_count(estate):
    base = commit(estate, entry(QA), entry(QB, "resolved"), entry(QC), entry(QD))
    head = commit(
        estate,
        entry(QA, "resolved"),                                         # open -> resolved: new
        entry(QB, "resolved", resolution={"summary": "Edited later."}),  # already resolved, edited: not new
        entry(QC, "dismissed"),                                        # dismissed: never a resolution
        entry(QD),                                                     # still open
        entry(QE, "resolved"),                                         # added already resolved: new
    )
    diff = notify_questions.newly_resolved_questions(estate.gateway, base=base, head=head)
    assert [e.id for e in diff.resolved] == [QA, QE]
    assert (diff.base_sha, diff.head_sha) == (base, head)


def test_reopened_then_resolved_is_new_again_but_never_twice(estate):
    first = commit(estate, entry(QA, "resolved"))
    reopened = commit(estate, entry(QA))
    again = commit(estate, entry(QA, "resolved", resolution={"chosen_choice_id": "keep_zz"}))

    def ids(base, head):
        return [e.id for e in notify_questions.newly_resolved_questions(estate.gateway, base=base, head=head).resolved]

    assert ids(estate.base, first) == [QA]   # questions.yaml absent at the base: every resolved entry is new
    assert ids(first, reopened) == []
    assert ids(reopened, again) == [QA]
    assert ids(first, again) == []           # resolved at both ends: a later push announces nothing again


def test_all_zero_base_needs_allow_initial(estate):
    commit(estate, entry(QA, "resolved"), entry(QB))
    with pytest.raises(notify.NotifyRefused, match="allow-initial"):
        notify_questions.newly_resolved_questions(estate.gateway, base="0" * 40)
    diff = notify_questions.newly_resolved_questions(estate.gateway, base="0" * 64, allow_initial=True)
    assert diff.base_sha is None and [e.id for e in diff.resolved] == [QA]


@pytest.mark.parametrize("ref", ["--upload-pack=x", "-h", "", "HEAD\n", "1234567890abcdef1234567890abcdef12345678"])
@pytest.mark.parametrize("which", ["base", "head"])
def test_bad_or_missing_commits_fail_closed(estate, ref, which):
    commit(estate, entry(QA, "resolved"))
    kwargs = {"base": ref} if which == "base" else {"base": estate.base, "head": ref}
    with pytest.raises(notify.NotifyError):
        notify_questions.newly_resolved_questions(estate.gateway, **kwargs)


def test_only_git_objects_are_read_never_the_working_tree(estate, monkeypatch):
    head = commit(estate, entry(QA, "resolved"))
    # An uncommitted questions.yaml resolving more, and a checkout config pointing elsewhere, change nothing.
    write(estate, entry(QA, "resolved"), entry(QB, "resolved"))
    estate.edit("gateway.yaml", lambda t: t.replace("acme-analytics-mcp", "checkout-billing")
                + "\nquestions:\n  dataset: checkout_answers\n  read_dataset: checkout_answers_read\n")
    for var in ("REFDESK_BILLING_PROJECT", "REFDESK_LOCATION"):
        monkeypatch.delenv(var, raising=False)
    bq = FakeBigQuery([])
    result = run(estate, head=head, dry_run=True, bq_client=bq)
    assert result["question_ids"] == [QA]
    assert f"`{VIEW}`" in bq.calls[0][0]
    # Removing the working-tree file entirely changes nothing either.
    (estate.estate / "questions.yaml").unlink()
    assert run(estate, head=head, dry_run=True, bq_client=FakeBigQuery([]))["question_ids"] == [QA]


def test_respondents_are_read_with_the_head_commits_dataset_and_billing_project(estate, monkeypatch):
    for var in ("REFDESK_BILLING_PROJECT", "REFDESK_LOCATION"):
        monkeypatch.delenv(var, raising=False)
    estate.edit("gateway.yaml", lambda t: t + "\nquestions:\n  dataset: answers_private\n  read_dataset: answers_read\n")
    commit(estate, entry(QA, "resolved"))
    bq = FakeBigQuery([])
    run(estate, dry_run=True, bq_client=bq)
    assert "`acme-analytics-mcp.answers_private.v_question_respondents`" in bq.calls[0][0]
    bq = FakeBigQuery([])
    run(estate, dry_run=True, bq_client=bq, billing_project="override-billing")
    assert "`override-billing.answers_private.v_question_respondents`" in bq.calls[0][0]
    with pytest.raises(notify.NotifyError, match="valid GCP project ID"):
        run(estate, dry_run=True, bq_client=NoBigQuery(), billing_project="Bad_Project")


# ---------------------------------------------------------------------------
# Invalid questions.yaml: field path and reason code, never the file's text
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("text", "problem"), [
    (None, "(field entries/0/prompt: email)"),
    ("refdesk_questions_version: 1\nentries:\n  - id: q_x\n    token: [unclosed sk-SECRETSECRETSECRETSECRET\n",
     "(yaml_syntax at line 5)"),
    ("refdesk_questions_version: 1\nentries: []\nentries: []\n", "(yaml_syntax at line 3)"),
    ("refdesk_questions_version: 1\nentries:\n  - issue: 0112\n", "(ambiguous_number at line 3)"),
    (b"\xff\xfe", "(not_utf8)"),
])
def test_invalid_questions_yaml_is_reported_without_its_text(estate, text, problem):
    if text is None:
        commit(estate, entry(QA, "resolved", prompt="Ask zoe@acme.example whether the GeoIP refresh moved ZZ?"))
    else:
        path = estate.estate / "questions.yaml"
        path.write_bytes(text) if isinstance(text, bytes) else path.write_text(text)
        estate.commit()
    with pytest.raises(notify.NotifyError) as exc:
        notify_questions.newly_resolved_questions(estate.gateway, base=estate.base)
    message = str(exc.value)
    assert problem in message and message.endswith("Nothing was sent."), message
    for leaked in ("zoe", "acme.example", "SECRET", "0112", "GeoIP"):
        assert leaked not in message


def test_invalid_base_questions_yaml_is_an_error_too(estate):
    (estate.estate / "questions.yaml").write_text("refdesk_questions_version: 1\nentries:\n  - id: Bad Id\n")
    base = estate.commit()
    commit(estate, entry(QA, "resolved"))
    with pytest.raises(notify.NotifyError, match=r"at [0-9a-f]{12} is invalid \(field entries/0"):
        notify_questions.newly_resolved_questions(estate.gateway, base=base)


@pytest.mark.parametrize(("changes", "problem"), [
    ({"prompt": "Is the token sk-ABCDEFGHIJKLMNOPQRSTUVWX from the edge config still in use?"}, "entries/0/prompt: secret"),
    ({"who_can_answer": "Web Ops \u202e lead"}, "entries/0/who_can_answer: control_char"),
    ({"prompt": "x" * 301}, "entries/0/prompt: maxLength"),
    ({"surprise": "zoe@acme.example"}, "entries/0: additionalProperties"),
    ({"created_at": "2026-02-30"}, "entries/0/created_at: not_a_date"),
    ({"choices": [{"id": "same", "label": "A", "what_it_changes": "A"},
                  {"id": "same", "label": "B", "what_it_changes": "B"}]}, "entries/0/choices: duplicate_id"),
    ({"evidence": {"tables": [{"id": "tbl", "title": "T", "as_of_date": "2026-10-16", "source_note": "n",
                               "columns": ["a", "b"], "rows": [["zoe@acme.example"]]}]}},
     "entries/0/evidence/tables/0/rows/0/0: email"),
    ({"resolution": {"chosen_choice_id": "no_such_choice"}}, "entries/0/resolution/chosen_choice_id: unknown_choice"),
    ({"context": {"glossary": [{"term": f"t{i}", "meaning": "\u00e9" * 200} for i in range(10)]},
      "evidence": {"facts": [{"statement": "\u00e9" * 240, "certainty": "likely", "as_of_date": "2026-10-16"}
                             for _ in range(8)]}},
     "entries/0: authored_budget"),
])
def test_every_invalid_field_is_named_by_path_and_code_only(changes, problem):
    doc = entry(QA, "resolved", **{k: v for k, v in changes.items() if k != "resolution"})
    doc["resolution"].update(changes.get("resolution", {}))
    data = yaml.safe_dump({"refdesk_questions_version": 1, "entries": [doc]}, allow_unicode=True).encode()
    with pytest.raises(notify.NotifyError) as exc:
        notify_questions._parse_questions_bytes(data, "questions.yaml at 0123456789ab")
    message = str(exc.value)
    assert message == f"questions.yaml at 0123456789ab is invalid (field {problem}). Nothing was sent.", message


# ---------------------------------------------------------------------------
# Refusals and short-circuits
# ---------------------------------------------------------------------------


def test_more_newly_resolved_than_max_posts_refuses_before_any_read(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"), entry(QB, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = FakeSlack()
    with pytest.raises(notify.NotifyRefused, match="2 newly resolved questions exceed --max-posts 1"):
        run(estate, max_posts=1, bq_client=NoBigQuery(), http=slack)
    assert slack.calls == []


def test_nothing_newly_resolved_reads_and_sends_nothing(estate, monkeypatch):
    monkeypatch.delenv("SLACK_BOT_TOKEN", raising=False)  # not even the token is needed
    base = commit(estate, entry(QA, "resolved"))
    commit(estate, entry(QA, "resolved", resolution={"summary": "Edited."}), entry(QB))
    slack = FakeSlack()
    result = run(estate, base=base, bq_client=NoBigQuery(), http=slack)
    assert result["status"] == "sent" and result["resolved_questions"] == 0 and result["question_ids"] == []
    assert (result["recipients_found"], result["dms_sent"], result["dms_failed"]) == (0, 0, 0)
    assert slack.calls == []


def test_too_many_respondent_rows_refuses_everything(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    monkeypatch.setattr(notify_questions, "MAX_RESPONDENT_ROWS", 2)
    rows = [{"question_id": QA, "requester_email": f"r{i}@example.com"} for i in range(3)]
    slack = FakeSlack({"r0@example.com": "U0000AAAA"})
    with pytest.raises(notify.NotifyRefused, match="More than 2 respondent rows"):
        run(estate, bq_client=FakeBigQuery(rows), http=slack)
    assert slack.calls == []


def test_missing_token_fails_before_reading_respondents(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"))
    monkeypatch.delenv("NOPE", raising=False)
    with pytest.raises(notify.NotifyError, match="NOPE"):
        run(estate, slack_token_env="NOPE", bq_client=NoBigQuery(), http=FakeSlack())
    with pytest.raises(notify.NotifyError, match="must name an environment variable"):
        run(estate, slack_token_env="A-B", bq_client=NoBigQuery(), http=FakeSlack(), dry_run=True)


# ---------------------------------------------------------------------------
# Reading respondents
# ---------------------------------------------------------------------------


def test_respondents_query_is_parameterized_uncached_and_byte_capped(estate):
    commit(estate, entry(QA, "resolved"), entry(QE, "resolved"))
    bq = FakeBigQuery([])
    run(estate, dry_run=True, bq_client=bq)
    ((sql, job_config, timeout),) = bq.calls
    assert sql == (
        f"SELECT question_id, requester_email\nFROM `{VIEW}`\nWHERE question_id IN UNNEST(@question_ids)\n"
        f"ORDER BY question_id, requester_email\nLIMIT {notify_questions.MAX_RESPONDENT_ROWS + 1}"
    )
    assert job_config.use_query_cache is False and job_config.use_legacy_sql is False
    assert job_config.maximum_bytes_billed == 2**30  # triage.max_bytes_billed_gib, default 1
    (parameter,) = job_config.query_parameters
    assert (parameter.name, parameter.array_type, parameter.values) == ("question_ids", "STRING", [QA, QE])
    assert timeout == 30 and bq.result_timeouts == [30]


@pytest.mark.parametrize(("error", "expected"), [
    (NotFound("Not found: Table x for alice@example.com"), "`mcp_questions.v_question_respondents` not found"),
    (Forbidden("Access Denied: alice@example.com", errors=[{"reason": "accessDenied"}]), "(Forbidden, accessDenied)"),
    (RefreshError("token for alice@example.com expired"), "No usable Google credentials (RefreshError)"),
    (TimeoutError("alice@example.com"), "(TimeoutError); check the network"),
    (OSError("connection reset for alice@example.com"), "(OSError); check the network"),
])
def test_failed_respondent_reads_are_one_line_errors_without_details(estate, monkeypatch, capsys, error, expected):
    from refdesk import cli

    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = FakeSlack()
    with pytest.raises(notify.NotifyError) as exc:
        run(estate, bq_client=FakeBigQuery(error), http=slack)
    assert expected in str(exc.value) and "alice" not in str(exc.value)
    assert slack.calls == []
    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery(error))
    with pytest.raises(SystemExit) as code:
        cli.main(["notify-question-resolved", "--config", str(estate.gateway), "--base", estate.base])
    captured = capsys.readouterr()
    assert code.value.code == 1 and captured.out == ""
    assert captured.err.startswith("Error: ") and captured.err.count("\n") == 1 and "alice" not in captured.err
    assert "Traceback" not in captured.err


def test_client_construction_failure_is_an_error(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"))

    def broken(**kwargs):
        raise RuntimeError("credentials file /secret/path.json")

    monkeypatch.setattr(notify_questions.bigquery, "Client", broken)
    with pytest.raises(notify.NotifyError) as exc:
        run(estate, dry_run=True)
    assert "RuntimeError" in str(exc.value) and "/secret" not in str(exc.value)


# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------


def _rows():
    return [
        {"question_id": QA, "requester_email": "alice@example.com"},
        {"question_id": QA, "requester_email": "ALICE@example.com"},       # same address: one recipient
        {"question_id": QA, "requester_email": "bob@example.com"},
        {"question_id": QA, "requester_email": "bob.work@example.com"},    # another address of bob's Slack user
        {"question_id": QA, "requester_email": "carol@example.com"},       # no Slack user
        {"question_id": QA, "requester_email": "not an address"},
        {"question_id": QB, "requester_email": "dave@example.com"},        # not newly resolved: never told
        {"question_id": QE, "requester_email": "alice@example.com"},       # a second question: a second DM
    ]


SLACK_USERS = {"alice@example.com": "U0000ALICE", "bob@example.com": "U00000BOB", "bob.work@example.com": "U00000BOB",
               "dave@example.com": "U0000DAVE"}


def test_dms_go_once_per_slack_user_and_question(estate, monkeypatch):
    base = commit(estate, entry(QA), entry(QB, "resolved"))
    commit(estate, entry(QA, "resolved"), entry(QB, "resolved"), entry(QE, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = FakeSlack(SLACK_USERS)
    result = run(estate, base=base, bq_client=FakeBigQuery(_rows()), http=slack)
    assert result == {
        "status": "sent", "base": base, "head": result["head"], "resolved_questions": 2, "question_ids": [QA, QE],
        "respondent_rows": 8, "recipients_found": 5, "dms_sent": 3, "dms_skipped": 2, "dms_failed": 0,
        "dms_not_attempted": 0,
        "reasons": {"dropped_question_mismatch": 1, "dropped_invalid_address": 1, "no_slack_user": 1,
                    "duplicate_slack_user": 1, "lookup_failed": 0, "post_failed": 0, "rate_limited": 0,
                    "changed_refs_omitted": 0, "issue_link_omitted": 0},
    }
    # Each address is looked up once, across questions, and every lookup comes before the first post.
    assert slack.lookups() == ["alice@example.com", "bob@example.com", "bob.work@example.com", "carol@example.com"]
    assert [c[1].rsplit("/", 1)[1] for c in slack.calls] == ["users.lookupByEmail"] * 4 + ["chat.postMessage"] * 3
    assert [(p["channel"], p["text"]) for p in slack.posts()] == [
        ("U0000ALICE", expected_text(QA)), ("U00000BOB", expected_text(QA)), ("U0000ALICE", expected_text(QE)),
    ]
    for _, url, headers, body in slack.calls:
        assert "@" not in url and headers["Authorization"] == f"Bearer {TOKEN}"
    for post in slack.posts():
        assert {k: post[k] for k in ("parse", "unfurl_links", "unfurl_media")} == {
            "parse": "none", "unfurl_links": False, "unfurl_media": False,
        }
    assert "dave" not in json.dumps(slack.lookups())


def test_messages_are_data_free(estate, monkeypatch, capsys):
    from refdesk import cli

    commit(estate, entry(QA, "resolved", resolution={"chosen_choice_id": "__other__", "changed_refs": [
        "dataset:commerce/orders_daily", "see the GeoIP incident note", "pr:acme/estate#45", "<!channel>",
    ]}))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = FakeSlack(SLACK_USERS)
    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery(_rows()[:1]))
    real = notify_questions.notify_question_resolved
    monkeypatch.setattr(notify_questions, "notify_question_resolved", lambda *a, **k: real(*a, **{**k, "http": slack}))
    with pytest.raises(SystemExit) as exc:
        cli.main(["notify-question-resolved", "--config", str(estate.gateway), "--base", estate.base, "--format", "json"])
    captured = capsys.readouterr()
    assert exc.value.code == 0, captured.err
    (post,) = slack.posts()
    assert post["text"] == (
        f"A question you answered through Refdesk has been resolved: `{QA}`.\n"
        "Decision: Other (not one of the listed choices)\n"
        "Changed: `dataset:commerce/orders_daily`, `pr:acme/estate#45`\n"
        "Issue: <https://github.com/acme/commerce-estate/issues/112|#112>\n"
        "Thank you for answering. Ask your data team for the details."
    )
    assert json.loads(captured.out)["reasons"]["changed_refs_omitted"] == 2
    payloads = json.dumps(slack.posts())
    for leaked in (*SENTINELS, "Superseded", "group:default", "channel>"):
        assert leaked not in payloads, leaked
        assert leaked not in captured.out + captured.err, leaked


def test_a_failed_lookup_stops_every_dm_and_exits_nonzero(estate, monkeypatch, capsys):
    from refdesk import cli

    commit(estate, entry(QA, "resolved"), entry(QE, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = FakeSlack(lookup=(200, b'{"ok": false, "error": "invalid_auth"}'))
    real = notify_questions.notify_question_resolved
    monkeypatch.setattr(notify_questions, "notify_question_resolved", lambda *a, **k: real(*a, **{**k, "http": slack}))
    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery(_rows()))
    with pytest.raises(SystemExit) as exc:
        cli.main(["notify-question-resolved", "--config", str(estate.gateway), "--base", estate.base, "--format", "json"])
    output = capsys.readouterr().out
    assert exc.value.code == 1
    result = json.loads(output)
    assert result["status"] == "partial_failure" and result["dms_failed"] == 0 and result["dms_sent"] == 0
    assert result["reasons"]["lookup_failed"] == 1 and "@" not in output
    assert result["dms_not_attempted"] == result["recipients_found"] == 5
    assert_dm_counts_add_up(result)
    assert len(slack.calls) == 1  # nobody else was looked up


def test_a_failed_post_is_counted_and_fails_the_run(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    result = run(estate, bq_client=FakeBigQuery(_rows()[:1]), http=FakeSlack(SLACK_USERS, post_ok=False))
    assert result["status"] == "partial_failure" and (result["dms_failed"], result["reasons"]["post_failed"]) == (1, 1)


def test_dry_run_reads_respondents_but_sends_nothing_and_needs_no_token(estate, monkeypatch, capsys):
    from refdesk import cli

    commit(estate, entry(QA, "resolved"))
    monkeypatch.delenv("SLACK_BOT_TOKEN", raising=False)
    slack = FakeSlack(SLACK_USERS)
    bq = FakeBigQuery(_rows())
    result = run(estate, dry_run=True, bq_client=bq, http=slack)
    assert slack.calls == [] and len(bq.calls) == 1
    assert result["status"] == "dry_run" and result["recipients_found"] == 4 and result["dms_sent"] == 0
    assert result["messages"] == [{"question_id": QA, "text": expected_text(QA)}]
    assert "example.com" not in json.dumps(result)

    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery(_rows()))
    with pytest.raises(SystemExit) as exc:
        cli.main(["notify-question-resolved", "--config", str(estate.gateway), "--base", estate.base, "--dry-run"])
    captured = capsys.readouterr()
    assert exc.value.code == 0
    assert captured.out.startswith("notify-question-resolved: dry_run\n")
    assert f"resolved questions: 1 ({QA})" in captured.out and "recipients found: 4 (from 8 respondent rows)" in captured.out
    assert "reasons: dropped_question_mismatch=2, dropped_invalid_address=1" in captured.out
    assert f"Message for {QA}:\n  A question you answered through Refdesk has been resolved: `{QA}`." in captured.out
    for leaked in SENTINELS:
        assert leaked not in captured.out + captured.err


def test_cli_exit_codes_and_token_flag_alias(estate, monkeypatch, capsys):
    from refdesk import cli

    commit(estate, entry(QA, "resolved"), entry(QE, "resolved"))
    monkeypatch.setenv("MY_BOT", TOKEN)
    slack = FakeSlack(SLACK_USERS)
    real = notify_questions.notify_question_resolved
    monkeypatch.setattr(notify_questions, "notify_question_resolved", lambda *a, **k: real(*a, **{**k, "http": slack}))
    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery(_rows()))

    def main(*args):
        with pytest.raises(SystemExit) as exc:
            cli.main(["notify-question-resolved", "--config", str(estate.gateway), *args])
        captured = capsys.readouterr()
        return exc.value.code, captured.out + captured.err

    code, output = main("--base", estate.base, "--slack-bot-token-env", "MY_BOT")
    assert code == 0 and "DMs: 3 sent, 2 skipped, 0 failed" in output
    assert TOKEN not in output and "@" not in output
    assert main("--base", "0" * 40)[0] == 2
    assert main("--base", estate.base, "--max-posts", "1")[0] == 2
    assert main("--base", "1" * 40, "--dry-run")[0] == 1
    code, output = main("--base", estate.base, "--slack-token-env", "UNSET_TOKEN_VAR")
    assert code == 1 and "UNSET_TOKEN_VAR" in output


@pytest.mark.parametrize("url", [
    "http://git.acme.example/estate",
    "https://user:pw@git.acme.example/estate",
    "https://git.acme.example/estate?x=1",
    "https://git.acme.example/estate#top",
    "https://git.acme.example/est ate",
    "https://git.acme.example/estate|evil",
    "https://git.acme.example/<!channel>",
    "javascript:alert(1)",
    " https://git.acme.example/estate",
    "https://",
])
def test_repo_url_must_be_a_plain_https_url(estate, url):
    commit(estate, entry(QA, "resolved"))
    with pytest.raises(notify.NotifyError, match="--repo-url must be an https:// repository URL"):
        run(estate, dry_run=True, bq_client=NoBigQuery(), repo_url=url)


def test_repo_url_and_issue_repo_set_the_issue_link(estate):
    commit(estate, entry(QA, "resolved"))
    result = run(estate, dry_run=True, bq_client=FakeBigQuery([]), repo_url="https://git.acme.example:8443/data/estate/")
    assert result["messages"][0]["text"] == expected_text(link="<https://git.acme.example:8443/data/estate/issues/112|#112>")
    estate.edit("gateway.yaml", lambda t: t.replace('issue_repo: "acme/commerce-estate"', 'issue_repo: ""'))
    commit(estate, entry(QA, "resolved"))
    assert run(estate, dry_run=True, bq_client=FakeBigQuery([]))["messages"][0]["text"] == expected_text(link="#112")


def test_secret_shaped_repository_links_are_never_rendered_or_echoed(estate):
    commit(estate, entry(QA, "resolved"))
    with pytest.raises(notify.NotifyError, match="--repo-url must be an https:// repository URL") as exc:
        run(estate, dry_run=True, bq_client=NoBigQuery(), repo_url=f"https://git.acme.example/data/{TOKEN}")
    assert TOKEN not in str(exc.value)
    estate.edit("gateway.yaml", lambda t: t.replace('issue_repo: "acme/commerce-estate"', f'issue_repo: "acme/{TOKEN}"'))
    commit(estate, entry(QA, "resolved"))
    result = run(estate, dry_run=True, bq_client=FakeBigQuery([]))
    assert result["messages"][0]["text"] == expected_text(link="#112")
    assert result["reasons"]["issue_link_omitted"] == 1 and TOKEN not in json.dumps(result)


def test_only_known_changed_ref_kinds_are_named(estate):
    commit(estate, entry(QA, "resolved", resolution={"changed_refs": [
        "model:orders_daily_v2", "column:orders_daily.country", "note:call-the-analyst", "url:https", "phone:5551234567",
    ]}))
    result = run(estate, dry_run=True, bq_client=FakeBigQuery([]))
    assert "\nChanged: `model:orders_daily_v2`, `column:orders_daily.country`\n" in result["messages"][0]["text"]
    assert result["reasons"]["changed_refs_omitted"] == 3
    for leaked in ("note:", "url:", "phone:", "5551234567"):
        assert leaked not in json.dumps(result)


def test_deeply_nested_questions_yaml_is_a_one_line_error(estate, monkeypatch):
    (estate.estate / "questions.yaml").write_text(
        "refdesk_questions_version: 1\nentries: " + "[" * 400 + "]" * 400 + "\n"
    )
    estate.commit()
    with pytest.raises(notify.NotifyError, match=r" is invalid \(too_deep\)\. Nothing was sent\.$"):
        notify_questions.newly_resolved_questions(estate.gateway, base=estate.base)

    def deep(doc, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(notify_questions.questions_mod, "parse_questions", deep)
    data = yaml.safe_dump({"refdesk_questions_version": 1, "entries": [entry(QA)]}).encode()
    with pytest.raises(notify.NotifyError, match=r"^q at 0123 is invalid \(too_deep\)\. Nothing was sent\.$"):
        notify_questions._parse_questions_bytes(data, "q at 0123")


def test_a_deeply_nested_gateway_yaml_at_head_is_a_one_line_error(estate):
    # The first read of the head gateway.yaml (its layout, before the config loads) meets the YAML parser's recursion.
    estate.gateway.write_text("server:\n  instructions: " + "[" * 5000 + "]" * 5000 + "\n")
    head = estate.commit()
    with pytest.raises(
        notify.NotifyError, match=r"^estate/gateway\.yaml at the head commit is nested too deeply\. Nothing was sent\.$"
    ):
        with notify.config_at_commit(estate.gateway, head):
            pass


# ---------------------------------------------------------------------------
# Which billing project and which repository
# ---------------------------------------------------------------------------


def test_the_committed_billing_project_wins_over_the_environment(estate, monkeypatch, capsys):
    from refdesk import cli

    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "acme-alternate")  # ambient: never used by this command
    monkeypatch.setenv("REFDESK_LOCATION", "asia-northeast1")
    clients: list[dict] = []
    reads: list[FakeBigQuery] = []

    def client(**kwargs):
        clients.append(kwargs)
        reads.append(FakeBigQuery([]))
        return reads[-1]

    monkeypatch.setattr(notify_questions.bigquery, "Client", client)
    run(estate, dry_run=True)
    run(estate, dry_run=True, billing_project="acme-override")
    for argv in ([], ["--billing-project", "acme-cli-override"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(["notify-question-resolved", "--config", str(estate.gateway), "--base", estate.base, "--dry-run",
                      *argv])
        assert exc.value.code == 0, capsys.readouterr().err
    assert clients == [
        {"project": "acme-analytics-mcp", "location": "EU"}, {"project": "acme-override", "location": "EU"},
        {"project": "acme-analytics-mcp", "location": "EU"}, {"project": "acme-cli-override", "location": "EU"},
    ]
    assert [read.calls[0][0].split("`")[1] for read in reads] == [
        VIEW, "acme-override.mcp_questions.v_question_respondents", VIEW,
        "acme-cli-override.mcp_questions.v_question_respondents",
    ]
    assert os.environ["REFDESK_BILLING_PROJECT"] == "acme-alternate"  # the environment is left as it was


def _second_repo(tmp_path) -> Estate:
    repo = tmp_path / "other"
    root = repo / "estate"
    shutil.copytree(ACME, root, ignore=shutil.ignore_patterns("questions.yaml"))
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return Estate(repo=repo, estate=root, base=_git(repo, "rev-parse", "HEAD"))


@pytest.mark.parametrize("target", ["estate", "repo"])
def test_a_symlinked_directory_inside_the_repository_cannot_select_another_repository(estate, tmp_path, target):
    other = _second_repo(tmp_path)
    commit(estate, entry(QA, "resolved"))
    commit(other, entry(QB, "resolved"))
    link = estate.repo / "linked"
    link.symlink_to(other.estate if target == "estate" else other.repo, target_is_directory=True)
    config = link / "gateway.yaml" if target == "estate" else link / "estate" / "gateway.yaml"
    with pytest.raises(notify.NotifyError, match="symlinked directory inside the repository"):
        notify_questions.newly_resolved_questions(config, base="HEAD~1")
    with pytest.raises(notify.NotifyError, match="symlinked directory inside the repository"):
        notify_questions.notify_question_resolved(config, base="HEAD~1", dry_run=True, bq_client=NoBigQuery())


def test_a_symlink_above_the_repository_and_a_missing_estate_directory_still_work(estate, tmp_path):
    head = commit(estate, entry(QA, "resolved"))
    alias = tmp_path / "alias"
    alias.symlink_to(estate.repo, target_is_directory=True)
    diff = notify_questions.newly_resolved_questions(alias / "estate" / "gateway.yaml", base=estate.base)
    assert [e.id for e in diff.resolved] == [QA]
    # The estate directory gone from the checkout: git objects are read at the path as written.
    shutil.move(estate.estate, tmp_path / "moved-away")
    result = run(estate, head=head, dry_run=True, bq_client=FakeBigQuery([]))
    assert result["question_ids"] == [QA] and result["messages"][0]["text"] == expected_text(QA)
    with pytest.raises(notify.NotifyError, match="not inside a git repository"):
        notify_questions.newly_resolved_questions(tmp_path / "moved-away" / "gateway.yaml", base=estate.base)


# ---------------------------------------------------------------------------
# Re-runs, rate limits and transport failures
# ---------------------------------------------------------------------------


def test_running_the_same_range_again_sends_again(estate, monkeypatch):
    # Nothing records what was sent; the docs say so and the example workflow refuses a re-run attempt by default.
    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = FakeSlack(SLACK_USERS)
    for _ in range(2):
        assert run(estate, bq_client=FakeBigQuery(_rows()[:1]), http=slack)["dms_sent"] == 1
    assert len(slack.posts()) == 2


class LimitedSlack(FakeSlack):
    """FakeSlack answering HTTP 429 (with `Retry-After: retry_after` unless None) to the calls `limited(method, n)`
    picks, `n` counting that Web API method's calls from 1."""

    def __init__(self, users, limited, retry_after="1"):
        super().__init__(users)
        self.limited, self.retry_after, self.seen = limited, retry_after, Counter()

    def __call__(self, method, url, *, headers, body=None):
        name = url.rsplit("/", 1)[1]
        self.seen[name] += 1
        if self.limited(name, self.seen[name]):
            self.calls.append((method, url, headers, body))
            return 429, b"", {} if self.retry_after is None else {"Retry-After": self.retry_after}
        return super().__call__(method, url, headers=headers, body=body)


def assert_dm_counts_add_up(result: dict) -> None:
    """Every recipient is counted once, as a DM sent, skipped, failed or not attempted."""
    counted = result["dms_sent"] + result["dms_skipped"] + result["dms_failed"] + result["dms_not_attempted"]
    assert counted == result["recipients_found"], result


def _crowd(count: int = 30):
    people = [f"person{i:02d}@example.com" for i in range(count)]
    rows = [{"question_id": question, "requester_email": email} for question in (QA, QE) for email in people]
    return rows, {email: f"U{i:08d}" for i, email in enumerate(people)}


def test_each_address_is_looked_up_once_and_a_failed_lookup_sends_nothing(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"), entry(QE, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    rows, users = _crowd()
    slack = FakeSlack(users)
    result = run(estate, bq_client=FakeBigQuery(rows), http=slack)
    assert (len(slack.lookups()), result["dms_sent"], result["status"]) == (30, 60, "sent")
    # Slack refuses the 20th lookup with a wait past MAX_RETRY_WAIT_S: no wait, no retry, and not one DM.
    slack = LimitedSlack(users, lambda name, n: name == "users.lookupByEmail" and n >= 20, retry_after="3600")
    sleeps: list[float] = []
    result = run(estate, bq_client=FakeBigQuery(rows), http=slack, sleep=sleeps.append)
    assert sleeps == [] and slack.posts() == [] and len(slack.calls) == 20
    assert (result["status"], result["dms_sent"], result["dms_failed"]) == ("partial_failure", 0, 0)
    assert result["dms_not_attempted"] == result["recipients_found"] == 60
    assert_dm_counts_add_up(result)
    assert (result["reasons"]["lookup_failed"], result["reasons"]["rate_limited"]) == (1, 1)


def test_http_429_is_retried_after_its_retry_after_for_lookups_and_posts(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = LimitedSlack(SLACK_USERS, lambda name, n: n == 1, retry_after="2")  # the first lookup and the first post
    sleeps: list[float] = []
    result = run(estate, bq_client=FakeBigQuery(_rows()), http=slack, sleep=sleeps.append)
    assert_dm_counts_add_up(result)
    assert sleeps == [2, 2] and [p["channel"] for p in slack.posts()] == ["U0000ALICE", "U0000ALICE", "U00000BOB"]
    assert (result["status"], result["dms_sent"], result["dms_failed"], result["dms_not_attempted"]) == ("sent", 2, 0, 0)
    assert result["reasons"]["rate_limited"] == 0


@pytest.mark.parametrize(("retry_after", "total", "sleeps"), [
    (None, 300, []),     # no Retry-After: not retried
    ("soon", 300, []),   # not whole seconds
    ("61", 300, []),     # longer than MAX_RETRY_WAIT_S
    ("2", 3, [2]),       # the second wait would take the run past MAX_TOTAL_WAIT_S
])
def test_rate_limit_waits_are_bounded(estate, monkeypatch, retry_after, total, sleeps):
    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    monkeypatch.setattr(notify_questions, "MAX_TOTAL_WAIT_S", total)
    slack = LimitedSlack(SLACK_USERS, lambda name, n: name == "users.lookupByEmail" and n in (1, 3), retry_after)
    waited: list[float] = []
    result = run(estate, bq_client=FakeBigQuery(_rows()), http=slack, sleep=waited.append)
    assert waited == sleeps and slack.posts() == []
    assert (result["reasons"]["lookup_failed"], result["reasons"]["rate_limited"], result["dms_not_attempted"]) == (1, 1, 4)
    assert result["dms_failed"] == 0 and result["status"] == "partial_failure"
    assert_dm_counts_add_up(result)


@pytest.mark.parametrize(("retry_after", "waited", "sent"), [("55", [55], 2), ("65", [], 0)])
def test_slack_may_ask_for_a_wait_of_up_to_a_minute(estate, monkeypatch, retry_after, waited, sent):
    # Slack's lookup tier is about 50 a minute: the 51st lookup is told to wait up to a minute.
    commit(estate, entry(QA, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = LimitedSlack(SLACK_USERS, lambda name, n: name == "users.lookupByEmail" and n == 1, retry_after)
    sleeps: list[float] = []
    result = run(estate, bq_client=FakeBigQuery(_rows()), http=slack, sleep=sleeps.append)
    assert (sleeps, result["dms_sent"], result["status"]) == (waited, sent, "sent" if sent else "partial_failure")
    assert_dm_counts_add_up(result)


def test_a_run_waits_five_minutes_at_most(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"), entry(QE, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    rows, users = _crowd(6)
    # Every address's first lookup gets a 55 s wait: five are waited out (275 s); a sixth would pass 300 s.
    slack = LimitedSlack(users, lambda name, n: name == "users.lookupByEmail" and n % 2 == 1, retry_after="55")
    sleeps: list[float] = []
    result = run(estate, bq_client=FakeBigQuery(rows), http=slack, sleep=sleeps.append)
    assert sleeps == [55] * 5 and slack.posts() == []
    assert (result["reasons"]["lookup_failed"], result["reasons"]["rate_limited"]) == (1, 1)
    assert (result["dms_failed"], result["dms_not_attempted"], result["status"]) == (0, 12, "partial_failure")
    assert_dm_counts_add_up(result)


def test_a_post_rate_limit_past_its_bounds_stops_delivery_and_counts_the_rest(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"), entry(QE, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = LimitedSlack(SLACK_USERS, lambda name, n: name == "chat.postMessage" and n >= 2)  # every post but the first
    sleeps: list[float] = []
    result = run(estate, bq_client=FakeBigQuery(_rows()), http=slack, sleep=sleeps.append)
    assert sleeps == [1, 1] and len(slack.posts()) == 4  # the first post, then one post tried three times
    assert (result["dms_sent"], result["dms_skipped"], result["dms_failed"], result["dms_not_attempted"]) == (1, 2, 1, 1)
    assert result["recipients_found"] == 5 and result["reasons"]["rate_limited"] == 1
    assert_dm_counts_add_up(result)
    assert result["status"] == "partial_failure"


def test_a_cut_off_slack_answer_is_a_failed_post_and_keeps_the_counts(estate, monkeypatch):
    commit(estate, entry(QA, "resolved"), entry(QE, "resolved"))
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    slack = FakeSlack(SLACK_USERS)
    posts = Counter()

    def cut_off(method, url, *, headers, body=None):
        if url.endswith("chat.postMessage"):
            posts["n"] += 1
            if posts["n"] == 2:
                raise http_client.IncompleteRead(b'{"ok": tr', 10)
        return slack(method, url, headers=headers, body=body)

    result = run(estate, bq_client=FakeBigQuery(_rows()), http=cut_off)
    assert (result["dms_sent"], result["reasons"]["post_failed"], result["dms_not_attempted"]) == (2, 1, 0)
    assert result["status"] == "partial_failure"


def test_default_http_keeps_a_429s_headers_and_survives_a_cut_off_answer(monkeypatch):
    limited = email.message.Message()
    limited["Retry-After"] = "7"

    class Opener:
        def __init__(self, outcome):
            self.outcome = outcome

        def open(self, request, timeout):
            if isinstance(self.outcome, Exception):
                raise self.outcome
            return self.outcome

    class CutOff:
        status = 200
        headers = email.message.Message()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size):
            raise http_client.IncompleteRead(b"{", 10)

    url = notify.SLACK_API + "chat.postMessage"
    error = urllib.error.HTTPError(url, 429, "Too Many Requests", limited, None)
    monkeypatch.setattr(notify.urllib.request, "build_opener", lambda *handlers: Opener(error))
    assert notify.default_http("POST", url, headers={}, body=b"{}") == (429, b"", {"retry-after": "7"})
    monkeypatch.setattr(notify.urllib.request, "build_opener", lambda *handlers: Opener(CutOff()))
    assert notify.default_http("POST", url, headers={}, body=b"{}") == (0, b"", {})
