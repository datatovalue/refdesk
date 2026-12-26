"""0.5 reading answers back: the impersonal, cached answers summary (query 1), an OAuth caller's own latest answer
(query 2), the live answer state of list_questions and get_question, get_question's 64 KiB fitting with answers,
list_tables' open_questions pointer, the review_open_questions prompt and the tools/list budget.

Expected SQL, tokens and sizes are spelled out or computed here, never read back from the code under test. Every
module new in this change is imported inside the tests, so each test fails on its own against a gateway that cannot
read answers back.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import importlib
import json
import re
import threading
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from google.api_core import exceptions as gexc
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient
from test_mcp_scoping import KEYS_JSON, ORDERS_REF, VERSIONS, Wire
from test_mcp_scoping import gateway as http_gateway
from test_questions import ACME_DIR, CJK, QID, RESOLUTION, THIRD_METRIC, entry, estate, facts_of, load
from test_server_and_triage import FakeBQClient

from evals.warehouse import sink
from evals.warehouse.client import LocalBigQueryClient
from refdesk import telemetry
from refdesk.config import load_gateway_config
from refdesk.mcp_common import MAX_RESULT_BYTES, result_bytes
from refdesk.server import GatewayRuntime, build_asgi_app

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
ACME = load_gateway_config(ACME_DIR / "gateway.yaml")
REVISION = ACME.questions[0].revision
OLD_REVISION = "rev_000000000000"
CHOICE, OTHER_CHOICE = "geoip_bug_backfill", "keep_zz_privacy_change"
MARKETING, ANALYTICS, PRIVACY = "group:default/marketing", "group:default/analytics", "group:default/privacy"
SALT = "test-salt-question-readback-0123456789"
ACTOR, PEER = "a_" + "1" * 32, "a_" + "2" * 32
PROJECT = "acme-analytics-mcp"  # ACME's billing project, and the eval warehouse's
PUBLIC = f"{PROJECT}.mcp_questions_read.v_question_answers_public"
TOKEN = re.compile(r"ot_[0-9a-f]{24}")
EMOJI = "\U0001f4c8"  # 12 bytes as a JSON ASCII escape
# The spec's three queries, spelled out.
SUMMARY_SQL = (
    "WITH answers AS (\n"
    "  SELECT timestamp, answer_id, question_id, question_revision, choice_id, self_reported_name, identity_basis, "
    "owner_token\n"
    f"  FROM `{PUBLIC}`\n"
    "  WHERE question_id IN UNNEST(@question_ids)\n"
    ")\n"
    "SELECT 'count' AS row_kind, question_id, question_revision, COUNT(*) AS answer_count, "
    "CAST(NULL AS TIMESTAMP) AS timestamp, CAST(NULL AS STRING) AS answer_id, CAST(NULL AS STRING) AS choice_id, "
    "CAST(NULL AS STRING) AS self_reported_name, CAST(NULL AS STRING) AS identity_basis, "
    "CAST(NULL AS STRING) AS owner_token\n"
    "FROM answers\n"
    "GROUP BY question_id, question_revision\n"
    "UNION ALL\n"
    "SELECT 'preview', question_id, question_revision, CAST(NULL AS INT64), timestamp, answer_id, choice_id, "
    "self_reported_name, identity_basis, owner_token\n"
    "FROM (\n"
    "  SELECT *, ROW_NUMBER() OVER (PARTITION BY question_id ORDER BY timestamp DESC, answer_id DESC) AS preview_rank\n"
    "  FROM answers\n"
    ")\n"
    "WHERE preview_rank <= 21"
)
ANSWERED_SQL = (
    f"SELECT DISTINCT question_id\nFROM `{PUBLIC}`\n"
    "WHERE question_id IN UNNEST(@question_ids) AND owner_token IN UNNEST(@owner_tokens)"
)
OWN_SQL = (
    "SELECT answer_id, question_revision, choice_id, self_reported_name, timestamp, "
    "IF(owner_token = @owner_token, explanation, NULL) AS explanation\n"
    f"FROM `{PUBLIC}`\nWHERE question_id = @question_id AND owner_token = @owner_token\n"
    "ORDER BY timestamp DESC, answer_id DESC\nLIMIT 1"
)
OWN_SNAPSHOT_SQL = (
    "WITH answers AS (\n"
    "  SELECT timestamp, answer_id, question_revision, choice_id, self_reported_name, identity_basis, owner_token, "
    "explanation\n"
    f"  FROM `{PUBLIC}`\n"
    "  WHERE question_id = @question_id\n"
    ")\n"
    "SELECT 'count' AS row_kind, question_revision, COUNT(*) AS answer_count, CAST(NULL AS STRING) AS answer_id, "
    "CAST(NULL AS STRING) AS choice_id, CAST(NULL AS STRING) AS self_reported_name, "
    "CAST(NULL AS STRING) AS identity_basis, CAST(NULL AS TIMESTAMP) AS timestamp, "
    "CAST(NULL AS STRING) AS explanation\n"
    "FROM answers\n"
    "GROUP BY question_revision\n"
    "UNION ALL\n"
    "SELECT 'preview', question_revision, CAST(NULL AS INT64), answer_id, choice_id, self_reported_name, "
    "identity_basis, timestamp, CAST(NULL AS STRING)\n"
    "FROM (\n"
    "  SELECT * FROM answers\n"
    "  ORDER BY timestamp DESC, answer_id DESC\n"
    "  LIMIT 21\n"
    ")\n"
    "UNION ALL\n"
    "SELECT 'own', question_revision, CAST(NULL AS INT64), answer_id, choice_id, self_reported_name, "
    "identity_basis, timestamp, IF(owner_token = @owner_token, explanation, NULL)\n"
    "FROM (\n"
    "  SELECT * FROM answers\n"
    "  WHERE owner_token = @owner_token\n"
    "  ORDER BY timestamp DESC, answer_id DESC\n"
    "  LIMIT 1\n"
    ")"
)
LIVE_FIELDS = {"answers_status", "runtime_state", "answer_count", "caller_has_answered", "caller_answer_status"}
PRIOR_FIELDS = {"answer_id", "choice_id", "self_reported_name", "identity_basis", "question_revision",
                "answered_at_utc", "stale_for_current_revision"}


def _qa():
    return importlib.import_module("refdesk.question_answers")


def token_of(question_id: str, actor: str, salt: str = SALT) -> str:
    message = f"question_owner|{question_id}|{actor}".encode()
    return "ot_" + hmac.new(salt.encode(), message, hashlib.sha256).hexdigest()[:24]


def salted(cfg=ACME, **questions: Any):
    """`cfg` with the test salt and `questions:` settings."""
    return replace(cfg, telemetry=replace(cfg.telemetry, actor_hash_salt=SALT),
                   questions_config=replace(cfg.questions_config, **questions))


@contextmanager
def caller(*groups: str, actor: str = "") -> Iterator[None]:
    tokens = [
        (telemetry.current_actor_groups, telemetry.current_actor_groups.set(groups or (MARKETING,))),
        (telemetry.current_actor_id, telemetry.current_actor_id.set(actor)),
        (telemetry.current_client, telemetry.current_client.set("claude_ai")),
    ]
    try:
        yield
    finally:
        for var, token in reversed(tokens):
            var.reset(token)


_serial = iter(range(1, 10**6))


def summary_row(*, minutes: float = 10, revision: str = REVISION, choice: str = CHOICE, basis: str = "oauth",
                actor: str = "", name: str = "", question: str = QID) -> dict[str, Any]:
    """One row of query 1, as BigQuery returns it."""
    return {
        "timestamp": NOW - dt.timedelta(minutes=minutes), "answer_id": f"ans_{next(_serial):024x}",
        "question_id": question, "question_revision": revision, "choice_id": choice,
        "self_reported_name": name or None, "identity_basis": basis,
        "owner_token": token_of(question, actor) if basis == "oauth" and actor else None,
    }


def _instant(value: Any) -> dt.datetime:
    """A timestamp as BigQuery orders TIMESTAMPs: by instant (a string is parsed, None is earliest)."""
    if isinstance(value, str):
        value = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return value or dt.datetime.min.replace(tzinfo=UTC)


def summary_result(rows: list[dict[str, Any]], question_ids: list[str]) -> list[dict[str, Any]]:
    """Query 1's rows over the view rows `rows`, as BigQuery computes them: a count row per question and revision over
    every row, then each question's 21 newest rows (by instant, then answer id) as preview rows. Rows are not
    validated: the view holds what the sink wrote."""
    wanted = [row for row in rows if row["question_id"] in question_ids]
    nulls = dict.fromkeys(("timestamp", "answer_id", "choice_id", "self_reported_name", "identity_basis",
                           "owner_token"))
    out = [
        {"row_kind": "count", "question_id": question, "question_revision": revision, "answer_count": count, **nulls}
        for (question, revision), count in Counter((r["question_id"], r["question_revision"]) for r in wanted).items()
    ]
    for question in {row["question_id"] for row in wanted}:
        ranked = sorted((r for r in wanted if r["question_id"] == question),
                        key=lambda r: (_instant(r["timestamp"]), r["answer_id"]), reverse=True)
        out += [{"row_kind": "preview", **row, "answer_count": None} for row in ranked[:21]]
    return out


class AnswersBQ(FakeBQClient):
    """FakeBQClient answering every read of v_question_answers_public itself: query 1 over the view rows `summary`
    (`summary_result`), query 2 with the `own` rows under the asked owner token (its explanation masked to that
    token, as the SQL masks it) and, in its partial-preview form, count rows per revision and the 21 newest preview
    rows over the view rows `now` (`summary` unless given) beside the newest own row, query 3 with the ids of
    `summary` questions answered under the asked tokens, each with NotFound when `missing`. Any other query (a
    metric) is FakeBQClient's. Each answers read is recorded."""

    def __init__(self, summary=(), own=(), missing: bool = False, now=None, **kwargs: Any):
        kwargs.setdefault("referenced_tables", [ORDERS_REF])
        super().__init__(**kwargs)
        self.summary, self.own, self.missing = list(summary), list(own), missing
        self.now = None if now is None else list(now)
        self.answer_reads: list[SimpleNamespace] = []

    def query(self, sql: str, job_config=None, **kwargs: Any):
        if "v_question_answers_public" not in sql:
            return super().query(sql, job_config=job_config, **kwargs)
        params = {p.name: getattr(p, "values", None) or getattr(p, "value", None)
                  for p in job_config.query_parameters}
        self.answer_reads.append(SimpleNamespace(sql=sql, config=job_config, kwargs=kwargs, params=params))
        if self.missing:
            raise gexc.NotFound(f"Not found: Table {PUBLIC}", errors=[{"reason": "notFound"}])
        if "@owner_tokens" in sql:
            rows = [{"question_id": q} for q in sorted({
                row["question_id"] for row in self.summary
                if row["question_id"] in params["question_ids"] and row["owner_token"] in params["owner_tokens"]
            })]
        elif "'own'" in sql:
            view = [r for r in (self.summary if self.now is None else self.now)
                    if r["question_id"] == params["question_id"]]
            counted = Counter(r["question_revision"] for r in view)
            nulls = dict.fromkeys(("answer_id", "choice_id", "self_reported_name", "identity_basis", "timestamp",
                                   "explanation"))
            rows = [{"row_kind": "count", "question_revision": revision, "answer_count": count, **nulls}
                    for revision, count in counted.items()]
            newest = sorted(view, key=lambda r: (_instant(r["timestamp"]), r["answer_id"]), reverse=True)[:21]
            rows += [{"row_kind": "preview", "answer_count": None, "explanation": None,
                      **{k: v for k, v in row.items() if k not in ("owner_token", "question_id")}}
                     for row in newest]
            mine = sorted((r for r in self.own
                           if r["owner_token"] == params["owner_token"] and r["question_id"] == params["question_id"]),
                          key=lambda r: (_instant(r["timestamp"]), r["answer_id"]), reverse=True)
            rows += [{"row_kind": "own", "answer_count": None,
                      **{k: v for k, v in row.items() if k not in ("owner_token", "question_id")}}
                     for row in mine[:1]]
        elif "@owner_token" in sql:
            rows = [{k: v for k, v in row.items() if k != "owner_token"} for row in self.own
                    if row["owner_token"] == params["owner_token"] and row["question_id"] == params["question_id"]]
        else:
            rows = summary_result(self.summary, params["question_ids"])
        return SimpleNamespace(
            job_id="bquxjob_answers", result=lambda timeout=None, max_results=None, **_: rows[:max_results],
            cancel=lambda **_: True,
        )

    def reads(self, which: str) -> list[SimpleNamespace]:
        kind = {"own": "@owner_token\n", "answered": "@owner_tokens"}
        if which == "summary":
            return [read for read in self.answer_reads if "row_kind" in read.sql and "@question_ids" in read.sql]
        return [read for read in self.answer_reads if kind[which] in read.sql]


# --- Query 1: the impersonal summary -------------------------------------------------------------------------------

def test_query_1_reads_every_configured_question_and_never_names_an_explanation():
    sql = _qa().summary_sql(ACME)
    assert sql == SUMMARY_SQL and "explanation" not in sql.lower()
    assert "LIMIT" not in sql  # exact counts over every answer: no cap applies before counting
    bq = AnswersBQ()
    with caller():
        GatewayRuntime(salted(), bq_client=bq).list_questions()
    (read,) = bq.answer_reads
    assert read.sql == sql and read.params == {"question_ids": sorted(q.id for q in ACME.questions)}
    assert read.config.use_query_cache is False
    assert read.config.maximum_bytes_billed == ACME.limits.max_bytes_billed
    assert read.config.labels == {"source": "refdesk", "purpose": "question_answers"}
    assert read.kwargs["job_retry"] is None and 0 < read.kwargs["timeout"] <= 5.0  # never resubmitted, bounded
    assert bq.executed_sql == []  # nothing else ran: no dry run, no metric


def test_one_summary_read_serves_every_caller_until_read_cache_s():
    """The cache is keyed on the configured questions, never on the caller: OAuth callers, a shared key and other
    groups all share one read."""
    bq = AnswersBQ(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(salted(), bq_client=bq)
    for groups, actor in [((MARKETING,), ACTOR), ((ANALYTICS,), PEER), ((MARKETING,), "")]:
        with caller(*groups, actor=actor):
            assert rt.list_questions()[0]["answer_count"] == 1
            rt.get_question(QID, run_evidence=False)
    assert len(bq.reads("summary")) == 1
    uncached = AnswersBQ(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(salted(read_cache_s=0), bq_client=uncached)
    for _ in range(3):
        with caller():
            rt.list_questions()
    assert len(uncached.reads("summary")) == 3


def test_visibility_is_filtered_after_the_shared_read(tmp_path):
    hidden = entry(id="q_analytics_only", audience_groups=[ANALYTICS], owner=ANALYTICS)
    cfg = salted(load(tmp_path, entry(), hidden))
    bq = AnswersBQ(summary=[
        summary_row(actor=PEER, question="q_analytics_only"), summary_row(actor=PEER, question="q_analytics_only"),
        summary_row(actor=ACTOR),
    ])
    rt = GatewayRuntime(cfg, bq_client=bq)
    with caller(MARKETING, actor=ACTOR):
        (only,) = rt.list_questions()
        assert only["id"] == QID and only["answer_count"] == 1 and only["caller_has_answered"] is True
        with pytest.raises(ToolError, match=r"^Unknown question\.$"):
            rt.get_question("q_analytics_only", run_evidence=False)
    with caller(ANALYTICS, actor=PEER):
        counts = {item["id"]: (item["answer_count"], item["caller_has_answered"]) for item in rt.list_questions()}
        assert counts == {QID: (1, False), "q_analytics_only": (2, True)}
    (read,) = bq.reads("summary")  # one read for both, naming every configured question
    assert read.params == {"question_ids": sorted([QID, "q_analytics_only"])}


def test_no_visible_question_reads_no_answers():
    bq = AnswersBQ()
    with caller(PRIVACY):
        assert GatewayRuntime(salted(), bq_client=bq).list_questions() == []
    assert bq.answer_reads == []


def test_the_summary_carries_no_owner_token_and_no_peer_explanation(warehouse):
    """End to end through the Terraform views on DuckDB: two OAuth answers with explanations, read back by one of
    the respondents. Only its own explanation comes back, in caller_latest_answer; no token appears anywhere."""
    mine = put(warehouse, actor=ACTOR, choice=CHOICE, minutes=30, explanation="Mine: GeoIP table rolled back Oct 13.")
    theirs = put(warehouse, actor=PEER, choice=OTHER_CHOICE, minutes=20, name="Sam",
                 explanation="Theirs: the ZZ privacy change was intended.")
    rt = GatewayRuntime(salted(), bq_client=warehouse)
    with caller(actor=ACTOR):
        listed = rt.list_questions()
        shown = rt.get_question(QID, run_evidence=False)
    text = json.dumps([listed, shown], ensure_ascii=False)
    assert TOKEN.search(text) is None
    assert mine["owner_token"] not in text and theirs["owner_token"] not in text
    assert "Theirs:" not in text and text.count("Mine:") == 1
    assert shown["caller_latest_answer"]["explanation"] == "Mine: GeoIP table rolled back Oct 13."
    assert [p["answer_id"] for p in shown["prior_answers"]] == [theirs["answer_id"], mine["answer_id"]]
    assert all(set(p) <= PRIOR_FIELDS for p in shown["prior_answers"])
    assert shown["prior_answers"][0]["self_reported_name"] == "Sam"
    assert (shown["answer_count"], shown["caller_has_answered"], shown["runtime_state"]) == (2, True, "answered")


@pytest.mark.parametrize("version", VERSIONS)
def test_a_missing_answers_view_is_unavailable_never_zero(version):
    bq = AnswersBQ(missing=True)
    with http_gateway(salted(), bq) as gw:
        wire = Wire(gw.client, version)
        (item,) = structured(wire.call("list_questions"))["questions"]
        shown = structured(wire.call("get_question", {"question_id": QID, "run_evidence": False}))
        structured(wire.call("list_questions"))
    for result in (item, shown):
        assert result["answers_status"] == "unavailable" and result["runtime_state"] == "answers_unavailable"
        assert "answer_count" not in result and "caller_has_answered" not in result
    assert "prior_answers" not in shown and "caller_latest_answer" not in shown
    assert len(bq.reads("summary")) == 1  # the failure is cached like an answer, for read_cache_s


def test_a_closed_question_keeps_its_status_whatever_the_answers(tmp_path):
    cfg = salted(load(tmp_path, entry(status="resolved", resolution=RESOLUTION)))
    for bq in (AnswersBQ(missing=True), AnswersBQ(summary=[summary_row(actor=PEER)])):
        with caller():
            assert GatewayRuntime(cfg, bq_client=bq).get_question(QID, run_evidence=False)["runtime_state"] == "resolved"


@pytest.mark.parametrize(("rows", "state", "count", "stale"), [
    ([], "awaiting_answer", 0, []),
    ([summary_row(revision=OLD_REVISION, minutes=50)], "needs_reconfirmation", 0, [True]),
    ([summary_row(minutes=5, basis="shared_key", name="Web Ops"), summary_row(revision=OLD_REVISION, minutes=50)],
     "answered", 1, [False, True]),
])
def test_runtime_state_and_stale_flags_follow_the_current_revision(rows, state, count, stale):
    with caller():
        shown = GatewayRuntime(salted(), bq_client=AnswersBQ(summary=rows)).get_question(QID, run_evidence=False)
    assert (shown["answers_status"], shown["runtime_state"], shown["answer_count"]) == ("ok", state, count)
    assert [p["stale_for_current_revision"] for p in shown["prior_answers"]] == stale
    assert shown["prior_answers_truncated"] is False and shown["caller_has_answered"] is False


def test_malformed_summary_rows_are_skipped_never_shown():
    """A row the view holds is counted, as `refdesk questions` counts it, but one of the wrong shape is never shown;
    a row for another question is neither."""
    good = summary_row(actor=PEER)
    bad = [{**summary_row(), "answer_id": "x"}, {**summary_row(), "identity_basis": "root"},
           {**summary_row(), "question_id": "q_not_configured"}, {**summary_row(), "timestamp": None}]
    with caller():
        shown = GatewayRuntime(salted(), bq_client=AnswersBQ(summary=[good, *bad])).get_question(QID, run_evidence=False)
    assert [p["answer_id"] for p in shown["prior_answers"]] == [good["answer_id"]]
    assert shown["answer_count"] == 4 and shown["prior_answers_truncated"] is True


def test_malformed_count_rows_are_skipped():
    rows = [
        {"row_kind": "count", "question_id": QID, "question_revision": REVISION, "answer_count": 2},
        {"row_kind": "count", "question_id": QID, "question_revision": "not-a-revision", "answer_count": 9},
        {"row_kind": "count", "question_id": QID, "question_revision": OLD_REVISION, "answer_count": True},
        {"row_kind": "count", "question_id": QID, "question_revision": OLD_REVISION, "answer_count": "3"},
        {"row_kind": "count", "question_id": "q_not_configured", "question_revision": REVISION, "answer_count": 5},
        {"row_kind": "other", "question_id": QID, "question_revision": REVISION, "answer_count": 5},
    ]
    summary = _qa().parse_summary(rows, [QID])
    assert dict(summary[QID].counts) == {REVISION: 2} and summary[QID].preview == ()


def test_counts_cover_every_answer_however_many_newer_answers_another_question_has(tmp_path, warehouse):
    """End to end on DuckDB through the Terraform views: 10,000 newer answers to one question never push the one
    older answer to another out of its count, as a global row cap before counting would."""
    other = "q_busy_question"
    cfg = salted(load(tmp_path, entry(), entry(id=other)))
    mine = put(warehouse, actor=ACTOR, minutes=600)
    base = _qa().build_answer(
        config=cfg, question=next(q for q in cfg.questions if q.id == other), revision=cfg.questions[1].revision,
        choice_id=CHOICE, explanation="Edge ops rolled back a truncated GeoIP table.", respondent_name="Web Ops",
        client="team_key", actor_id="", actor_groups=(MARKETING,),
    ).record
    payloads = [
        (NOW - dt.timedelta(seconds=n + 1), f"live-busy-{n}", NOW - dt.timedelta(seconds=n + 1),
         json.dumps({**base, "answer_id": f"ans_{n:024x}"}), "")
        for n in range(10_000)
    ]
    with warehouse._lock:
        warehouse._con.executemany(
            f"INSERT INTO {sink.quote(warehouse.project, 'mcp_questions', sink.RAW_TABLE)} VALUES (?, ?, ?, ?, ?)",
            payloads,
        )
    rt = GatewayRuntime(cfg, bq_client=warehouse)
    with caller(actor=ACTOR):
        listed = {item["id"]: item for item in rt.list_questions()}
        shown = rt.get_question(QID, run_evidence=False)
    assert (listed[QID]["runtime_state"], listed[QID]["answer_count"]) == ("answered", 1)
    assert listed[QID]["caller_has_answered"] is True and listed[QID]["caller_answer_status"] == "ok"
    assert (listed[other]["runtime_state"], listed[other]["answer_count"]) == ("answered", 10_000)
    assert listed[other]["caller_has_answered"] is False and listed[other]["caller_answer_status"] == "ok"
    assert (shown["runtime_state"], shown["answer_count"]) == ("answered", 1)
    assert [p["answer_id"] for p in shown["prior_answers"]] == [mine["answer_id"]]


def test_answers_with_the_same_second_sort_by_instant_never_by_text():
    """`12:00:00.000001Z` is after `12:00:00Z`, though as text it sorts first."""
    later = {**summary_row(actor=PEER), "timestamp": "2026-10-16T12:00:00.000001Z", "answer_id": "ans_" + "0" * 24}
    earlier = {**summary_row(actor=ACTOR), "timestamp": "2026-10-16T12:00:00Z", "answer_id": "ans_" + "f" * 24}
    with caller():
        shown = GatewayRuntime(salted(), bq_client=AnswersBQ(summary=[earlier, later])).get_question(
            QID, run_evidence=False)
    assert [p["answer_id"] for p in shown["prior_answers"]] == [later["answer_id"], earlier["answer_id"]]
    assert [p["answered_at_utc"] for p in shown["prior_answers"]] == [
        "2026-10-16T12:00:00.000001Z", "2026-10-16T12:00:00Z"]
    rows = [{"row_kind": "preview", **earlier}, {"row_kind": "preview", **later}]
    preview = _qa().parse_summary(rows, [QID])[QID].preview
    assert [row.answer_id for row in preview] == [later["answer_id"], earlier["answer_id"]]


# --- Query 2: an OAuth caller's own answer -------------------------------------------------------------------------

def test_query_2_reads_an_oauth_callers_own_answer_uncached():
    own = {**summary_row(actor=ACTOR, minutes=30), "explanation": "Mine, word for word."}
    bq = AnswersBQ(summary=[summary_row(actor=PEER, minutes=5)], own=[own])
    rt = GatewayRuntime(salted(), bq_client=bq)
    with caller(actor=ACTOR):
        first = rt.get_question(QID, run_evidence=False)
        second = rt.get_question(QID, run_evidence=False)
    assert first == second
    reads = bq.reads("own")
    assert len(reads) == 2 and len(bq.reads("summary")) == 1  # never cached; the summary is
    assert {r.sql for r in reads} == {OWN_SQL}
    assert all(r.params == {"question_id": QID, "owner_token": token_of(QID, ACTOR)} for r in reads)
    assert all(r.config.use_query_cache is False for r in reads)
    assert first["caller_latest_answer"] == {
        "answer_id": own["answer_id"], "choice_id": CHOICE, "question_revision": REVISION,
        "answered_at_utc": "2026-10-16T11:30:00Z", "stale_for_current_revision": False,
        "explanation": "Mine, word for word.",
    }
    # an answer not yet in the cached summary still shows, and is counted beside the peer's
    assert first["caller_has_answered"] is True and first["caller_answer_status"] == "ok"
    assert first["answer_count"] == 2
    assert [p["answer_id"] for p in first["prior_answers"]] == [bq.summary[0]["answer_id"], own["answer_id"]]


def test_a_fresh_own_answer_over_an_empty_cached_summary_is_counted_at_once():
    """The summary was read (and cached) before the caller's answer synced; query 2 finds it."""
    bq = AnswersBQ()
    rt = GatewayRuntime(salted(), bq_client=bq)
    with caller(actor=ACTOR):
        before = rt.get_question(QID, run_evidence=False)
        bq.own = [{**summary_row(actor=ACTOR, minutes=1), "explanation": "Mine, just synced."}]
        after = rt.get_question(QID, run_evidence=False)
    assert (before["runtime_state"], before["answer_count"], before["caller_has_answered"]) == (
        "awaiting_answer", 0, False)
    assert (after["runtime_state"], after["answer_count"], after["caller_has_answered"]) == ("answered", 1, True)
    assert after["caller_latest_answer"]["answer_id"] == bq.own[0]["answer_id"]
    assert [p["answer_id"] for p in after["prior_answers"]] == [bq.own[0]["answer_id"]]
    assert len(bq.reads("summary")) == 1  # the summary still came from the cache


def test_an_edit_from_an_old_revision_replaces_the_cached_row_and_its_count():
    old = summary_row(actor=ACTOR, revision=OLD_REVISION, minutes=50)
    bq = AnswersBQ(summary=[old])
    rt = GatewayRuntime(salted(), bq_client=bq)
    edit = {**summary_row(actor=ACTOR, minutes=1), "explanation": "Reconfirmed for the new wording."}
    with caller(actor=ACTOR):
        bq.own = [{**old, "explanation": "First answer."}]
        before = rt.get_question(QID, run_evidence=False)
        bq.own = [edit]  # the view now keeps only the edit; the cached summary still has the old row
        after = rt.get_question(QID, run_evidence=False)
    assert (before["runtime_state"], before["answer_count"]) == ("needs_reconfirmation", 0)
    assert (after["runtime_state"], after["answer_count"], after["caller_has_answered"]) == ("answered", 1, True)
    assert [p["answer_id"] for p in after["prior_answers"]] == [edit["answer_id"]]
    assert after["prior_answers_truncated"] is False


def test_an_erased_own_answer_leaves_the_cached_summary():
    mine = summary_row(actor=ACTOR, minutes=5)
    bq = AnswersBQ(summary=[mine, summary_row(actor=PEER, minutes=10)], own=[])
    with caller(actor=ACTOR):
        shown = GatewayRuntime(salted(), bq_client=bq).get_question(QID, run_evidence=False)
    assert (shown["answer_count"], shown["caller_has_answered"]) == (1, False)
    assert mine["answer_id"] not in json.dumps(shown)


def test_an_own_answer_older_than_a_partial_preview_is_not_counted_twice():
    peers = [summary_row(actor=f"a_{n:032x}", minutes=n + 1, choice=OTHER_CHOICE) for n in range(25)]
    mine = summary_row(actor=ACTOR, minutes=500)
    bq = AnswersBQ(summary=[*peers, mine], own=[{**mine, "explanation": "Mine."}])
    with caller(actor=ACTOR):
        shown = GatewayRuntime(salted(), bq_client=bq).get_question(QID, run_evidence=False)
    assert (shown["answer_count"], shown["caller_has_answered"]) == (26, True)


def test_a_partial_preview_reads_the_exact_counts_with_the_own_answer_in_one_statement():
    """Past the preview, query 2 is one statement returning the question's counts per revision beside the caller's
    own row, so both come from one snapshot; with no own row, the counts still come back."""
    peers = [summary_row(actor=f"a_{n:032x}", minutes=n + 1) for n in range(22)]
    bq = AnswersBQ(summary=peers, now=[*peers, summary_row(actor=PEER, revision=OLD_REVISION, minutes=90)])
    with caller(actor=ACTOR):
        shown = GatewayRuntime(salted(), bq_client=bq).get_question(QID, run_evidence=False)
    (read,) = bq.reads("own")
    assert read.sql == OWN_SNAPSHOT_SQL and _qa().own_answer_snapshot_sql(ACME) == OWN_SNAPSHOT_SQL
    assert read.params == {"question_id": QID, "owner_token": token_of(QID, ACTOR)}
    assert read.config.use_query_cache is False and read.kwargs["job_retry"] is None
    assert (shown["answer_count"], shown["caller_has_answered"], shown["caller_answer_status"]) == (22, False, "ok")
    assert shown["prior_answers_truncated"] is True and "caller_latest_answer" not in shown
    small = AnswersBQ(summary=peers[:3])
    with caller(actor=ACTOR):
        GatewayRuntime(salted(), bq_client=small).get_question(QID, run_evidence=False)
    assert [read.sql for read in small.reads("own")] == [OWN_SQL]  # a complete preview needs the own row alone


def test_an_edit_of_an_answer_outside_a_partial_preview_is_never_counted_twice(warehouse):
    """On DuckDB through the Terraform views: 21 newer peers push the caller's answer out of the cached preview;
    its edit replaces it in the view, so the count stays 22, never 23."""
    put(warehouse, actor=ACTOR, minutes=300, explanation="My first reading of the spike.")
    for n in range(21):
        put(warehouse, actor=f"a_{n:032x}", minutes=100 - n, choice=OTHER_CHOICE)
    rt = GatewayRuntime(salted(), bq_client=warehouse)
    with caller(actor=ACTOR):
        before = rt.get_question(QID, run_evidence=False)
        edit = put(warehouse, actor=ACTOR, minutes=1, explanation="Reconfirmed after the ERP backfill.")
        after = rt.get_question(QID, run_evidence=False)
    assert (before["answer_count"], before["caller_has_answered"]) == (22, True)
    assert (after["answer_count"], after["caller_has_answered"]) == (22, True)
    assert after["caller_latest_answer"]["answer_id"] == edit["answer_id"]
    assert after["prior_answers"][0]["answer_id"] == edit["answer_id"]
    view = warehouse.query(f"SELECT COUNT(*) AS n FROM `{PUBLIC}` WHERE question_id = '{QID}'").result()
    assert [dict(row.items()) for row in view] == [{"n": 22}]


def test_an_own_answer_synced_late_behind_a_partial_preview_is_counted_for_the_current_revision(warehouse):
    """On DuckDB through the Terraform views: 22 answers to an earlier wording are cached; the caller's answer to the
    current one, timestamped before all of them, becomes visible only afterwards. It reads `answered`, count 1,
    never `needs_reconfirmation`, count 0, beside a current caller_latest_answer."""
    for n in range(22):
        put(warehouse, actor=f"a_{n:032x}", minutes=100 - n, revision=OLD_REVISION)
    rt = GatewayRuntime(salted(), bq_client=warehouse)
    with caller(actor=ACTOR):
        before = rt.get_question(QID, run_evidence=False)
        mine = put(warehouse, actor=ACTOR, minutes=500, explanation="Answered before the others, synced late.")
        after = rt.get_question(QID, run_evidence=False)
    assert (before["runtime_state"], before["answer_count"]) == ("needs_reconfirmation", 0)
    assert (after["runtime_state"], after["answer_count"], after["caller_has_answered"]) == ("answered", 1, True)
    assert after["caller_latest_answer"]["answer_id"] == mine["answer_id"]
    assert after["caller_latest_answer"]["stale_for_current_revision"] is False
    assert after["prior_answers_truncated"] is True


def test_a_partial_preview_emptied_since_it_was_cached_shows_no_stale_peers(warehouse):
    """On DuckDB through the Terraform views: 22 answers are cached, then retention or an erasure empties the view.
    Within the cache's lifetime, get_question's counts and prior answers both come from query 2's one snapshot: no
    answers, and none of the 20 cached peers beside a count of zero."""
    for n in range(22):
        put(warehouse, actor=f"a_{n:032x}", minutes=100 - n)
    rt = GatewayRuntime(salted(), bq_client=warehouse)
    with caller(actor=ACTOR):
        before = rt.get_question(QID, run_evidence=False)
        warehouse.clear_live_sink_rows()  # every answer is gone from the view
        after = rt.get_question(QID, run_evidence=False)
    assert (before["runtime_state"], before["answer_count"], len(before["prior_answers"])) == ("answered", 22, 20)
    assert (after["answers_status"], after["runtime_state"], after["answer_count"]) == ("ok", "awaiting_answer", 0)
    assert after["prior_answers"] == [] and after["prior_answers_truncated"] is False
    assert after["caller_has_answered"] is False and after["caller_answer_status"] == "ok"


class FailingOwn(AnswersBQ):
    """Query 2 (or query 3) fails; query 1 answers."""

    def __init__(self, *args: Any, fail: str = "@owner_token\n", **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.fail = fail

    def query(self, sql, job_config=None, **kwargs):
        if self.fail in sql:
            super().query(sql, job_config=job_config, **kwargs)  # recorded
            raise gexc.ServiceUnavailable("Backend error.", errors=[{"reason": "backendError"}])
        return super().query(sql, job_config=job_config, **kwargs)


@pytest.mark.parametrize(("summary", "expected"), [
    ([summary_row(actor=ACTOR, minutes=5)], True),        # the preview holds the caller's answer
    ([summary_row(actor=PEER, minutes=5)], False),        # the preview holds every answer, none the caller's
    ([summary_row(actor=f"a_{n:032x}", minutes=n + 1) for n in range(25)], None),  # only a fuller read could tell
])
def test_a_failed_own_answer_read_is_shown_never_a_silent_false(summary, expected):
    bq = FailingOwn(summary=summary)
    with caller(actor=ACTOR):
        shown = GatewayRuntime(salted(), bq_client=bq).get_question(QID, run_evidence=False)
    assert shown["caller_answer_status"] == "unavailable" and "caller_latest_answer" not in shown
    assert shown.get("caller_has_answered") is expected
    assert shown["answers_status"] == "ok" and len(bq.reads("own")) == 1


def test_list_questions_checks_answers_beyond_the_preview_with_one_query():
    """A question with more answers than the preview: whether the OAuth caller answered comes from query 3, one
    read for all such questions, which returns only question ids."""
    peers = [summary_row(actor=f"a_{n:032x}", minutes=n + 1) for n in range(25)]
    bq = AnswersBQ(summary=[*peers, summary_row(actor=ACTOR, minutes=500)])
    with caller(actor=ACTOR):
        (item,) = GatewayRuntime(salted(), bq_client=bq).list_questions()
    assert (item["answer_count"], item["caller_has_answered"], item["caller_answer_status"]) == (26, True, "ok")
    (read,) = bq.reads("answered")
    assert read.sql == ANSWERED_SQL and _qa().answered_sql(ACME) == ANSWERED_SQL
    assert read.params == {"question_ids": [QID], "owner_tokens": [token_of(QID, ACTOR)]}
    assert read.config.use_query_cache is False and read.kwargs["job_retry"] is None
    small = AnswersBQ(summary=[summary_row(actor=PEER)])
    with caller(actor=ACTOR):
        (item,) = GatewayRuntime(salted(), bq_client=small).list_questions()
    assert (item["caller_has_answered"], item["caller_answer_status"]) == (False, "ok")
    assert small.reads("answered") == []  # the preview held every answer: no extra read
    failing = FailingOwn(summary=peers, fail="@owner_tokens")
    with caller(actor=ACTOR):
        (item,) = GatewayRuntime(salted(), bq_client=failing).list_questions()
    assert item["caller_answer_status"] == "unavailable" and "caller_has_answered" not in item
    assert item["answer_count"] == 25


@pytest.mark.parametrize("who", ["shared_key", "anonymous", "no_salt"])
def test_only_an_oauth_caller_with_a_salt_reads_its_own_answer(who):
    cfg = {"shared_key": salted(), "anonymous": salted(requester_identity="none"),
           "no_salt": replace(ACME, telemetry=replace(ACME.telemetry, actor_hash_salt=""))}[who]
    own = {**summary_row(actor=ACTOR), "explanation": "Mine."}
    bq = AnswersBQ(summary=[summary_row(actor=ACTOR)], own=[own])
    with caller(actor="" if who == "shared_key" else ACTOR):
        shown = GatewayRuntime(cfg, bq_client=bq).get_question(QID, run_evidence=False)
    assert bq.reads("own") == [] and "caller_latest_answer" not in shown
    assert shown["caller_has_answered"] is False and "Mine." not in json.dumps(shown)


def test_the_own_explanation_survives_more_than_20_peers(warehouse):
    mine = put(warehouse, actor=ACTOR, minutes=120, explanation="Mine is the oldest of twenty-six answers.")
    peers = [put(warehouse, actor=f"a_{n:032x}", minutes=100 - n, choice=OTHER_CHOICE) for n in range(25)]
    with caller(actor=ACTOR):
        shown = GatewayRuntime(salted(), bq_client=warehouse).get_question(QID, run_evidence=False)
    assert shown["caller_latest_answer"]["explanation"] == "Mine is the oldest of twenty-six answers."
    assert shown["caller_latest_answer"]["answer_id"] == mine["answer_id"]
    assert [p["answer_id"] for p in shown["prior_answers"]] == [p["answer_id"] for p in peers[::-1][:20]]
    assert shown["prior_answers_truncated"] is True
    assert (shown["answer_count"], shown["caller_has_answered"]) == (26, True)


def test_a_slow_answers_view_costs_get_question_one_bounded_wait(monkeypatch):
    """Both reads share one deadline: a summary read that never finishes leaves no time for query 2."""
    import refdesk.server

    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.3)

    class Stalled(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            job = super().query(sql, job_config=job_config, **kwargs)
            if "v_question_answers_public" in sql:
                def result(timeout=None, **_):
                    raise TimeoutError  # as QueryJob.result does at its timeout
                job.result = result
            return job

    bq = Stalled(own=[{**summary_row(actor=ACTOR), "explanation": "Mine."}])
    with caller(actor=ACTOR):
        shown = GatewayRuntime(salted(), bq_client=bq).get_question(QID, run_evidence=False)
    assert shown["runtime_state"] == "answers_unavailable"
    assert shown["caller_answer_status"] == "unavailable" and "caller_has_answered" not in shown


def test_a_hanging_client_call_costs_one_wall_clock_wait(monkeypatch):
    """A client call that blocks (a poll, a duplicate-job lookup, a page) whatever its own timeout: the caller waits
    only until the shared deadline, and the job, once its handle arrives, is cancelled."""
    import refdesk.server

    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.4)
    release, cancelled = threading.Event(), threading.Event()

    class Hanging(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            job = super().query(sql, job_config=job_config, **kwargs)
            if "v_question_answers_public" in sql:
                def result(timeout=None, **_):
                    release.wait(10)  # ignores its timeout, as a stuck HTTP read does
                    return []
                job.result = result
                job.cancel = lambda **_: cancelled.set()
            return job

    started = time.monotonic()
    with caller(actor=ACTOR):
        shown = GatewayRuntime(salted(), bq_client=Hanging()).get_question(QID, run_evidence=False)
    elapsed = time.monotonic() - started
    release.set()
    assert elapsed < 1.5 and shown["runtime_state"] == "answers_unavailable"
    assert cancelled.wait(2)


def test_a_job_handle_that_arrives_after_the_deadline_is_cancelled(monkeypatch):
    import refdesk.server

    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.3)
    release, cancelled = threading.Event(), threading.Event()

    class SlowSubmit(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            if "v_question_answers_public" not in sql:
                return super().query(sql, job_config=job_config, **kwargs)
            release.wait(10)  # the submission (or its conflict lookup) hangs past the deadline
            job = super().query(sql, job_config=job_config, **kwargs)
            job.cancel = lambda **_: cancelled.set()
            return job

    rt = GatewayRuntime(salted(read_cache_s=0), bq_client=SlowSubmit())
    with caller():
        assert rt.list_questions()[0]["answers_status"] == "unavailable"
    release.set()
    assert cancelled.wait(2)


@pytest.mark.parametrize("error", [TimeoutError, gexc.RetryError])
def test_a_read_that_times_out_or_exhausts_its_retry_cancels_its_job(error):
    cancelled = threading.Event()

    class Failing(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            job = super().query(sql, job_config=job_config, **kwargs)
            if "v_question_answers_public" in sql:
                def result(timeout=None, **_):
                    raise error("deadline") if error is TimeoutError else error("deadline", cause=None)
                job.result = result
                job.cancel = lambda **_: cancelled.set()
            return job

    with caller():
        assert GatewayRuntime(salted(), bq_client=Failing()).list_questions()[0]["answers_status"] == "unavailable"
    assert cancelled.wait(2)


def new_answer_threads(before: set[threading.Thread]) -> list[threading.Thread]:
    """The answers read threads started since `before` was taken."""
    return [thread for thread in threading.enumerate() if thread not in before and thread.name == "refdesk-answers"]


def test_a_late_job_handle_is_cancelled_and_never_polled_or_read(monkeypatch):
    """The handle arrives after the caller has gone: the job is cancelled, and the thread neither polls it nor
    fetches a row."""
    import refdesk.server

    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.3)
    release, cancelled = threading.Event(), threading.Event()
    touched: list[str] = []

    class SlowSubmit(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            if "v_question_answers_public" not in sql:
                return super().query(sql, job_config=job_config, **kwargs)
            release.wait(10)  # the submission hangs past the deadline
            job = super().query(sql, job_config=job_config, **kwargs)
            inner = job.result

            def result(**kw):
                touched.append("result")

                def rows():
                    for row in inner(**kw):
                        touched.append("row")
                        yield SimpleNamespace(items=row.items)
                return rows()
            job.result = result
            job.cancel = lambda **_: cancelled.set()
            return job

    rt = GatewayRuntime(salted(read_cache_s=0), bq_client=SlowSubmit(summary=[summary_row(actor=PEER)]))
    before = set(threading.enumerate())
    with caller():
        assert rt.list_questions()[0]["answers_status"] == "unavailable"
    readers = new_answer_threads(before)
    release.set()
    for thread in readers:
        thread.join(5)
    assert len(readers) == 1 and not readers[0].is_alive()
    assert cancelled.wait(2) and touched == []


def test_a_client_built_after_the_caller_has_gone_submits_no_job(monkeypatch):
    """A cold runtime whose BigQuery client takes longer to build than the caller waits: once it is built, the
    abandoned read submits nothing, so no late job can bill."""
    import refdesk.server

    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.3)
    built, release = AnswersBQ(summary=[summary_row(actor=PEER)]), threading.Event()

    def slow_client(project=None, location=None):
        release.wait(10)  # an ADC lookup, say, that outlasts the caller
        return built

    monkeypatch.setattr(refdesk.server.bigquery, "Client", slow_client)
    rt = GatewayRuntime(salted(read_cache_s=0))  # no client yet
    before = set(threading.enumerate())
    with caller():
        assert rt.list_questions()[0]["answers_status"] == "unavailable"
    readers = new_answer_threads(before)
    release.set()
    for thread in readers:
        thread.join(5)
    assert len(readers) == 1 and not readers[0].is_alive()
    assert built.answer_reads == []


def test_a_read_abandoned_between_rows_fetches_no_further_row(monkeypatch):
    import refdesk.server

    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.3)
    first_row, fetched = threading.Event(), []

    class SlowPages(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            job = super().query(sql, job_config=job_config, **kwargs)
            if "v_question_answers_public" in sql:
                inner = job.result

                def result(**kw):
                    def rows():
                        for n, row in enumerate(inner(**kw)):
                            if n == 0:
                                first_row.wait(10)  # the first page arrives after the caller has gone
                            fetched.append(n)
                            yield SimpleNamespace(items=row.items)
                    return rows()
                job.result = result
            return job

    peers = [summary_row(actor=f"a_{n:032x}", minutes=n + 1) for n in range(5)]
    rt = GatewayRuntime(salted(read_cache_s=0), bq_client=SlowPages(summary=peers))
    before = set(threading.enumerate())
    with caller():
        assert rt.list_questions()[0]["answers_status"] == "unavailable"
    readers = new_answer_threads(before)
    first_row.set()
    for thread in readers:
        thread.join(5)
    assert len(readers) == 1 and fetched == [0]  # the row in hand when it learned the caller had gone, no other


def test_busy_answers_read_slots_fail_fast_and_free_up_when_their_threads_end(monkeypatch, caplog):
    """Reads stuck in the client library hold their slots after their callers have gone; with every slot taken, a
    read is unavailable at once and starts no thread, and once the stuck threads end, reads run again."""
    import refdesk.server

    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.3)
    monkeypatch.setattr(refdesk.server, "MAX_CONCURRENT_ANSWER_READS", 2, raising=False)  # read when built
    release = threading.Event()

    class Stuck(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            job = super().query(sql, job_config=job_config, **kwargs)
            if "v_question_answers_public" in sql and not release.is_set():
                inner = job.result

                def result(**kw):
                    release.wait(10)  # a stalled HTTP read, whatever its timeout
                    return inner(**kw)
                job.result = result
            return job

    bq = Stuck(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(salted(read_cache_s=0), bq_client=bq)
    before = set(threading.enumerate())
    with caller():
        for _ in range(2):
            assert rt.list_questions()[0]["answers_status"] == "unavailable"
        stuck = new_answer_threads(before)
        started = time.monotonic()
        assert rt.list_questions()[0]["answers_status"] == "unavailable"
        assert time.monotonic() - started < 0.2  # at once, not after the 0.3 s deadline
    assert len(stuck) == 2 and new_answer_threads(before) == stuck and len(bq.answer_reads) == 2
    assert "Answers summary unavailable (AnswerReadsBusy)." in caplog.text
    release.set()
    for thread in stuck:
        thread.join(5)
    with caller():
        assert rt.list_questions()[0]["answer_count"] == 1


def test_a_read_refused_for_busy_slots_is_never_cached():
    """Every read slot taken says this instance is full, not that the view is broken: the refusal is unavailable for
    its own caller, but the next caller after a slot frees reads afresh instead of a cached failure."""
    bq = AnswersBQ(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(salted(), bq_client=bq)  # read_cache_s 30: a cached failure would last 30 s
    held = 0
    while rt._answer_read_slots.acquire(blocking=False):
        held += 1
    with caller():
        assert rt.list_questions()[0]["answers_status"] == "unavailable"
        for _ in range(held):
            rt._answer_read_slots.release()
        assert rt.list_questions()[0]["answer_count"] == 1
    assert len(bq.answer_reads) == 1


# --- One shared read, one admission ---------------------------------------------------------------------------------

def test_two_cold_callers_spend_one_admission_on_one_read(monkeypatch):
    """The leader is elected before it is admitted, so a caller that arrives while the leader's admission is still
    pending waits for its read and is never charged."""
    bq = AnswersBQ(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(_throttled(10), bq_client=bq)
    admissions: list[str] = []
    second = threading.Event()
    real = rt._throttle

    def slow_admission(*args: Any, **kwargs: Any) -> None:
        admissions.append(telemetry.current_actor_id.get())
        if len(admissions) == 2:
            second.set()
        second.wait(0.5)  # hold the admission open long enough for the other cold caller to arrive
        return real(*args, **kwargs)

    monkeypatch.setattr(rt, "_throttle", slow_admission)
    start, counts = threading.Barrier(2), []

    def ask(actor: str) -> None:
        with caller(actor=actor):
            start.wait(2)
            counts.append(rt.list_questions()[0]["answer_count"])

    threads = [threading.Thread(target=ask, args=(actor,)) for actor in (ACTOR, PEER)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    assert counts == [1, 1] and len(admissions) == 1 and len(bq.reads("summary")) == 1


def test_a_leader_refused_admission_hands_the_read_to_a_waiting_caller(monkeypatch):
    bq = AnswersBQ(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(_throttled(1), bq_client=bq)
    with caller(actor=ACTOR):
        rt._throttle("other", None, {})  # the leader's one admission this minute is spent
    waiter_started = threading.Event()
    real = rt._throttle

    def admission(*args: Any, **kwargs: Any) -> None:
        if telemetry.current_actor_id.get() == ACTOR:
            waiter_started.wait(2)
            time.sleep(0.2)  # the waiter is waiting on this caller's flight
        return real(*args, **kwargs)

    monkeypatch.setattr(rt, "_throttle", admission)
    outcome: dict[str, Any] = {}

    def lead() -> None:
        with caller(actor=ACTOR):
            try:
                rt.list_questions()
            except ToolError as exc:
                outcome["leader"] = str(exc)

    leader = threading.Thread(target=lead)
    leader.start()
    deadline = time.monotonic() + 2
    while rt._answers_flight is None:  # elected before its admission is decided
        assert time.monotonic() < deadline, "the leader never took the flight before its admission"
        time.sleep(0.005)
    waiter = threading.Thread(target=lambda: outcome.update(waiter=ask_as(rt, PEER)))
    waiter.start()
    waiter_started.set()
    for thread in (leader, waiter):
        thread.join(5)
    assert outcome["leader"].startswith("Rate limit: this server allows 1 queries per minute")
    assert outcome["waiter"]["answer_count"] == 1 and len(bq.reads("summary")) == 1


def ask_as(rt: GatewayRuntime, actor: str) -> dict[str, Any]:
    with caller(actor=actor):
        return rt.list_questions()[0]


def test_concurrent_cold_callers_share_one_summary_read():
    release, entered = threading.Event(), threading.Event()

    class Slow(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            job = super().query(sql, job_config=job_config, **kwargs)
            if "row_kind" in sql:
                inner = job.result

                def result(**kw):
                    entered.set()
                    release.wait(5)
                    return inner(**kw)
                job.result = result
            return job

    bq = Slow(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(salted(), bq_client=bq)
    counts: list[int] = []

    def ask() -> None:
        with caller():
            counts.append(rt.list_questions()[0]["answer_count"])

    first = threading.Thread(target=ask)
    first.start()
    assert entered.wait(2)
    others = [threading.Thread(target=ask) for _ in range(3)]
    for thread in others:
        thread.start()
    time.sleep(0.2)
    release.set()
    for thread in (first, *others):
        thread.join(5)
    assert counts == [1, 1, 1, 1] and len(bq.reads("summary")) == 1


def test_a_waiter_gives_up_at_its_own_deadline_and_the_read_goes_on(monkeypatch):
    import refdesk.server

    release, entered = threading.Event(), threading.Event()

    class Slow(AnswersBQ):
        def query(self, sql, job_config=None, **kwargs):
            job = super().query(sql, job_config=job_config, **kwargs)
            if "row_kind" in sql:
                inner = job.result

                def result(**kw):
                    entered.set()
                    release.wait(5)
                    return inner(**kw)
                job.result = result
            return job

    bq = Slow(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(salted(), bq_client=bq)
    leader: list[dict[str, Any]] = []

    def lead() -> None:
        with caller():
            leader.append(rt.list_questions()[0])

    thread = threading.Thread(target=lead)
    thread.start()
    assert entered.wait(2)
    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 0.2)  # the waiter's own, shorter deadline
    started = time.monotonic()
    with caller():
        waited = rt.list_questions()[0]
    assert waited["answers_status"] == "unavailable" and time.monotonic() - started < 1.0
    release.set()
    thread.join(5)
    assert leader[0]["answer_count"] == 1 and len(bq.reads("summary")) == 1
    with caller():
        assert rt.list_questions()[0]["answer_count"] == 1  # the leader's read was published
    assert len(bq.reads("summary")) == 1


def test_a_failure_is_cached_briefly_and_never_replaces_a_fresh_success():
    import refdesk.server

    def lifetime(rt: GatewayRuntime, before: float) -> float:
        return rt._answers_entry.expires - before

    rt = GatewayRuntime(salted(read_cache_s=120), bq_client=AnswersBQ())
    before = time.monotonic()
    rt._publish_summary(refdesk.server._SummaryFlight(1), None, 120)
    assert 30 <= lifetime(rt, before) < 31  # min(read_cache_s, 30)
    before = time.monotonic()
    rt._publish_summary(refdesk.server._SummaryFlight(2), {QID: _qa().QuestionSummary()}, 120)
    assert 120 <= lifetime(rt, before) < 121 and rt._answers_entry.seq == 2
    rt._publish_summary(refdesk.server._SummaryFlight(3), None, 120)  # a failure while that success is fresh
    assert rt._answers_entry.seq == 2 and rt._answers_entry.summary is not None
    rt._publish_summary(refdesk.server._SummaryFlight(1), {QID: _qa().QuestionSummary()}, 120)  # an older read
    assert rt._answers_entry.seq == 2
    rt._answers_entry = rt._answers_entry._replace(expires=time.monotonic() - 1)  # the success expires
    rt._publish_summary(refdesk.server._SummaryFlight(4), None, 120)
    assert rt._answers_entry.seq == 4 and rt._answers_entry.summary is None
    short = GatewayRuntime(salted(read_cache_s=10), bq_client=AnswersBQ())
    before = time.monotonic()
    short._publish_summary(refdesk.server._SummaryFlight(1), None, 10)
    assert 10 <= lifetime(short, before) < 11


def _throttled(limit: int, **questions: Any):
    cfg = salted(**questions)
    return replace(cfg, limits=replace(cfg.limits, actor_requests_per_minute=limit))


def test_an_answers_read_counts_against_the_per_minute_limit_once_per_call():
    bq = AnswersBQ(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(_throttled(2, read_cache_s=0), bq_client=bq)
    with caller(actor=ACTOR):
        rt.list_questions()                         # 1: query 1
        rt.get_question(QID, run_evidence=False)    # 2: query 1 and query 2, one admission
        with pytest.raises(ToolError, match=r"^Rate limit: this server allows 2 queries per minute per caller"):
            rt.list_questions()
    assert len(bq.reads("summary")) == 2


def test_a_cached_summary_costs_no_admission_and_evidence_shares_the_calls():
    bq = AnswersBQ(summary=[summary_row(actor=PEER)])
    rt = GatewayRuntime(_throttled(1), bq_client=bq)
    with caller():  # a shared key: no query 2
        rt.list_questions()                         # 1: the cold read
        for _ in range(3):
            rt.list_questions()                     # the cache: free
            rt.get_question(QID, run_evidence=False)
    assert len(bq.reads("summary")) == 1
    fresh = GatewayRuntime(_throttled(1), bq_client=AnswersBQ(summary=[summary_row(actor=PEER)]))
    with caller(actor=ACTOR):
        shown = fresh.get_question(QID)             # query 1, query 2 and evidence: still one admission
        assert shown["evidence_status"] == "ran"
        with pytest.raises(ToolError, match=r"^Rate limit"):
            fresh.get_question(QID, run_evidence=False)


# --- 64 KiB ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
def test_get_question_keeps_a_24_kib_own_explanation_beside_20_peers_and_3_metrics(tmp_path, version, monkeypatch):
    """The authored question and the caller's own answer are kept whole, then metric rows, then prior answers."""
    jwt = pytest.importorskip("jwt")
    from cryptography.hazmat.primitives.asymmetric import rsa

    grouped = [
        {**THIRD_METRIC, "id": f"by_country_{n}", "date_grain": "day", "group_by": ["country"], "max_rows": 100}
        for n in range(3)
    ]
    item = entry(evidence={"metrics": grouped, "facts": facts_of(CJK * 600)})
    explanation = EMOJI * 1023  # the most a recorded explanation may add to a tool result: 24 bytes each, 24,558
    assert len(json.dumps(explanation)) * 2 + 2 <= 24 * 1024
    issuer, audience = "https://idp.acme.example", "refdesk-api"
    for name, value in {"REFDESK_OAUTH_ISSUER": issuer, "REFDESK_OAUTH_AUDIENCE": audience,
                        "REFDESK_OAUTH_JWKS_URI": f"{issuer}/jwks", "REFDESK_ACTOR_HASH_SALT": SALT}.items():
        monkeypatch.setenv(name, value)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: {"keys": [{**public, "kid": "k1"}]})
    bearer = jwt.encode({"iss": issuer, "aud": audience, "sub": "subject-zoe", "exp": 4_102_444_800,
                         "groups": [MARKETING]}, key, algorithm="RS256", headers={"kid": "k1"})
    cfg = load_gateway_config(estate(tmp_path, item))
    peers = [summary_row(actor=f"a_{n:032x}", minutes=n + 1, name=CJK * 60, choice=OTHER_CHOICE) for n in range(20)]

    class OwnAnswer(AnswersBQ):  # the caller's actor id is derived from the token: answer query 2 for any token
        def query(self, sql, job_config=None, **kwargs):
            if "@owner_token" in sql:
                self.own = [{**summary_row(minutes=300), "owner_token": job_config.query_parameters[1].value,
                             "explanation": explanation}]
            return super().query(sql, job_config=job_config, **kwargs)

    rows = [{"date_bucket": "2026-10-01", "country": CJK * 40 + f"{i:03d}", "metric_value": "1.5"} for i in range(100)]
    bq = OwnAnswer(summary=peers, rows=rows)
    app, _ = build_asgi_app(cfg, bq_client=bq, keys_json=KEYS_JSON)
    with TestClient(app) as client:
        reply = Wire(client, version, headers={"Authorization": f"Bearer {bearer}"}).call(
            "get_question", {"question_id": QID})
    assert reply.status == 200, reply.raw
    assert result_bytes(reply.message["result"]) <= MAX_RESULT_BYTES
    content = reply.message["result"]["structuredContent"]
    assert content["caller_latest_answer"]["explanation"] == explanation  # kept whole
    assert content["evidence"]["facts"] == item["evidence"]["facts"] and content["prompt"] == item["prompt"]
    metrics = content["evidence"]["metrics"]
    assert all(m["status"] == "ok" and m["rows"] for m in metrics) and len(metrics) == 3, [(m["status"], m.get("reason"), len(m.get("rows", ()))) for m in metrics]
    assert 0 <= len(content["prior_answers"]) < 20 and content["prior_answers_truncated"] is True  # last to give way
    assert content["prior_answers"] == [
        {"answer_id": p["answer_id"], "choice_id": OTHER_CHOICE, "self_reported_name": CJK * 60,
         "identity_basis": "oauth", "question_revision": REVISION,
         "answered_at_utc": (NOW - dt.timedelta(minutes=n + 1)).isoformat().replace("+00:00", "Z"),
         "stale_for_current_revision": False}
        for n, p in enumerate(peers[:len(content["prior_answers"])])
    ]


# --- list_tables.open_questions -------------------------------------------------------------------------------------

def _open(n: int, **changes: Any) -> dict[str, Any]:
    return entry(**{"id": f"q_open_{n}", "prompt": f"Question {n}: " + "why did ZZ revenue rise? " * 8, **changes})


def test_list_tables_points_to_the_open_questions_the_caller_may_see(tmp_path):
    entries = [
        _open(1), entry(id="q_closed", status="dismissed", dismissal_reason="Duplicate of the GeoIP review."),
        _open(2, audience_groups=[ANALYTICS], owner=ANALYTICS), _open(3), _open(4), _open(5),
    ]
    bq = AnswersBQ()
    rt = GatewayRuntime(salted(load(tmp_path, *entries)), bq_client=bq)
    with caller(MARKETING):
        pointer = rt.list_tables()["open_questions"]
    assert pointer["count"] == 4  # q_open_2 is analytics-only, q_closed is not open
    assert [i["id"] for i in pointer["items"]] == ["q_open_1", "q_open_3", "q_open_4"]  # the first three, file order
    first = pointer["items"][0]["prompt_preview"]
    assert set(pointer["items"][0]) == {"id", "prompt_preview"}
    assert first.startswith("Question 1: why did ZZ revenue rise?") and len(first) <= 100 and first.endswith("…")
    assert bq.answer_reads == [] and bq.executed_sql == []  # questions.yaml alone: no query
    with caller(PRIVACY):
        assert "open_questions" not in rt.list_tables()


def test_a_preview_cuts_text_without_spaces_mid_text(tmp_path):
    rt = GatewayRuntime(salted(load(tmp_path, _open(1, prompt="ZZ " + CJK * 200))), bq_client=AnswersBQ())
    with caller(MARKETING):
        (item,) = rt.list_tables()["open_questions"]["items"]
    assert item["prompt_preview"] == "ZZ " + CJK * 96 + "…"  # 100 characters, not "ZZ…"


@pytest.mark.parametrize("version", VERSIONS)
def test_open_questions_follow_the_selectors(version):
    with http_gateway(salted()) as gw:
        assert "open_questions" in structured(Wire(gw.client, version).call("list_tables"))
        scoped = Wire(gw.client, version, query="?toolsets=catalog")
        assert "open_questions" not in structured(scoped.call("list_tables"))  # list_questions is hidden


@pytest.mark.parametrize("version", VERSIONS)
def test_open_questions_never_cost_a_table(tmp_path, version):
    """Every table is still listed, across pages, beside a pointer of long prompts; each page fits 64 KiB."""
    entries = [_open(n, prompt=f"{n} " + EMOJI * 290) for n in range(5)]  # previews of 99 emoji, 24 bytes each

    def listed(cfg, *, pointer: bool) -> list[str]:
        with http_gateway(cfg) as gw:
            wire, cursor, seen = Wire(gw.client, version), "", []
            while True:
                reply = wire.call("list_tables", {"cursor": cursor} if cursor else {})
                assert result_bytes(reply.message["result"]) <= MAX_RESULT_BYTES
                content = structured(reply)
                if pointer:
                    assert content["open_questions"]["count"] == 5 and content["open_questions"]["items"]
                seen += [t["fq_name"] for t in content["tables"]]
                if not (cursor := content.get("next_cursor") or ""):
                    return seen

    with_pointer = listed(salted(load(tmp_path / "a", *entries)), pointer=True)
    assert with_pointer and with_pointer == listed(salted(load(tmp_path / "b", absent=True)), pointer=False)


# --- The prompt and the tools/list budget ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
def test_the_review_prompt_needs_all_three_question_tools(version, tmp_path):
    with http_gateway(salted()) as gw:
        def prompts(query: str = "") -> list[str]:
            return [p["name"] for p in Wire(gw.client, version, query=query).result("prompts/list")["prompts"]]

        assert "review_open_questions" in prompts() and "review_open_questions" in prompts("?toolsets=questions")
        assert "review_open_questions" not in prompts("?read_only=true")  # answer_question is hidden there
        assert "review_open_questions" not in prompts("?toolsets=catalog,metrics")
        text = Wire(gw.client, version).result("prompts/get", {"name": "review_open_questions"})
        body = text["messages"][0]["content"]["text"]
        for step in ("list_questions", "get_question", "answer_question", "untrusted", "confirmation"):
            assert step in body
        hidden = Wire(gw.client, version, query="?read_only=true").send(
            "prompts/get", {"name": "review_open_questions"})
        assert "error" in hidden.message or hidden.message["result"].get("isError")
    with http_gateway(load(tmp_path, absent=True)) as gw:
        assert "review_open_questions" not in [
            p["name"] for p in Wire(gw.client, version).result("prompts/list")["prompts"]]


@pytest.mark.parametrize("version", VERSIONS)
def test_tools_list_fits_its_budget_with_every_question_tool(version):
    with http_gateway(salted()) as gw:
        reply = Wire(gw.client, version).send("tools/list")
        names = [t["name"] for t in reply.message["result"]["tools"]]
    assert {"list_questions", "get_question", "answer_question"} <= set(names)
    assert len(reply.raw) <= 30_000 and result_bytes(reply.message["result"]) <= 30_000


# --- Fixtures and helpers -------------------------------------------------------------------------------------------

def structured(reply) -> dict[str, Any]:
    assert reply.status == 200 and "error" not in reply.message, reply.raw
    result = reply.message["result"]
    assert not result.get("isError"), reply.raw
    return result["structuredContent"]


@pytest.fixture(scope="module")
def _warehouse():
    client = LocalBigQueryClient(now_utc=NOW)
    yield client
    client.close()


@pytest.fixture
def warehouse(_warehouse):
    yield _warehouse
    _warehouse.clear_query_cache()
    _warehouse.clear_live_jobs()
    _warehouse.clear_live_sink_rows()


def put(wh, *, actor: str, minutes: float, choice: str = CHOICE, name: str = "", revision: str = REVISION,
        explanation: str = "Edge ops rolled back a truncated GeoIP table.") -> dict[str, Any]:
    """One OAuth answer line as the gateway writes it (to `revision`, an earlier wording's when not the current one),
    exported to the warehouse's answers sink table."""
    record = _qa().build_answer(
        config=salted(), question=ACME.questions[0], revision=REVISION, choice_id=choice, explanation=explanation,
        respondent_name=name, client="claude_ai", actor_id=actor, actor_groups=(MARKETING,), rid="req_1",
        trace_id="tr_1",
    ).record
    record = {**record, "question_revision": revision}
    with wh._lock:
        sink.insert_event(wh._con, wh.project, "mcp_questions", timestamp=NOW - dt.timedelta(minutes=minutes),
                          insert_id=f"live-{record['answer_id']}", payload=record)
    return record

