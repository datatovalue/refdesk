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
# The spec's two queries, spelled out.
SUMMARY_COLUMNS = ("timestamp", "answer_id", "question_id", "question_revision", "choice_id", "self_reported_name",
                   "identity_basis", "owner_token")
OWN_SQL = (
    "SELECT answer_id, question_revision, choice_id, self_reported_name, timestamp, "
    "IF(owner_token = @owner_token, explanation, NULL) AS explanation\n"
    f"FROM `{PUBLIC}`\nWHERE question_id = @question_id AND owner_token = @owner_token\n"
    "ORDER BY timestamp DESC, answer_id DESC\nLIMIT 1"
)
LIVE_FIELDS = {"answers_status", "runtime_state", "answer_count", "caller_has_answered"}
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


class AnswersBQ(FakeBQClient):
    """FakeBQClient answering every read of v_question_answers_public itself: query 1 with `summary`, query 2 with
    the `own` rows under the asked owner token (its explanation masked to that token, as the SQL masks it), each with
    NotFound when `missing`. Any other query (a metric) is FakeBQClient's. Each answers read is recorded."""

    def __init__(self, summary=(), own=(), missing: bool = False, **kwargs: Any):
        kwargs.setdefault("referenced_tables", [ORDERS_REF])
        super().__init__(**kwargs)
        self.summary, self.own, self.missing = list(summary), list(own), missing
        self.answer_reads: list[SimpleNamespace] = []

    def query(self, sql: str, job_config=None, **kwargs: Any):
        if "v_question_answers_public" not in sql:
            return super().query(sql, job_config=job_config, **kwargs)
        params = {p.name: getattr(p, "values", None) or getattr(p, "value", None)
                  for p in job_config.query_parameters}
        self.answer_reads.append(SimpleNamespace(sql=sql, config=job_config, kwargs=kwargs, params=params))
        if self.missing:
            raise gexc.NotFound(f"Not found: Table {PUBLIC}", errors=[{"reason": "notFound"}])
        if "@owner_token" in sql:
            rows = [{k: v for k, v in row.items() if k != "owner_token"} for row in self.own
                    if row["owner_token"] == params["owner_token"] and row["question_id"] == params["question_id"]]
        else:
            rows = [row for row in self.summary if row["question_id"] in params["question_ids"]]
        return SimpleNamespace(
            job_id="bquxjob_answers", result=lambda timeout=None, max_results=None, **_: rows[:max_results],
            cancel=lambda **_: True,
        )

    def reads(self, which: str) -> list[SimpleNamespace]:
        own = which == "own"
        return [read for read in self.answer_reads if ("@owner_token" in read.sql) == own]


# --- Query 1: the impersonal summary -------------------------------------------------------------------------------

def test_query_1_reads_every_configured_question_and_never_names_an_explanation():
    sql = _qa().summary_sql(ACME)
    assert "explanation" not in sql.lower()
    select = re.match(r"SELECT (.+?)\nFROM `([^`]+)`\nWHERE question_id IN UNNEST\(@question_ids\)\n", sql)
    assert select and tuple(c.strip() for c in select.group(1).split(",")) == SUMMARY_COLUMNS
    assert select.group(2) == PUBLIC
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
    good = summary_row(actor=PEER)
    bad = [{**summary_row(), "answer_id": "x"}, {**summary_row(), "identity_basis": "root"},
           {**summary_row(), "question_id": "q_not_configured"}, {**summary_row(), "timestamp": None}]
    with caller():
        shown = GatewayRuntime(salted(), bq_client=AnswersBQ(summary=[good, *bad])).get_question(QID, run_evidence=False)
    assert [p["answer_id"] for p in shown["prior_answers"]] == [good["answer_id"]] and shown["answer_count"] == 1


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
    # an answer not yet in the cached summary still shows, and the two then agree
    assert first["caller_has_answered"] is True and first["answer_count"] == 1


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
    assert len(reply.raw) <= 28_000 and result_bytes(reply.message["result"]) <= 28_000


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


def put(wh, *, actor: str, minutes: float, choice: str = CHOICE, name: str = "",
        explanation: str = "Edge ops rolled back a truncated GeoIP table.") -> dict[str, Any]:
    """One OAuth answer line as the gateway writes it, exported to the warehouse's answers sink table."""
    record = _qa().build_answer(
        config=salted(), question=ACME.questions[0], revision=REVISION, choice_id=choice, explanation=explanation,
        respondent_name=name, client="claude_ai", actor_id=actor, actor_groups=(MARKETING,), rid="req_1",
        trace_id="tr_1",
    ).record
    with wh._lock:
        sink.insert_event(wh._con, wh.project, "mcp_questions", timestamp=NOW - dt.timedelta(minutes=minutes),
                          insert_id=f"live-{record['answer_id']}", payload=record)
    return record

