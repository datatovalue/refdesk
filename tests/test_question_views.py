"""The four answers views, run as Terraform installs them (terraform/views.tf through the eval warehouse on DuckDB)
over sink rows shaped exactly like the gateway's answer lines.

Covers the startup record's exclusion, export-duplicate removal by answer_id, OAuth latest-wins (by actor_id in the
private views, by owner_token in the public one), append-only shared-key and anonymous answers, the public view's
projection, and the respondents view.
"""
from __future__ import annotations

import datetime as dt
import itertools
import re
from dataclasses import replace
from pathlib import Path

import pytest

from evals.warehouse import seed, sink
from evals.warehouse.client import LocalBigQueryClient
from refdesk.config import load_gateway_config
from refdesk.question_answers import build_answer, schema_init_record

ROOT = Path(__file__).resolve().parents[1]
UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 15, 5, 30, tzinfo=UTC)
ACME = load_gateway_config(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
QUESTION = ACME.questions[0]
PROJECT = "acme-analytics-mcp"  # the eval warehouse's billing project
PRIVATE, READ = f"`{PROJECT}.mcp_questions", f"`{PROJECT}.mcp_questions_read"
ACTOR_A, ACTOR_B = "a_" + "a" * 32, "a_" + "b" * 32
PUBLIC_COLUMNS = [
    "timestamp", "answer_id", "question_id", "question_revision", "question_digest_at_submit", "choice_id",
    "choice_label_snapshot", "self_reported_name", "identity_basis", "owner_token", "explanation",
]
_ids = itertools.count()


@pytest.fixture(scope="module")
def shared():
    client = LocalBigQueryClient(now_utc=NOW)
    # The eval estate seeds two answers (P15); every test here starts from an empty answers sink and adds its own.
    with client._lock:
        client._con.execute(f"DELETE FROM {seed.quote(PROJECT, 'mcp_questions', sink.RAW_TABLE)}")
    yield client
    client.close()


@pytest.fixture
def wh(shared):
    yield shared
    shared.clear_query_cache()
    shared.clear_live_sink_rows()


def config(identity: str = "hashed"):
    return replace(ACME, telemetry=replace(ACME.telemetry, actor_hash_salt="views-salt-0123456789"),
                   questions_config=replace(ACME.questions_config, requester_identity=identity))


def answer(*, actor: str = "", name: str = "", choice: str = "geoip_bug_backfill", identity: str = "hashed",
           email: str = "", explanation: str = "Edge ops rolled back a truncated GeoIP table.") -> dict:
    return build_answer(
        config=config(identity), question=QUESTION, revision=QUESTION.revision, choice_id=choice,
        explanation=explanation, respondent_name=name, client="claude_ai", actor_id=actor,
        actor_groups=("group:default/marketing",), rid="req_1", trace_id="tr_1", requester_email=email,
    ).record


def put(wh, record: dict, minutes_ago: float, insert_id: str = "") -> None:
    """One exported sink row; `live-` rows are removed again by the `wh` fixture."""
    with wh._lock:
        sink.insert_event(wh._con, wh.project, "mcp_questions", timestamp=NOW - dt.timedelta(minutes=minutes_ago),
                          insert_id=f"live-{insert_id or next(_ids)}", payload=record)


def select(wh, sql: str) -> list[dict]:
    return [dict(row.items()) for row in wh.query(sql).result()]


def test_the_views_install_where_terraform_puts_them():
    views = {view.key: view for view in sink.view_definitions(PROJECT)}
    assert {key: views[key].dataset for key in views if key.startswith("v_question")} == {
        "v_question_answers": "mcp_questions", "v_question_answers_latest": "mcp_questions",
        "v_question_respondents": "mcp_questions", "v_question_answers_public": "mcp_questions_read",
    }
    assert sink.sink_routes()["question_answer"] == "mcp_questions"


def test_the_schema_init_record_appears_in_no_view(wh):
    put(wh, schema_init_record(config()), 30)
    for table in (f"{PRIVATE}.v_question_answers`", f"{PRIVATE}.v_question_answers_latest`",
                  f"{PRIVATE}.v_question_respondents`", f"{READ}.v_question_answers_public`"):
        assert select(wh, f"SELECT * FROM {table}") == [], table
    raw = select(wh, f"SELECT COUNT(*) AS n FROM {PRIVATE}.run_googleapis_com_stdout`")
    assert raw == [{"n": 1}]


def test_export_duplicates_collapse_to_one_answer(wh):
    record = answer(name="Web Ops")
    put(wh, record, 10, "dup-1")
    put(wh, record, 10, "dup-2")  # the same line exported twice
    assert len(select(wh, f"SELECT * FROM {PRIVATE}.v_question_answers`")) == 2  # the raw extract keeps both
    latest = select(wh, f"SELECT answer_id FROM {PRIVATE}.v_question_answers_latest`")
    public = select(wh, f"SELECT answer_id FROM {READ}.v_question_answers_public`")
    assert latest == public == [{"answer_id": record["answer_id"]}]


def test_an_oauth_callers_newest_answer_replaces_its_earlier_ones(wh):
    first = answer(actor=ACTOR_A, choice="geoip_bug_backfill")
    second = answer(actor=ACTOR_A, choice="keep_zz_privacy_change")
    other = answer(actor=ACTOR_B, choice="geoip_bug_backfill")
    put(wh, second, 5)   # exported first, answered later
    put(wh, first, 20)   # a delayed export of the earlier answer never undoes the later one
    put(wh, other, 15)
    latest = select(wh, f"SELECT actor_id, choice_id FROM {PRIVATE}.v_question_answers_latest` ORDER BY actor_id")
    assert latest == [{"actor_id": ACTOR_A, "choice_id": "keep_zz_privacy_change"},
                      {"actor_id": ACTOR_B, "choice_id": "geoip_bug_backfill"}]
    public = select(wh, f"SELECT answer_id, owner_token FROM {READ}.v_question_answers_public`")
    assert {row["answer_id"] for row in public} == {second["answer_id"], other["answer_id"]}
    assert {row["owner_token"] for row in public} == {second["owner_token"], other["owner_token"]}


def test_equal_timestamps_break_on_the_larger_answer_id(wh):
    one, two = answer(actor=ACTOR_A), answer(actor=ACTOR_A, choice="keep_zz_privacy_change")
    put(wh, one, 7)
    put(wh, two, 7)
    expected = max(one["answer_id"], two["answer_id"])
    assert select(wh, f"SELECT answer_id FROM {PRIVATE}.v_question_answers_latest`") == [{"answer_id": expected}]
    assert select(wh, f"SELECT answer_id FROM {READ}.v_question_answers_public`") == [{"answer_id": expected}]


@pytest.mark.parametrize(("identity", "name"), [("hashed", "Web Ops"), ("none", "")])
def test_shared_key_and_anonymous_answers_are_append_only(wh, identity, name):
    answers = [answer(name=name, identity=identity, choice=choice)
               for choice in ("geoip_bug_backfill", "keep_zz_privacy_change", "geoip_bug_backfill")]
    for minutes, record in zip((30, 20, 10), answers, strict=True):
        put(wh, record, minutes)
    expected = {record["answer_id"] for record in answers}
    latest = select(wh, f"SELECT answer_id, identity_basis FROM {PRIVATE}.v_question_answers_latest`")
    public = select(wh, f"SELECT answer_id FROM {READ}.v_question_answers_public`")
    assert {row["answer_id"] for row in latest} == {row["answer_id"] for row in public} == expected
    assert {row["identity_basis"] for row in latest} == {"anonymous" if identity == "none" else "shared_key"}


def test_the_public_view_projects_only_impersonal_columns_and_oauth_explanations(wh):
    oauth = answer(actor=ACTOR_A, identity="email", email="zoe@acme.example", explanation="OAuth reason, own only.")
    shared = answer(name="Web Ops", explanation="Shared-key reason never leaves the private dataset.")
    anonymous = answer(identity="none", explanation="Anonymous reason never leaves the private dataset.")
    for minutes, record in ((3, oauth), (2, shared), (1, anonymous)):
        put(wh, record, minutes)
    result = wh.query(f"SELECT * FROM {READ}.v_question_answers_public` ORDER BY timestamp").result()
    assert [field.name for field in result.schema] == PUBLIC_COLUMNS
    rows = [dict(row.items()) for row in result]
    assert [(row["identity_basis"], row["explanation"]) for row in rows] == [
        ("oauth", "OAuth reason, own only."), ("shared_key", None), ("anonymous", None),
    ]
    assert rows[0]["owner_token"] == oauth["owner_token"] and rows[1]["owner_token"] is None
    assert rows[1]["self_reported_name"] == "Web Ops" and rows[2]["self_reported_name"] is None
    private = select(wh, f"SELECT identity_basis, explanation, requester_email, actor_id FROM "
                         f"{PRIVATE}.v_question_answers_latest` ORDER BY timestamp")
    assert [row["explanation"] for row in private] == [record["explanation"] for record in (oauth, shared, anonymous)]
    assert private[0]["requester_email"] == "zoe@acme.example" and private[0]["actor_id"] == ACTOR_A


def test_respondents_are_verified_emails_with_their_latest_answer(wh):
    early = answer(actor=ACTOR_A, identity="email", email="zoe@acme.example", choice="geoip_bug_backfill")
    late = answer(actor=ACTOR_A, identity="email", email="zoe@acme.example", choice="keep_zz_privacy_change")
    no_email = answer(actor=ACTOR_B)
    for minutes, record in ((20, early), (10, late), (5, no_email), (4, answer(name="Web Ops"))):
        put(wh, record, minutes)
    rows = select(wh, f"SELECT * FROM {PRIVATE}.v_question_respondents`")
    assert [(row["requester_email"], row["answer_id"], row["choice_id"]) for row in rows] == [
        ("zoe@acme.example", late["answer_id"], "keep_zz_privacy_change"),
    ]
    assert set(rows[0]) == {"timestamp", "question_id", "requester_email", "answer_id", "question_revision",
                            "choice_id", "identity_basis"}


# --- Terraform grants, read statically (terraform/tests/questions.tftest.hcl checks the planned values) -------------

def _resources() -> list[tuple[str, str, str]]:
    """(type, name, body) of every resource in terraform/*.tf."""
    found = []
    for path in sorted((ROOT / "terraform").glob("*.tf")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r'resource\s+"([a-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"\s*\{', text):
            depth, end = 1, match.end()
            while depth:
                depth += {"{": 1, "}": -1}.get(text[end], 0)
                end += 1
            found.append((match.group(1), match.group(2), text[match.end():end - 1]))
    return found


READ_ONLY_READER_ROLES = {
    "roles/bigquery.dataViewer", "roles/bigquery.jobUser", "roles/bigquery.metadataViewer",
    "roles/secretmanager.secretAccessor",
}


def test_terraform_never_grants_the_reader_a_write_role_or_anything_on_mcp_questions():
    reader_grants = [(kind, name, body) for kind, name, body in _resources()
                     if "google_service_account.mcp_reader" in body and kind != "google_cloud_run_v2_service"]
    assert reader_grants, "the reader's grants were not found"
    for kind, name, body in reader_grants:
        roles = set(re.findall(r'^\s*role\s*=\s*"([^"]+)"', body, flags=re.M))
        assert roles <= READ_ONLY_READER_ROLES, (kind, name, roles)
        assert "google_bigquery_dataset.mcp_questions[0]" not in body, (kind, name)
        assert "google_bigquery_dataset.mcp_questions." not in body, (kind, name)
    on_private = [(kind, name) for kind, name, body in _resources()
                  if re.search(r"dataset_id\s*=\s*google_bigquery_dataset\.mcp_questions\[0\]\.dataset_id", body)]
    # Every grant on mcp_questions is a dataset access entry: an IAM member would drop the authorized view.
    assert {kind for kind, _ in on_private} == {"google_bigquery_dataset_access", "google_bigquery_table"}
    assert sorted(name for kind, name in on_private if kind == "google_bigquery_dataset_access") == [
        "questions_public_view", "questions_sink_writer", "questions_triage_viewers",
    ]
    read_grants = [(kind, name) for kind, name, body in _resources()
                   if "google_bigquery_dataset.mcp_questions_read[0].dataset_id" in body and "mcp_reader" in body]
    assert read_grants == [("google_bigquery_dataset_iam_member", "questions_read_gateway_viewer")]
