"""Answers to data-team questions: `answer_question`'s validation, the answer record and its stdout emitter, and the
two fixed reads list_questions and get_question make of the answers.

The gateway holds no BigQuery write permission anywhere. An accepted answer is one flattened JSON line that
`emit_answer_line` writes straight to the process's stdout under a lock, never through `logging` (whose handlers
swallow write errors) and whatever `telemetry.enabled` says. A Cloud Logging sink routes `event: question_answer`
lines into the private answers dataset (`questions.dataset`, `mcp_questions`); the gateway reads answers back only
through the authorized view `questions.read_dataset.v_question_answers_public`. A failed write raises, so the caller
gets an error instead of a receipt for an answer nobody stored.

Who answered is one of three `identity_basis` values, never more than the deployment can vouch for:

- `oauth`: a verified OAuth caller. The record carries its pseudonymous `actor_id` and an `owner_token`, a per-question
  HMAC under `REFDESK_ACTOR_HASH_SALT`, so the gateway can find the caller's own answer without reading `actor_id`.
  Its newest answer to a question replaces its earlier ones in the views.
- `shared_key`: a static key a whole team may share. A typed `respondent_name` is required, and every answer stays
  (append-only): nobody on the key can replace a colleague's answer.
- `anonymous`: `questions.requester_identity: none`. Only `client` and `actor_groups` are kept; a name is refused.

Reading answers back, both reads of `v_question_answers_public`, parameterized and capped:

- Query 1 (`summary_sql`), the impersonal summary: every answer to every configured question, without the
  explanation (the SQL never names it). One read serves every caller for `questions.read_cache_s`; each caller then
  sees only the questions it may see (`answer_state`, `prior_answers`). The owner token is matched in memory to set
  `caller_has_answered` and never returned. A read that fails reads as `answers_unavailable`, never as zero answers.
- Query 2 (`own_answer_sql`), never cached and only for an OAuth caller: its newest answer, the explanation masked in
  SQL to its own owner token (`caller_latest_answer`), however many colleagues answered since.

Nothing here imports the MCP SDK, so the CLI and the config loader can use it.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import re
import sys
import threading
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from refdesk.feedback import _EMAIL_RE, _SECRET_RE, is_valid_requester_email
from refdesk.wire import INVISIBLE_CHARACTERS, sanitize_control_and_bidi

if TYPE_CHECKING:
    from refdesk.config import GatewayConfig
    from refdesk.questions import QuestionEntry

ANSWER_EVENT = "question_answer"
ANSWER_TYPE = "dev.refdesk.question_answer.v1"
LOGGER_NAME = "refdesk"  # every refdesk stdout line carries it; the sinks filter on it
# The startup record that makes the log sink create every column of the answers table before any view reads it. All
# views leave it out.
SCHEMA_INIT_ID = "__schema_init__"
REVISION_PATTERN = r"^rev_[0-9a-f]{12}$"
CHOICE_ID_PATTERN = r"^(?:__other__|[a-z0-9][a-z0-9_-]{1,63})$"
OTHER_CHOICE = "__other__"
OTHER_LABEL = "Other"
MIN_EXPLANATION_CHARS = 10
MAX_EXPLANATION_CHARS = 2000
# What an explanation may add to a tool result (`explanation_wire_bytes`: both copies a result carries), measured as
# the question's authored budget is, so the caller's own answer and the authored part together take at most 48 KiB
# of get_question's 64 KiB and metric rows always have room.
MAX_EXPLANATION_WIRE_BYTES = 24 * 1024
MAX_RESPONDENT_NAME_CHARS = 60
MAX_MARKS_PER_BASE = 2
IDENTITY_BASES = ("oauth", "shared_key", "anonymous")
SYNC_STATUS = "submitted_pending_warehouse_sync"
SYNC_NOTE = "Accepted for warehouse export; visible to all viewers in 1-2 minutes."
_NAME_PUNCTUATION = frozenset(" .,'()_-")
_TYPOGRAPHIC_APOSTROPHE = str.maketrans({"\u2019": "'"})
_LINE_BREAKS = re.compile(r"[\t\n\r\x0b\x0c\x85\u2028\u2029]")
_WHITESPACE_RUN = re.compile(r"\s+")
_EMIT_LOCK = threading.Lock()


class AnswerRejected(ValueError):
    """An answer the gateway refuses: closed question, stale revision, unknown choice, bad name or explanation."""


class AnswerNotRecorded(OSError):
    """Writing the answer line to stdout failed: nothing was recorded."""


class OwnerTokenUnavailable(AnswerRejected):
    """An OAuth answer needs REFDESK_ACTOR_HASH_SALT for its owner token, and none is configured."""


# --- Validation -----------------------------------------------------------------------------------------------------

def check_answerable(question: QuestionEntry, revision: str, choice_id: str) -> str:
    """The label snapshot of `choice_id` on `question` (`Other` for `__other__`), once the question is open, `revision`
    is its current revision and the choice is one of its own; AnswerRejected otherwise."""
    if question.status != "open":
        raise AnswerRejected(
            f"Question `{question.id}` is {question.status} and no longer takes answers; get_question shows its "
            "outcome."
        )
    if revision != question.revision:
        raise AnswerRejected(
            f"Stale revision: question `{question.id}` changed after it was read (its revision is now "
            f"{question.revision}). Call get_question again, show the user the current prompt and choices, and "
            "confirm their choice before answering."
        )
    for choice in question.choices:
        if choice["id"] == choice_id:
            return str(choice["label"])
    if choice_id == OTHER_CHOICE and question.allow_other:
        return OTHER_LABEL
    allowed = [str(choice["id"]) for choice in question.choices] + ([OTHER_CHOICE] if question.allow_other else [])
    raise AnswerRejected(f"Unknown choice `{choice_id}` for question `{question.id}`; use one of: {', '.join(allowed)}.")


def normalize_respondent_name(raw: str) -> str:
    """`raw` as the name an answer records: NFC, the typographic apostrophe (U+2019) folded to `'`, outer spaces
    removed. Only letters, combining marks (at most MAX_MARKS_PER_BASE after each letter or digit), decimal digits,
    spaces and `. , ' ( ) _ -` may appear, with at least one letter or digit, at most MAX_RESPONDENT_NAME_CHARS
    characters and nothing shaped like a secret. "" stays "" (no name given); anything else invalid raises."""
    if not isinstance(raw, str):
        raise AnswerRejected("`respondent_name` must be text.")
    if _LINE_BREAKS.search(raw) or INVISIBLE_CHARACTERS.search(raw) or sanitize_control_and_bidi(raw) != raw:
        raise AnswerRejected(
            "`respondent_name` holds a control, line-break, tab or invisible character; give the name as plain text."
        )
    name = unicodedata.normalize("NFC", raw).translate(_TYPOGRAPHIC_APOSTROPHE).strip(" ")
    if not name:
        return ""
    if len(name) > MAX_RESPONDENT_NAME_CHARS:
        raise AnswerRejected(f"`respondent_name` is longer than {MAX_RESPONDENT_NAME_CHARS} characters.")
    marks, after_base, has_base = 0, False, False
    for char in name:
        category = unicodedata.category(char)
        if category[0] == "M":
            marks += 1
            if not after_base or marks > MAX_MARKS_PER_BASE:
                raise AnswerRejected(
                    f"`respondent_name` stacks combining marks: at most {MAX_MARKS_PER_BASE} may follow a letter or "
                    "digit."
                )
            continue
        marks = 0
        after_base = category[0] == "L" or category == "Nd"
        has_base = has_base or after_base
        if not after_base and char not in _NAME_PUNCTUATION:
            raise AnswerRejected(
                "`respondent_name` may hold only letters, digits, spaces and . , ' ( ) _ - (for example "
                "\"Zoë Müller (Web Ops)\")."
            )
    if not has_base:
        raise AnswerRejected("`respondent_name` needs at least one letter or digit.")
    if _SECRET_RE.search(name):
        raise AnswerRejected("`respondent_name` appears to contain a secret or token.")
    return name


def explanation_wire_bytes(text: str) -> int:
    """Bytes `text` adds to a tool result with ASCII escapes (the largest any transport writes): once as a JSON string
    in structuredContent and once inside the escaped JSON text block, where its quotes are escaped again. An emoji
    takes 24 bytes, other non-ASCII text 12, ASCII 2."""
    return len(json.dumps(text, ensure_ascii=True)) + len(json.dumps(json.dumps(text, ensure_ascii=False))) - 2


def _screened(text: str) -> str:
    """`text` as the email, secret and length checks read it: NFKC-folded (a fullwidth `＠` is `@`) and without
    invisible format characters, so neither can hide an address or pad a reason."""
    return INVISIBLE_CHARACTERS.sub("", unicodedata.normalize("NFKC", text))


def clean_explanation(raw: str) -> str:
    """`raw` as an answer records it: control, bidi and tag characters removed, NFC, white space folded to single
    spaces. Refused when it looks like a pasted table (4 or more tabs or pipes, counted before folding), takes more
    than MAX_EXPLANATION_WIRE_BYTES in a tool result, is longer than MAX_EXPLANATION_CHARS, has fewer than
    MIN_EXPLANATION_CHARS visible characters, or holds a secret or an email address (both checked after folding and
    after removing invisible characters)."""
    if not isinstance(raw, str):
        raise AnswerRejected("`explanation` must be text.")
    if raw.count("\t") >= 4 or raw.count("|") >= 4:
        raise AnswerRejected(
            "`explanation` looks like a pasted data table; explain the reasoning in words without pasting rows."
        )
    text = _WHITESPACE_RUN.sub(" ", unicodedata.normalize("NFC", sanitize_control_and_bidi(raw))).strip()
    if explanation_wire_bytes(text) > MAX_EXPLANATION_WIRE_BYTES:
        raise AnswerRejected(
            f"`explanation` takes more than {MAX_EXPLANATION_WIRE_BYTES} bytes in a tool result; shorten it (an "
            "emoji counts 24 bytes, other non-ASCII characters 12, ASCII 2)."
        )
    if len(text) > MAX_EXPLANATION_CHARS:
        raise AnswerRejected(f"`explanation` exceeds {MAX_EXPLANATION_CHARS} characters.")
    screened = _screened(text)
    if len(screened.strip()) < MIN_EXPLANATION_CHARS:
        raise AnswerRejected(
            f"`explanation` needs at least {MIN_EXPLANATION_CHARS} visible characters saying why this choice fits."
        )
    if _SECRET_RE.search(text) or _SECRET_RE.search(screened):
        raise AnswerRejected("`explanation` appears to contain a secret or token; remove it and retry.")
    if _EMAIL_RE.search(text) or _EMAIL_RE.search(screened):
        raise AnswerRejected("`explanation` appears to contain an email address; remove personal data and retry.")
    return text


def identity_basis(requester_identity: str, actor_id: str) -> str:
    """`anonymous` under `questions.requester_identity: none`; else `oauth` for a verified OAuth actor and
    `shared_key` for a static key (which never has an actor id)."""
    if requester_identity == "none":
        return "anonymous"
    return "oauth" if actor_id else "shared_key"


def owner_token(salt: str, question_id: str, actor_id: str) -> str:
    """`ot_` and 24 hex of HMAC-SHA-256(salt, `question_owner|<question_id>|<actor_id>`): one caller's token for one
    question, which no other question's token reveals. Refused without a real salt (REFDESK_ACTOR_HASH_SALT); rotating
    it ends own-answer read-back and replacement for every earlier answer."""
    if not salt.strip() or salt == "refdesk-default":
        raise OwnerTokenUnavailable(
            "This gateway cannot record OAuth answers: REFDESK_ACTOR_HASH_SALT is not configured. Ask the data team."
        )
    message = f"question_owner|{question_id}|{actor_id}".encode("utf-8")
    return "ot_" + hmac.new(salt.encode("utf-8"), message, hashlib.sha256).hexdigest()[:24]


# --- The answer record ----------------------------------------------------------------------------------------------

def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def new_answer_id() -> str:
    """A fresh answer id, `ans_` and 24 hex of a random UUID: never derived from the content, so a delayed retry of an
    earlier answer can never take the place of a later one."""
    return f"ans_{uuid.uuid4().hex[:24]}"


@dataclass(frozen=True)
class AnswerSubmission:
    answer_id: str
    identity_basis: str
    submitted_at_utc: str
    record: dict[str, Any]       # the flattened stdout line (event question_answer)
    cloudevent: dict[str, Any]   # the same answer as a question_answer.v1 CloudEvent

    def receipt(self) -> dict[str, Any]:
        """What answer_question returns once the record is written."""
        return {
            "answer_id": self.answer_id,
            "question_id": self.record["question_id"],
            "revision": self.record["question_revision"],
            "choice_id": self.record["choice_id"],
            "identity_basis": self.identity_basis,
            "submitted_at_utc": self.submitted_at_utc,
            "sync_status": SYNC_STATUS,
            "note": SYNC_NOTE,
        }


def build_answer(
    *,
    config: GatewayConfig,
    question: QuestionEntry,
    revision: str,
    choice_id: str,
    explanation: str,
    respondent_name: str = "",
    client: str,
    actor_id: str,
    actor_groups: tuple[str, ...],
    rid: str = "",
    trace_id: str = "",
    requester_email: str = "",
) -> AnswerSubmission:
    """The answer to record for a caller who may see `question` (the caller checks visibility), or AnswerRejected.

    Checks run in the order a person can act on them: the question is open, `revision` is current, the choice is the
    question's; then the name for the identity basis (required on a shared key, refused when anonymous); then the
    explanation. Under `anonymous` the record keeps only `client` and `actor_groups` of the caller."""
    label = check_answerable(question, revision, choice_id)
    settings = config.questions_config
    basis = identity_basis(settings.requester_identity, actor_id)
    name = normalize_respondent_name(respondent_name)
    if basis == "anonymous" and name:
        raise AnswerRejected(
            "This gateway records answers anonymously, so it takes no name: leave `respondent_name` empty."
        )
    if basis == "shared_key" and not name:
        raise AnswerRejected(
            "This connection uses a shared team key, so the answer needs a name: ask the user for the name to record "
            "and pass it as `respondent_name`."
        )
    text = clean_explanation(explanation)
    if len(client) > 64 or any(len(group) > 128 for group in actor_groups):
        raise AnswerRejected("The caller's client or group names are too long to record.")
    token = owner_token(config.telemetry.actor_hash_salt, question.id, actor_id) if basis == "oauth" else ""
    if basis != "oauth":
        actor_id = requester_email = ""
    elif settings.requester_identity != "email" or not is_valid_requester_email(requester_email):
        requester_email = ""
    if basis == "anonymous":
        rid = trace_id = name = ""
    answer_id, now = new_answer_id(), _now_iso()
    source = f"gcp://{config.billing_project}/refdesk"
    fields: dict[str, Any] = {
        "client": client,
        "actor_id": actor_id,
        "actor_groups": list(actor_groups),
        "rid": rid[:64],
        "trace_id": trace_id[:64],
        "question_id": question.id,
        "question_revision": question.revision,
        "question_digest_at_submit": question.question_digest,
        "choice_id": choice_id,
        "choice_label_snapshot": label,
        "explanation": text,
        "self_reported_name": name,
        "identity_basis": basis,
        "owner_token": token,
        "requester_email": requester_email.lower(),
    }
    # Every scalar column is written on every line, empty when it does not apply, so the sink table's schema never
    # depends on which answer came first.
    record = {
        "logger": LOGGER_NAME,
        "severity": "INFO",
        "event": ANSWER_EVENT,
        "specversion": "1.0",
        "type": ANSWER_TYPE,
        "source": source,
        "answer_id": answer_id,
        "time": now,
        **fields,
    }
    data = {key: value for key, value in fields.items() if value not in ("", [])}
    cloudevent = {
        "specversion": "1.0", "type": ANSWER_TYPE, "source": source, "id": answer_id, "time": now,
        "datacontenttype": "application/json", "data": data,
    }
    return AnswerSubmission(answer_id, basis, now, record, cloudevent)


def emit_answer_line(record: Mapping[str, Any]) -> None:
    """Write `record` as one JSON line to the current `sys.stdout` and flush it, under a lock so concurrent answers
    never interleave. ASCII escapes keep the line writable whatever the stream's encoding. Raises AnswerNotRecorded
    when the write or the flush fails: the answer was not recorded."""
    line = json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    with _EMIT_LOCK:
        try:
            stream = sys.stdout
            stream.write(line + "\n")
            stream.flush()
        except (OSError, ValueError) as exc:  # ValueError: a closed stream
            raise AnswerNotRecorded(f"Writing the answer record failed ({type(exc).__name__}).") from exc


def schema_init_record(config: GatewayConfig) -> dict[str, Any]:
    """The startup record: an answer line with every scalar column set to SCHEMA_INIT_ID (`time` a real timestamp,
    as every answer has) and a non-empty `actor_groups`, so the log sink's first export creates the whole table,
    ARRAY column included, before Stage 2 creates the views over it."""
    sentinel = SCHEMA_INIT_ID
    return {
        "logger": LOGGER_NAME,
        "severity": "INFO",
        "event": ANSWER_EVENT,
        "specversion": "1.0",
        "type": ANSWER_TYPE,
        "source": f"gcp://{config.billing_project}/refdesk",
        "answer_id": sentinel,
        "time": _now_iso(),
        **{
            key: sentinel for key in (
                "client", "actor_id", "rid", "trace_id", "question_id", "question_revision",
                "question_digest_at_submit", "choice_id", "choice_label_snapshot", "explanation",
                "self_reported_name", "identity_basis", "owner_token", "requester_email",
            )
        },
        "actor_groups": [sentinel],
    }


def emit_schema_init(config: GatewayConfig) -> bool:
    """Write the startup record when questions.yaml has an entry; whether it did. Raises AnswerNotRecorded when the
    write fails."""
    if not config.questions:
        return False
    emit_answer_line(schema_init_record(config))
    return True


# --- Reading answers back -------------------------------------------------------------------------------------------
#
# The gateway reads answers only from `<billing>.<questions.read_dataset>.v_question_answers_public`, with two fixed
# queries. The summary (query 1) is the same for every caller: it names no explanation, is cached for
# `questions.read_cache_s`, and is filtered to the caller's visible questions afterwards; owner tokens are matched
# here and never returned. The own-answer read (query 2) runs uncached for an OAuth caller alone and returns its own
# explanation, masked in SQL by its owner token.

PUBLIC_VIEW = "v_question_answers_public"
PRIOR_ANSWERS_LIMIT = 20
SUMMARY_MAX_ROWS = 10_000  # the newest answers across every configured question
_OWNER_TOKEN = re.compile(r"ot_[0-9a-f]{24}")
_ANSWER_ID = re.compile(r"ans_[0-9a-f]{24}")
_REVISION = re.compile(REVISION_PATTERN.strip("^$"))
_CHOICE = re.compile(CHOICE_ID_PATTERN.strip("^$"))


def public_view(config: GatewayConfig) -> str:
    """`project.dataset.v_question_answers_public`, the only answers table the gateway reads."""
    return f"{config.billing_project}.{config.questions_config.read_dataset}.{PUBLIC_VIEW}"


def summary_sql(config: GatewayConfig) -> str:
    """Query 1: every caller's impersonal answer summary for `@question_ids`. It never names `explanation`."""
    return (
        "SELECT timestamp, answer_id, question_id, question_revision, choice_id, self_reported_name, identity_basis, "
        f"owner_token\nFROM `{public_view(config)}`\nWHERE question_id IN UNNEST(@question_ids)\n"
        f"ORDER BY timestamp DESC, answer_id DESC\nLIMIT {SUMMARY_MAX_ROWS}"
    )


def own_answer_sql(config: GatewayConfig) -> str:
    """Query 2: one OAuth caller's newest answer to `@question_id`, explanation included only under its own token."""
    return (
        "SELECT answer_id, question_revision, choice_id, self_reported_name, timestamp, "
        "IF(owner_token = @owner_token, explanation, NULL) AS explanation\n"
        f"FROM `{public_view(config)}`\nWHERE question_id = @question_id AND owner_token = @owner_token\n"
        "ORDER BY timestamp DESC, answer_id DESC\nLIMIT 1"
    )


def _utc_iso(value: Any) -> str | None:
    if isinstance(value, dt.datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
        return moment.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        try:
            return _utc_iso(dt.datetime.fromisoformat(value.replace("Z", "+00:00")))
        except ValueError:
            return None
    return None


def _shown_name(value: Any) -> str:
    """A respondent name as returned: names were checked when written, but the warehouse is not trusted to keep them
    so, so controls and invisible characters are removed and the length is capped again."""
    if not isinstance(value, str):
        return ""
    return INVISIBLE_CHARACTERS.sub("", sanitize_control_and_bidi(value)).strip()[:MAX_RESPONDENT_NAME_CHARS]


@dataclass(frozen=True)
class AnswerRow:
    """One row of query 1. `owner_token` stays inside the gateway: it is matched, never returned."""

    answered_at_utc: str
    answer_id: str
    question_id: str
    revision: str
    choice_id: str
    respondent_name: str
    identity_basis: str
    owner_token: str


def parse_answer_rows(rows: list[Mapping[str, Any]], question_ids: set[str]) -> list[AnswerRow]:
    """Query 1's rows for configured questions, newest first; a row of any other shape is skipped."""
    parsed = []
    for row in rows:
        answered_at = _utc_iso(row.get("timestamp"))
        answer_id, question_id = row.get("answer_id"), row.get("question_id")
        revision, choice_id, basis = row.get("question_revision"), row.get("choice_id"), row.get("identity_basis")
        if (
            answered_at is None or question_id not in question_ids or basis not in IDENTITY_BASES
            or not isinstance(answer_id, str) or not _ANSWER_ID.fullmatch(answer_id)
            or not isinstance(revision, str) or not _REVISION.fullmatch(revision)
            or not isinstance(choice_id, str) or not _CHOICE.fullmatch(choice_id)
        ):
            continue
        token = row.get("owner_token")
        parsed.append(AnswerRow(
            answered_at, answer_id, question_id, revision, choice_id, _shown_name(row.get("self_reported_name")),
            basis, token if basis == "oauth" and isinstance(token, str) and _OWNER_TOKEN.fullmatch(token) else "",
        ))
    parsed.sort(key=lambda r: (r.answered_at_utc, r.answer_id), reverse=True)
    return parsed


def caller_owner_token(config: GatewayConfig, question_id: str, actor_id: str) -> str:
    """The caller's owner token for `question_id` when its answers are `oauth` ones and a salt is configured; else
    "" (a shared key or an anonymous caller never has one, so it never reads an explanation back)."""
    if identity_basis(config.questions_config.requester_identity, actor_id) != "oauth":
        return ""
    try:
        return owner_token(config.telemetry.actor_hash_salt, question_id, actor_id)
    except OwnerTokenUnavailable:
        return ""


def answer_state(question: QuestionEntry, rows: list[AnswerRow] | None, token: str) -> dict[str, Any]:
    """The live answer fields of one question for one caller. `rows` are this question's rows of query 1, or None
    when the summary could not be read: then the state is `answers_unavailable`, never a count of zero."""
    closed = question.status != "open"
    if rows is None:
        return {"answers_status": "unavailable", "runtime_state": question.status if closed else "answers_unavailable"}
    current = [row for row in rows if row.revision == question.revision]
    state = question.status if closed else (
        "answered" if current else "needs_reconfirmation" if rows else "awaiting_answer"
    )
    return {
        "answers_status": "ok", "runtime_state": state, "answer_count": len(current),
        "caller_has_answered": bool(token) and any(row.owner_token == token for row in rows),
    }


def prior_answers(question: QuestionEntry, rows: list[AnswerRow]) -> list[dict[str, Any]]:
    """This question's answers as get_question previews them, newest first: no explanation, no owner token."""
    shown = []
    for row in rows[:PRIOR_ANSWERS_LIMIT]:
        item: dict[str, Any] = {"answer_id": row.answer_id, "choice_id": row.choice_id}
        if row.respondent_name:
            item["self_reported_name"] = row.respondent_name
        item.update(
            identity_basis=row.identity_basis, question_revision=row.revision, answered_at_utc=row.answered_at_utc,
            stale_for_current_revision=row.revision != question.revision,
        )
        shown.append(item)
    return shown


def own_answer(question: QuestionEntry, row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Query 2's row as `caller_latest_answer`, or None when it is not a well-formed answer. The explanation is cleaned
    again and left out if it no longer fits its 24 KiB budget."""
    answered_at = _utc_iso(row.get("timestamp"))
    answer_id, revision, choice_id = row.get("answer_id"), row.get("question_revision"), row.get("choice_id")
    if (
        answered_at is None or not isinstance(answer_id, str) or not _ANSWER_ID.fullmatch(answer_id)
        or not isinstance(revision, str) or not _REVISION.fullmatch(revision)
        or not isinstance(choice_id, str) or not _CHOICE.fullmatch(choice_id)
    ):
        return None
    out: dict[str, Any] = {"answer_id": answer_id, "choice_id": choice_id}
    if name := _shown_name(row.get("self_reported_name")):
        out["self_reported_name"] = name
    out.update(question_revision=revision, answered_at_utc=answered_at,
               stale_for_current_revision=revision != question.revision)
    explanation = row.get("explanation")
    if isinstance(explanation, str):
        text = sanitize_control_and_bidi(explanation)
        if explanation_wire_bytes(text) <= MAX_EXPLANATION_WIRE_BYTES:
            out["explanation"] = text
    return out
