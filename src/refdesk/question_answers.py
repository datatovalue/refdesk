"""Answers to data-team questions (`answer_question`): validation, the answer record and its stdout emitter.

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
# An explanation's size as escaped JSON (12 bytes per astral character), so the caller's own answer always fits a
# get_question result beside the question's 24 KiB authored part.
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
    """Bytes `text` takes as an escaped JSON string (ASCII escapes, the largest any transport writes)."""
    return len(json.dumps(text, ensure_ascii=True))


def _screened(text: str) -> str:
    """`text` as the email, secret and length checks read it: NFKC-folded (a fullwidth `＠` is `@`) and without
    invisible format characters, so neither can hide an address or pad a reason."""
    return INVISIBLE_CHARACTERS.sub("", unicodedata.normalize("NFKC", text))


def clean_explanation(raw: str) -> str:
    """`raw` as an answer records it: control, bidi and tag characters removed, NFC, white space folded to single
    spaces. Refused when it looks like a pasted table (4 or more tabs or pipes, counted before folding), takes more
    than MAX_EXPLANATION_WIRE_BYTES as JSON, is longer than MAX_EXPLANATION_CHARS, has fewer than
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
            f"`explanation` takes more than {MAX_EXPLANATION_WIRE_BYTES} bytes as JSON; shorten it (emoji and "
            "non-Latin text count up to 12 bytes per character)."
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
