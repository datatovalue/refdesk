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

Reading answers back, every read of `v_question_answers_public` parameterized and capped:

- Query 1 (`summary_sql`), the impersonal summary: for every configured question, exact answer counts per revision
  over all of its answers and a preview of its newest ones, without the explanation (the SQL never names it). One read
  serves every caller for `questions.read_cache_s`; each caller then sees only the questions it may see
  (`answer_state`, `prior_answers`). The owner token is matched in memory to set `caller_has_answered` and never
  returned. A read that fails reads as `answers_unavailable`, never as zero answers.
- Query 2 (`own_answer_sql`), never cached and only for an OAuth caller in get_question: its newest answer, the
  explanation masked in SQL to its own owner token (`caller_latest_answer`), however many colleagues answered since.
  It is also the truth about that caller's own row in the summary (`with_own_answer`). When the cached preview of the
  question is partial, so cannot show whether the caller's earlier answer was counted, query 2 is
  `own_answer_snapshot_sql`, which also returns the question's exact counts per revision and newest answers from the
  same statement, in place of the cached ones.
- Query 3 (`answered_sql`), never cached and only for an OAuth caller in list_questions: which of its questions with
  more answers than the preview holds it answered, as question ids alone.

Nothing here imports the MCP SDK, so the CLI and the config loader can use it.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import threading
import unicodedata
import uuid
import weakref
from collections.abc import Iterable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass, field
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
# A line break with the blanks around it, removed to rejoin an address split over two lines (`jane@` / `acme.com`).
_LINE_JOIN = re.compile(r"[ \t]*[\n\u2028\u2029]\s*")
# An email address in any script: a Unicode local part and domain, and a top-level domain of letters only, so a time
# (`@10.30am`) or a version (`x@3.5`) never matches. feedback's ASCII pattern runs as well.
_UNICODE_EMAIL = re.compile(r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,}")
# An ideographic full stop, which IDNA reads as a label dot (NFKC folds the halfwidth one to it).
_LABEL_DOTS = str.maketrans({"\u3002": "."})
# Blanks right after the @ of a local part (`jane@<tab>acme.example`); an @ after a blank (`meet @ 10am`) keeps them.
_AFTER_AT = re.compile(r"(?<=[\w.%+-]@)\s+")
# Bars a pasted table separates its columns with, counted after NFKC folding (which makes a fullwidth `｜` a `|`).
_TABLE_BARS = "|\u00a6\u2223\u2502\u2503\u2506\u2507\u250a\u250b\u2551\u254e\u254f\u257d\u257f"
_BLANK_BRAILLE = "\u2800"
_EMIT_LOCK = threading.Lock()


class AnswerRejected(ValueError):
    """An answer the gateway refuses: closed question, stale revision, unknown choice, bad name or explanation."""


class AnswerNotRecorded(OSError):
    """Writing the answer line to stdout failed before any of its bytes were written: nothing was recorded."""


class AnswerDeliveryUncertain(OSError):
    """Writing the answer line failed part-way, or its flush failed after the line was handed over: the log may or may
    not hold it."""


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
            f"Stale revision: question `{question.id}` changed after it was read. Call get_question first, show the "
            "user the current prompt and choices, and confirm their choice before answering."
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


def _visible(text: str) -> list[str]:
    """The characters of `text` that show: no white space, combining mark, blank Braille pattern or invisible format
    character."""
    return [
        char for char in INVISIBLE_CHARACTERS.sub("", text)
        if not char.isspace() and char != _BLANK_BRAILLE and unicodedata.category(char)[0] != "M"
    ]


def _has_email(text: str) -> bool:
    """Whether `text` holds an email address: feedback's ASCII pattern, the Unicode one, and the Unicode one again
    with combining marks removed (a Devanagari vowel sign is not `\\w`), an ideographic full stop read as a dot and
    blanks right after the @ of a local part removed."""
    unmarked = "".join(char for char in text if unicodedata.category(char)[0] != "M")
    return bool(
        _EMAIL_RE.search(text) or _UNICODE_EMAIL.search(text)
        or _UNICODE_EMAIL.search(_AFTER_AT.sub("", unmarked.translate(_LABEL_DOTS)))
    )


def clean_explanation(raw: str) -> str:
    """`raw` as an answer records it: control, bidi and tag characters removed, NFC, white space folded to single
    spaces. Refused when it looks like a pasted table (4 or more tabs, or 4 or more column bars of any kind, counted
    on the NFKC-folded text before white space is folded), takes more than MAX_EXPLANATION_WIRE_BYTES in a tool
    result, is longer than MAX_EXPLANATION_CHARS, has fewer than MIN_EXPLANATION_CHARS visible characters as stored
    and as screened (or no letter or digit at all), or holds a secret or an email address in any script (both
    checked after folding, after removing invisible characters, and with line breaks removed so a token or an address
    split over two lines is still one; `_has_email` lists the forms of an address it finds)."""
    if not isinstance(raw, str):
        raise AnswerRejected("`explanation` must be text.")
    folded = unicodedata.normalize("NFKC", raw)
    if folded.count("\t") >= 4 or sum(folded.count(bar) for bar in _TABLE_BARS) >= 4:
        raise AnswerRejected(
            "`explanation` looks like a pasted data table; explain the reasoning in words without pasting rows."
        )
    sanitized = unicodedata.normalize("NFC", sanitize_control_and_bidi(raw))
    text = _WHITESPACE_RUN.sub(" ", sanitized).strip()
    if explanation_wire_bytes(text) > MAX_EXPLANATION_WIRE_BYTES:
        raise AnswerRejected(
            f"`explanation` takes more than {MAX_EXPLANATION_WIRE_BYTES} bytes in a tool result; shorten it (an "
            "emoji counts 24 bytes, other non-ASCII characters 12, ASCII 2)."
        )
    if len(text) > MAX_EXPLANATION_CHARS:
        raise AnswerRejected(f"`explanation` exceeds {MAX_EXPLANATION_CHARS} characters.")
    screened = _screened(text)
    shown = _visible(screened)
    if (
        len(_visible(text)) < MIN_EXPLANATION_CHARS or len(shown) < MIN_EXPLANATION_CHARS
        or not any(unicodedata.category(char)[0] in "LN" for char in shown)
    ):
        raise AnswerRejected(
            f"`explanation` needs at least {MIN_EXPLANATION_CHARS} visible characters, with letters or digits, "
            "saying why this choice fits."
        )
    joined = _LINE_JOIN.sub("", sanitized)
    variants = (text, screened, joined, _screened(joined))
    if any(_SECRET_RE.search(variant) for variant in variants):
        raise AnswerRejected("`explanation` appears to contain a secret or token; remove it and retry.")
    if any(_has_email(variant) for variant in variants):
        raise AnswerRejected("`explanation` appears to contain an email address; remove personal data and retry.")
    return text


def identity_basis(requester_identity: str, actor_id: str) -> str:
    """`anonymous` under `questions.requester_identity: none`; else `oauth` for a verified OAuth actor and
    `shared_key` for a static key (which never has an actor id)."""
    if requester_identity == "none":
        return "anonymous"
    return "oauth" if actor_id else "shared_key"


def records_email(requester_identity: str, actor_id: str, requester_email: str) -> bool:
    """Whether an answer from this caller records its sign-in email: only an OAuth caller under
    `questions.requester_identity: email` whose request carries a valid verified email (what build_answer writes)."""
    return (
        identity_basis(requester_identity, actor_id) == "oauth" and requester_identity == "email"
        and is_valid_requester_email(requester_email)
    )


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
    elif not records_email(settings.requester_identity, actor_id, requester_email):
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


def _handlers_on(stream: Any) -> list[logging.Handler]:
    """Every logging handler writing to `stream` (`telemetry.configure_logging` installs one, shared by the root and
    uvicorn loggers), in a fixed order so two emitters always take their locks alike."""
    loggers: Iterable[Any] = (logging.getLogger(), *list(logging.Logger.manager.loggerDict.values()))
    found = {
        id(handler): handler
        for logger in loggers if isinstance(logger, logging.Logger)
        for handler in logger.handlers if getattr(handler, "stream", None) is stream
    }
    return [found[key] for key in sorted(found)]


class _UnfinishedLines:
    """The streams an answer record stopped part-way on, so they end inside a line until a newline closes it. Kept
    by `id()` and matched with `is`, never hashed, so any stdout wrapper is tracked: unhashable, or slotted without a
    weak reference. A stream that takes a weak reference is held weakly, and its entry leaves as it dies (before its
    id can be reused); one that does not is held strongly, the newest few only. Changed under `_EMIT_LOCK`."""

    MAX_STRONG = 8

    def __init__(self) -> None:
        self._weak: dict[int, weakref.ReferenceType[Any]] = {}
        self._strong: dict[int, Any] = {}  # in insertion order: the oldest is dropped first

    def __contains__(self, stream: Any) -> bool:
        ref = self._weak.get(id(stream))
        return (ref is not None and ref() is stream) or self._strong.get(id(stream), self) is stream

    def add(self, stream: Any) -> None:
        key = id(stream)
        weak = self._weak

        def forget(ref: weakref.ReferenceType[Any]) -> None:  # runs as the stream dies, so no lock: a dict op
            if weak.get(key) is ref:
                weak.pop(key, None)

        try:
            weak[key] = weakref.ref(stream, forget)
        except TypeError:  # takes no weak reference
            self._strong.pop(key, None)
            self._strong[key] = stream
            while len(self._strong) > self.MAX_STRONG:
                del self._strong[next(iter(self._strong))]

    def discard(self, stream: Any) -> None:
        key = id(stream)
        ref = self._weak.get(key)
        if ref is not None and ref() is stream:
            del self._weak[key]
        if self._strong.get(key, self) is stream:
            del self._strong[key]


_BROKEN_LINES = _UnfinishedLines()


def _mark_broken(stream: Any) -> None:
    """Remember that `stream` ends inside an unfinished line."""
    _BROKEN_LINES.add(stream)


def _write_all(fd: int, data: bytes, stream: Any) -> None:
    """`data` written to `fd` in full with `os.write`, unbuffered. AnswerNotRecorded when not one byte was written,
    AnswerDeliveryUncertain when only part of it was, and then `stream` is marked as ending inside a line."""
    written = 0
    while written < len(data):
        try:
            count = os.write(fd, data[written:])
        except OSError as exc:
            if not written:
                raise AnswerNotRecorded(f"Writing the answer record failed ({type(exc).__name__}).") from exc
            _mark_broken(stream)
            raise AnswerDeliveryUncertain(
                f"Writing the answer record stopped after {written} of {len(data)} bytes ({type(exc).__name__})."
            ) from exc
        if count <= 0:
            if not written:
                raise AnswerNotRecorded("Writing the answer record failed (no bytes written).")
            _mark_broken(stream)
            raise AnswerDeliveryUncertain(f"Writing the answer record stopped after {written} of {len(data)} bytes.")
        written += count


def _close_broken_line(stream: Any, fd: int | None) -> None:
    """End the unfinished line an earlier partial write left on `stream` with a newline of its own, so the next record
    starts a line of its own instead of being glued to that fragment. AnswerNotRecorded when the newline cannot be
    written: nothing of the next record has been written then, and the stream stays marked."""
    if stream not in _BROKEN_LINES:
        return
    if fd is not None:
        try:
            _write_all(fd, b"\n", stream)  # one byte: written whole or not at all
        except AnswerNotRecorded as exc:
            raise AnswerNotRecorded(f"Ending the earlier unfinished line failed: {exc}") from exc
    else:
        try:
            count = stream.write("\n")
        except (OSError, ValueError) as exc:
            raise AnswerNotRecorded(f"Ending the earlier unfinished line failed ({type(exc).__name__}).") from exc
        if isinstance(count, int) and not isinstance(count, bool) and count < 1:
            raise AnswerNotRecorded("Ending the earlier unfinished line failed (nothing written).")
    _BROKEN_LINES.discard(stream)


def emit_answer_line(record: Mapping[str, Any]) -> None:
    """Write `record` as one JSON line to the current `sys.stdout`. ASCII escapes keep the line writable whatever the
    stream's encoding.

    A stream with a file descriptor (the process's stdout) gets the line's bytes straight from `os.write`, after the
    text already buffered in front of it is flushed, all while holding this module's lock and the lock of every
    logging handler on that stream: no other answer or log line can land inside it, however long it is. A stream
    without one (a test's StringIO) is written and flushed as text.

    When an earlier record stopped part-way, the stream is remembered as ending inside a line, and the next record
    first ends that line with a newline of its own; the mark is cleared only once that newline is written.

    Raises AnswerNotRecorded when the line certainly was not written (flushing the text before it failed, ending an
    earlier unfinished line failed, or not one of its bytes was), and AnswerDeliveryUncertain when it may have been
    (only part of it was written, the stream reported taking only part of it, or the stream took it and then failed
    to flush)."""
    line = json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n"
    stream = sys.stdout
    with _EMIT_LOCK, ExitStack() as held:
        for handler in _handlers_on(stream):
            handler.acquire()
            held.callback(handler.release)
        try:
            fd = stream.fileno()
        except (AttributeError, OSError, ValueError):  # io.UnsupportedOperation is both; ValueError: a closed stream
            fd = None
        if fd is not None:
            try:
                stream.flush()
            except (OSError, ValueError) as exc:
                raise AnswerNotRecorded(f"Flushing stdout before the answer record failed ({type(exc).__name__}).") from exc
            _close_broken_line(stream, fd)
            _write_all(fd, line.encode("ascii"), stream)
            return
        _close_broken_line(stream, None)
        try:
            written = stream.write(line)
        except (OSError, ValueError) as exc:
            raise AnswerNotRecorded(f"Writing the answer record failed ({type(exc).__name__}).") from exc
        if isinstance(written, int) and not isinstance(written, bool) and written < len(line):
            if written <= 0:
                raise AnswerNotRecorded("Writing the answer record failed (nothing written).")
            _mark_broken(stream)
            raise AnswerDeliveryUncertain(f"Writing the answer record stopped after {written} of {len(line)} characters.")
        try:
            stream.flush()
        except (OSError, ValueError) as exc:
            raise AnswerDeliveryUncertain(
                f"Flushing the answer record failed after it was written ({type(exc).__name__})."
            ) from exc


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
    """Write the startup record when questions.yaml has an entry; whether it did. Raises AnswerNotRecorded or
    AnswerDeliveryUncertain (both OSErrors) when the write fails."""
    if not config.questions:
        return False
    emit_answer_line(schema_init_record(config))
    return True


# --- Reading answers back -------------------------------------------------------------------------------------------
#
# The gateway reads answers only from `<billing>.<questions.read_dataset>.v_question_answers_public`, with three fixed
# queries. The summary (query 1) is the same for every caller: it names no explanation, is cached for
# `questions.read_cache_s`, and is filtered to the caller's visible questions afterwards; owner tokens are matched
# here and never returned. The own-answer read (query 2) runs uncached for an OAuth caller alone and returns its own
# explanation, masked in SQL by its owner token, and the question's exact counts and newest answers when the cached
# preview of it is partial. The answered check (query 3) runs uncached for an OAuth caller whose
# questions have more answers than the summary previews, and returns only question ids.

PUBLIC_VIEW = "v_question_answers_public"
PRIOR_ANSWERS_LIMIT = 20
# Query 1 previews one answer more per question than get_question shows.
PREVIEW_ROWS = PRIOR_ANSWERS_LIMIT + 1
# Count rows (one per question and revision) query 1 may return beside the previews; more reads as unavailable.
SUMMARY_MAX_COUNT_ROWS = 10_000
_OWNER_TOKEN = re.compile(r"ot_[0-9a-f]{24}")
_ANSWER_ID = re.compile(r"ans_[0-9a-f]{24}")
_REVISION = re.compile(REVISION_PATTERN.strip("^$"))
_CHOICE = re.compile(CHOICE_ID_PATTERN.strip("^$"))


def public_view(config: GatewayConfig) -> str:
    """`project.dataset.v_question_answers_public`, the only answers table the gateway reads."""
    return f"{config.billing_project}.{config.questions_config.read_dataset}.{PUBLIC_VIEW}"


def summary_sql(config: GatewayConfig) -> str:
    """Query 1, every caller's impersonal answer summary for `@question_ids`, in two kinds of row: `count`, the exact
    number of answers per question and revision over every answer (no cap ever cuts a count short), and `preview`, each
    question's PREVIEW_ROWS newest answers. It never names `explanation`."""
    return (
        "WITH answers AS (\n"
        "  SELECT timestamp, answer_id, question_id, question_revision, choice_id, self_reported_name, identity_basis, "
        "owner_token\n"
        f"  FROM `{public_view(config)}`\n"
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
        f"WHERE preview_rank <= {PREVIEW_ROWS}"
    )


def summary_max_rows(question_count: int) -> int:
    """The most rows query 1 may return for `question_count` questions: every preview row and SUMMARY_MAX_COUNT_ROWS
    count rows."""
    return question_count * PREVIEW_ROWS + SUMMARY_MAX_COUNT_ROWS


def own_answer_sql(config: GatewayConfig) -> str:
    """Query 2: one OAuth caller's newest answer to `@question_id`, explanation included only under its own token."""
    return (
        "SELECT answer_id, question_revision, choice_id, self_reported_name, timestamp, "
        "IF(owner_token = @owner_token, explanation, NULL) AS explanation\n"
        f"FROM `{public_view(config)}`\nWHERE question_id = @question_id AND owner_token = @owner_token\n"
        "ORDER BY timestamp DESC, answer_id DESC\nLIMIT 1"
    )


def own_answer_snapshot_sql(config: GatewayConfig) -> str:
    """Query 2 when the cached preview of `@question_id` is partial: one statement, so one snapshot, returning the
    exact number of its answers per revision (`count` rows), its PREVIEW_ROWS newest answers (`preview` rows, never an
    explanation or owner token) and the OAuth caller's newest answer (an `own` row, none when it has none), explanation
    included only under its own token. Only this statement can tell whether the caller's earlier answer, outside the
    cached preview, is among those counted, and its preview always agrees with its counts."""
    return (
        "WITH answers AS (\n"
        "  SELECT timestamp, answer_id, question_revision, choice_id, self_reported_name, identity_basis, owner_token, "
        "explanation\n"
        f"  FROM `{public_view(config)}`\n"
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
        f"  LIMIT {PREVIEW_ROWS}\n"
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


def parse_own_snapshot(
    rows: Iterable[Mapping[str, Any]], question_id: str,
) -> tuple[QuestionSummary, Mapping[str, Any] | None]:
    """`own_answer_snapshot_sql`'s rows as the question's summary of that snapshot (exact counts per revision, newest
    answers first; a malformed row is skipped) and the caller's own row (None when it has none)."""
    counts: dict[str, int] = {}
    preview: list[AnswerRow] = []
    own: Mapping[str, Any] | None = None
    for row in rows:
        kind = row.get("row_kind")
        if kind == "count" and (counted := _revision_count(row)) is not None:
            counts[counted[0]] = counts.get(counted[0], 0) + counted[1]
        elif kind == "preview" and (parsed := answer_row({**row, "question_id": question_id})) is not None:
            preview.append(parsed)
        elif kind == "own":
            own = {key: value for key, value in row.items() if key not in ("row_kind", "answer_count")}
    preview.sort(key=lambda r: r.order, reverse=True)
    return QuestionSummary(counts, tuple(preview[:PREVIEW_ROWS])), own


def answered_sql(config: GatewayConfig) -> str:
    """Query 3: which of `@question_ids` one OAuth caller answered, by its per-question `@owner_tokens`. Only question
    ids come back, never a token."""
    return (
        f"SELECT DISTINCT question_id\nFROM `{public_view(config)}`\n"
        "WHERE question_id IN UNNEST(@question_ids) AND owner_token IN UNNEST(@owner_tokens)"
    )


def _utc_datetime(value: Any) -> dt.datetime | None:
    """`value` (a datetime, naive ones read as UTC, or an ISO 8601 string) as an aware UTC datetime; None otherwise."""
    if isinstance(value, str):
        try:
            value = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if isinstance(value, dt.datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
        return moment.astimezone(dt.timezone.utc)
    return None


def _iso(moment: dt.datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def _utc_iso(value: Any) -> str | None:
    moment = _utc_datetime(value)
    return None if moment is None else _iso(moment)


def _shown_name(value: Any) -> str:
    """A respondent name as returned: names were checked when written, but the warehouse is not trusted to keep them
    so, so controls and invisible characters are removed and the length is capped again."""
    if not isinstance(value, str):
        return ""
    return INVISIBLE_CHARACTERS.sub("", sanitize_control_and_bidi(value)).strip()[:MAX_RESPONDENT_NAME_CHARS]


@dataclass(frozen=True)
class AnswerRow:
    """One answer of query 1's preview. `owner_token` stays inside the gateway: it is matched, never returned."""

    answered_at: dt.datetime   # aware, UTC
    answer_id: str
    question_id: str
    revision: str
    choice_id: str
    respondent_name: str
    identity_basis: str
    owner_token: str

    @property
    def answered_at_utc(self) -> str:
        return _iso(self.answered_at)

    @property
    def order(self) -> tuple[dt.datetime, str]:
        """Newest-first order, by instant and then answer id, as the views order answers: never by the text of a
        timestamp, whose fraction of a second has no fixed width."""
        return (self.answered_at, self.answer_id)


def answer_row(row: Mapping[str, Any]) -> AnswerRow | None:
    """One well-formed answer row (query 1's preview, or query 2's with the question, basis and token added), or None
    for a row of any other shape."""
    answered_at = _utc_datetime(row.get("timestamp"))
    answer_id, question_id = row.get("answer_id"), row.get("question_id")
    revision, choice_id, basis = row.get("question_revision"), row.get("choice_id"), row.get("identity_basis")
    if (
        answered_at is None or not isinstance(question_id, str) or basis not in IDENTITY_BASES
        or not isinstance(answer_id, str) or not _ANSWER_ID.fullmatch(answer_id)
        or not isinstance(revision, str) or not _REVISION.fullmatch(revision)
        or not isinstance(choice_id, str) or not _CHOICE.fullmatch(choice_id)
    ):
        return None
    token = row.get("owner_token")
    return AnswerRow(
        answered_at, answer_id, question_id, revision, choice_id, _shown_name(row.get("self_reported_name")), basis,
        token if basis == "oauth" and isinstance(token, str) and _OWNER_TOKEN.fullmatch(token) else "",
    )


@dataclass(frozen=True)
class QuestionSummary:
    """One question's part of query 1: the exact number of answers to each revision, and its newest answers."""

    counts: Mapping[str, int] = field(default_factory=dict)
    preview: tuple[AnswerRow, ...] = ()   # newest first

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def complete(self) -> bool:
        """Whether the preview holds every answer, so an owner token it lacks has no answer to this question."""
        return self.total <= len(self.preview)


def _revision_count(row: Mapping[str, Any]) -> tuple[str, int] | None:
    """A count row's (revision, positive count), or None for a row of any other shape."""
    revision, count = row.get("question_revision"), row.get("answer_count")
    if (
        isinstance(revision, str) and _REVISION.fullmatch(revision)
        and isinstance(count, int) and not isinstance(count, bool) and count > 0
    ):
        return revision, count
    return None


def parse_summary(rows: Iterable[Mapping[str, Any]], question_ids: Iterable[str]) -> dict[str, QuestionSummary]:
    """Query 1's rows as one QuestionSummary per configured question (an empty one for a question nobody answered).
    A row of any other shape, or for another question, is skipped."""
    counts: dict[str, dict[str, int]] = {question_id: {} for question_id in question_ids}
    previews: dict[str, list[AnswerRow]] = {question_id: [] for question_id in counts}
    for row in rows:
        question_id = row.get("question_id")
        if question_id not in counts:
            continue
        if row.get("row_kind") == "count":
            if (counted := _revision_count(row)) is not None:
                counts[question_id][counted[0]] = counts[question_id].get(counted[0], 0) + counted[1]
        elif row.get("row_kind") == "preview" and (parsed := answer_row(row)) is not None:
            previews[question_id].append(parsed)
    return {
        question_id: QuestionSummary(
            counts[question_id],
            tuple(sorted(previews[question_id], key=lambda r: r.order, reverse=True)[:PREVIEW_ROWS]),
        )
        for question_id in counts
    }


def caller_owner_token(config: GatewayConfig, question_id: str, actor_id: str) -> str:
    """The caller's owner token for `question_id` when its answers are `oauth` ones and a salt is configured; else
    "" (a shared key or an anonymous caller never has one, so it never reads an explanation back)."""
    if identity_basis(config.questions_config.requester_identity, actor_id) != "oauth":
        return ""
    try:
        return owner_token(config.telemetry.actor_hash_salt, question_id, actor_id)
    except OwnerTokenUnavailable:
        return ""


def answer_state(question: QuestionEntry, summary: QuestionSummary | None) -> dict[str, Any]:
    """The impersonal live answer fields of one question. `summary` is None when query 1 could not be read: then the
    state is `answers_unavailable`, never a count of zero."""
    closed = question.status != "open"
    if summary is None:
        return {"answers_status": "unavailable", "runtime_state": question.status if closed else "answers_unavailable"}
    count = summary.counts.get(question.revision, 0)
    state = question.status if closed else (
        "answered" if count else "needs_reconfirmation" if summary.total else "awaiting_answer"
    )
    return {"answers_status": "ok", "runtime_state": state, "answer_count": count}


def caller_answered(summary: QuestionSummary, token: str) -> bool | None:
    """Whether the owner token `token` answered, from query 1 alone: True when the preview holds it, False when the
    preview holds every answer and not it, None when only a fuller read can tell."""
    if any(row.owner_token == token for row in summary.preview):
        return True
    return False if summary.complete else None


def with_own_answer(summary: QuestionSummary, token: str, own: AnswerRow | None) -> QuestionSummary:
    """`summary`, a complete or empty preview up to `read_cache_s` old (a partial one is replaced by query 2's own
    snapshot, `parse_own_snapshot`), with query 2's fresh read as the truth about the caller's own answer (`own`, its
    newest; None: it has none). The preview holds every answer, so the caller's cached row if there is one: that row
    is replaced by a newer answer (an edit, perhaps to another revision) or removed when query 2 no longer finds it,
    and its revision's count follows; a new answer is added and counted."""
    mine = [row for row in summary.preview if row.owner_token == token]
    if own is not None and [row.answer_id for row in mine] == [own.answer_id]:
        return summary
    adjusted = dict(summary.counts)
    preview = [row for row in summary.preview if row.owner_token != token]
    for row in mine:
        adjusted[row.revision] = adjusted.get(row.revision, 0) - 1
        if adjusted[row.revision] <= 0:
            del adjusted[row.revision]
    if own is not None:
        preview.append(own)
        adjusted[own.revision] = adjusted.get(own.revision, 0) + 1
    preview.sort(key=lambda r: r.order, reverse=True)
    return QuestionSummary(adjusted, tuple(preview))


def prior_answers(question: QuestionEntry, summary: QuestionSummary) -> list[dict[str, Any]]:
    """This question's answers as get_question previews them, newest first: no explanation, no owner token."""
    shown = []
    for row in summary.preview[:PRIOR_ANSWERS_LIMIT]:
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
