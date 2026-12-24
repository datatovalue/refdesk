"""Draft one `questions.yaml` entry: `refdesk question-draft` and the maintainer `draft_question` tool.

A draft is checked as the gateway loads questions.yaml (`questions.parse_questions`: the questions.v1 schema, the
text, secret and email checks, the reserved `__other__` id, unique choice ids and the 24 KiB authored budget, again
after `bigquery.project_map` renames its tables) and against the estate: an id questions.yaml already has, or an
evidence metric that is not a valid executable metric, fails it. What `refdesk inspect` would warn about (a table that
is not declared, an unknown metric, a filter or group_by column that is not one of the metric's dimensions) comes back
as `warnings`.

A refusal names a field path and a reason code, never the text it refuses: the schema runs first, so its length limits
bound every later scan, and no message quotes a draft value.

The YAML double-quotes every string, so `NO`, `yes`, `01` and `2026-10-16` stay text, and loads back as the same
entry. Only the CLI's `--write` changes a file, and only to one the loader accepts.
"""
from __future__ import annotations

import contextlib
import copy
import datetime as dt
import json
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import yaml

from refdesk import questions as q
from refdesk.config import GatewayConfig, load_schema, map_shipped_entries
from refdesk.policy import PolicyEngine
from refdesk.query_guard import validate_executable_metrics

REQUIRED_FIELDS = ("question_id", "owner", "audience_groups", "tables", "prompt", "choices")
OPTIONAL_FIELDS = (
    "who_can_answer", "metrics", "related_gap_ids", "issue", "allow_other", "created_at", "glossary",
    "evidence_metrics", "evidence_tables", "facts",
)
SOURCE = "draft"
# Where each list-of-objects draft field's items live in questions.v1.
_ITEM_PATHS = {
    "choices": ("$defs", "choice"),
    "glossary": ("$defs", "entry", "properties", "context", "properties", "glossary", "items"),
    "evidence_metrics": ("$defs", "evidence_metric"),
    "evidence_tables": ("$defs", "static_table"),
    "facts": ("$defs", "fact"),
}
# What a reason code (a questions.v1 keyword or a loader code) means, so a refusal explains itself without quoting.
_REASONS = {
    "secret": "it appears to contain a secret or token",
    "email": "it appears to contain an email address",
    "control_char": "remove control, bidi or tag characters",
    "not_a_date": "not a calendar date (YYYY-MM-DD)",
    "duplicate_id": "ids must be unique",
    "date_order": "start_date must be on or before end_date",
    "date_range": "the date is outside start_date..end_date",
    "row_width": "each row needs one cell per column",
    "not_integer": "must be an integer",
    "typed_cell": "quote this value so it stays text",
    "not_finite": "a cell must be a finite number, text or null",
    "authored_budget": (
        f"the question takes more than {q.MAX_AUTHORED_BYTES} bytes (24 KiB) as get_question returns it; shorten its "
        "prompt, glossary, facts, static tables or choices (non-ASCII text counts up to 24 bytes per character)"
    ),
    "maxLength": "too long", "minLength": "too short", "pattern": "not in the expected form",
    "type": "the wrong type", "required": "a required field is missing",
    "additionalProperties": "a field questions.v1 does not have", "enum": "not one of the allowed values",
    "const": "not the allowed value", "maxItems": "too many items", "minItems": "too few items",
    "uniqueItems": "an item is repeated", "minimum": "too small", "maximum": "too large",
    "anyOf": "none of the allowed forms", "oneOf": "none of the allowed forms", "not": "a value questions.v1 reserves",
}
# `entries: []` on a line of its own (a trailing comment kept), which `--write` replaces with the new entry.
_EMPTY_ENTRIES = re.compile(r"(?m)^entries:[ \t]*\[\](?P<comment>[ \t]*(?:#[^\r\n]*)?)(?=\r?$)")
LOCK_TIMEOUT_S = 10


class DraftError(ValueError):
    """A draft the loader or the estate refuses, or a questions.yaml `--write` cannot safely extend."""


def item_schema(field: str) -> dict[str, Any]:
    """The questions.v1 schema of one item of the list draft field `field` (`_ITEM_PATHS`), every `$ref` resolved and
    descriptions dropped: what the draft_question tool advertises as that argument's `items`."""
    schema = load_schema("questions.v1")
    node: Any = schema
    for key in _ITEM_PATHS[field]:
        node = node[key]
    return _inline(node, schema["$defs"])


def _inline(node: Any, defs: Mapping[str, Any]) -> Any:
    if isinstance(node, list):
        return [_inline(item, defs) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        return _inline(defs[node["$ref"].removeprefix("#/$defs/")], defs)
    return {key: _inline(value, defs) for key, value in node.items() if not (key == "description" and isinstance(value, str))}


def _empty(value: Any) -> bool:
    return value is None or (isinstance(value, (str, list)) and not value)


def build_entry(params: Mapping[str, Any], *, today: dt.date | None = None) -> dict[str, Any]:
    """The open questions.v1 entry `params` describe, not yet checked: `created_at` is today (UTC) when absent, null or
    `""` (any other value is checked as given), and another optional field that is empty (`""`, `[]`, null, or an
    `issue` of 0) is left out. `allow_other` is always written. An unknown field is counted, never named."""
    if unknown := set(params) - {*REQUIRED_FIELDS, *OPTIONAL_FIELDS}:
        raise DraftError(
            f"{len(unknown)} unknown draft field(s); a draft takes only {', '.join((*REQUIRED_FIELDS, *OPTIONAL_FIELDS))}."
        )
    if missing := [name for name in REQUIRED_FIELDS if _empty(params.get(name))]:
        raise DraftError(f"missing required draft field(s): {', '.join(missing)}.")
    given = {
        key: copy.deepcopy(value) for key, value in params.items()
        if not _empty(value) and not (key == "issue" and type(value) is int and value == 0)
    }
    created = copy.deepcopy(params.get("created_at"))
    if created is None or created == "":
        created = (today or dt.datetime.now(dt.timezone.utc).date()).isoformat()
    entry: dict[str, Any] = {
        "id": given["question_id"], "status": "open", "created_at": created, "owner": given["owner"],
        "audience_groups": given["audience_groups"],
    }
    for key in ("who_can_answer", "tables", "metrics", "related_gap_ids", "issue", "prompt"):
        if key in given:
            entry[key] = given[key]
    if "glossary" in given:
        entry["context"] = {"glossary": given["glossary"]}
    evidence = {kind: given[f"evidence_{kind}"] for kind in ("metrics", "tables") if f"evidence_{kind}" in given}
    if "facts" in given:
        evidence["facts"] = given["facts"]
    if evidence:
        entry["evidence"] = evidence
    entry["choices"] = given["choices"]
    entry["allow_other"] = given.get("allow_other", False)
    return entry


def problem(exc: q.QuestionsError, prefix: str = "entries/0") -> str:
    """`invalid at <path> (<code>): <meaning>` from the error's field path and reason code alone (paths relative to
    `prefix`), so no refusal quotes the document: not a draft value, not a line of questions.yaml."""
    where, code = q.error_location(exc)
    where = "" if where == prefix else where.removeprefix(prefix + "/") if prefix else where
    meaning = f": {_REASONS[code]}" if code in _REASONS else ""
    return f"invalid{f' at {where}' if where and where != '(root)' else ''} ({code}){meaning}."


def _parsed(entry: dict[str, Any], issue_repo: str) -> q.QuestionEntry:
    """The entry as the loader reads it: the questions.v1 schema first, so its length limits bound the secret and
    address scans that follow."""
    doc = {"refdesk_questions_version": q.QUESTIONS_VERSION, "entries": [entry]}
    try:
        (parsed,) = q.parse_questions(doc, source=SOURCE, issue_repo=issue_repo)
    except q.QuestionsError as exc:
        raise DraftError(f"{SOURCE}: {problem(exc)}") from None
    return parsed


def draft_question(config: GatewayConfig, params: Mapping[str, Any], *, today: dt.date | None = None) -> dict[str, Any]:
    """`{yaml, entry, revision, question_digest, authored_bytes, warnings}` for the entry `params` describe
    (`build_entry`), checked as the loader checks questions.yaml and against `config`'s estate; DraftError when either
    refuses it. Writes nothing."""
    try:
        return _draft_question(config, params, today=today)
    except RecursionError:
        raise DraftError("the draft is nested too deeply.") from None


def _draft_question(config: GatewayConfig, params: Mapping[str, Any], *, today: dt.date | None) -> dict[str, Any]:
    issue_repo = config.demand.issue_repo
    entry = build_entry(params, today=today)
    parsed = _parsed(entry, issue_repo)
    if parsed.id in {question.id for question in config.questions}:
        raise DraftError(f"questions.yaml already has a question `{parsed.id}`; choose a new id (never reuse one).")
    try:
        mapped = map_shipped_entries((parsed,), config.project_map, source=SOURCE)
        q.check_authored_budget(mapped, source=SOURCE, issue_repo=issue_repo)  # mapped table names can be longer
    except q.QuestionsError as exc:
        raise DraftError(f"{SOURCE}: {problem(exc, prefix='entries/0')}") from None
    except ValueError as exc:  # project_map: names the draft's id and a table that both passed the checks above
        raise DraftError(str(exc)) from None
    valid, _ = validate_executable_metrics(config)
    runnable = {name for c in valid.values() for name in (c.metric.name.lower(), c.metric.metric_id.lower())}
    for spec in parsed.evidence_metrics:
        if spec.metric.lower() not in runnable:
            raise DraftError(
                f"evidence metric `{spec.id}` names `{spec.metric}`, which is not a valid executable metric in this "
                "estate (see `refdesk inspect`)."
            )
    return {
        "yaml": render_yaml(entry),
        "entry": entry,
        "revision": parsed.revision,
        "question_digest": parsed.question_digest,
        "authored_bytes": q.authored_bytes(mapped[0], issue_repo),
        "warnings": q.question_warnings(replace(config, questions=mapped), valid, PolicyEngine(config)),
    }


# --- YAML -----------------------------------------------------------------------------------------------------------

class _Text(str):
    """A string written double-quoted, so YAML 1.1 never reads it as a Boolean, number or date."""


class _Flow(list):
    """A list of scalars written inline, as questions.yaml writes table columns and rows, filter values and group_by."""


class _Dumper(yaml.SafeDumper):
    def increase_indent(self, flow: bool = False, indentless: bool = False) -> None:
        return super().increase_indent(flow, False)  # a list under a key is indented, as in the example estate


_Dumper.add_representer(_Text, lambda dumper, value: dumper.represent_scalar("tag:yaml.org,2002:str", value, style='"'))
_Dumper.add_representer(_Flow, lambda dumper, value: dumper.represent_sequence("tag:yaml.org,2002:seq", value, flow_style=True))


def _styled(value: Any, nested: bool = False) -> Any:
    """`value` with every string quoted and, under `context` and `evidence`, every list of scalars inline."""
    if isinstance(value, dict):
        return {key: _styled(item, nested or key in ("context", "evidence")) for key, item in value.items()}
    if isinstance(value, list):
        items = [_styled(item, nested) for item in value]
        return _Flow(items) if nested and not any(isinstance(item, (dict, list)) for item in value) else items
    return _Text(value) if isinstance(value, str) else value


def render_yaml(entry: Mapping[str, Any]) -> str:
    """`entry` as one item of questions.yaml's `entries:` list, indented two spaces. Every line is structural: no
    string folds or spans lines, whatever it holds."""
    text = yaml.dump(
        {"entries": [_styled(dict(entry))]}, Dumper=_Dumper, sort_keys=False, allow_unicode=True,
        default_flow_style=False, width=float("inf"),
    )
    return text.split("\n", 1)[1]


# --- --from-json and --write (the CLI only) -------------------------------------------------------------------------

def parse_choice(text: str) -> dict[str, str]:
    """One `--choice id|label|what_it_changes`; `what_it_changes` may hold more `|`."""
    parts = [part.strip() for part in text.split("|", 2)]
    if len(parts) != 3:
        raise DraftError("--choice takes id|label|what_it_changes.")
    return dict(zip(("id", "label", "what_it_changes"), parts))


def read_params(source: str) -> dict[str, Any]:
    """Draft fields from the JSON object in file `source`, or on stdin when `source` is `-`."""
    if source == "-":
        data = sys.stdin.buffer.read(q.MAX_FILE_BYTES + 1)
    else:
        with open(source, "rb") as handle:
            data = handle.read(q.MAX_FILE_BYTES + 1)
    if len(data) > q.MAX_FILE_BYTES:
        raise DraftError(f"--from-json: larger than {q.MAX_FILE_BYTES} bytes.")
    try:
        params = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise DraftError("--from-json: not UTF-8.") from None
    except json.JSONDecodeError as exc:
        raise DraftError(f"--from-json: not valid JSON (line {exc.lineno}, column {exc.colno}).") from None
    except RecursionError:
        raise DraftError("--from-json: nested too deeply.") from None
    if not isinstance(params, dict):
        raise DraftError("--from-json: must hold one JSON object of draft fields.")
    return params


def _load(text: str) -> Any:
    try:
        return yaml.load(text, Loader=q._QuestionsLoader)  # a SafeLoader subclass
    except (yaml.YAMLError, RecursionError):
        return None


def _appended(old_text: str, old_doc: dict[str, Any], entry: dict[str, Any]) -> str:
    """`old_text` with `entry` added as the last item of its `entries` list, earlier bytes kept and new lines ending
    as the file's do (CRLF when it uses CRLF). The entry is added at the end, indented two spaces or none (as the list
    is), or in place of an `entries: []` line (a comment after it kept); a candidate counts only when it loads as
    `old_doc` with this entry last."""
    entries = old_doc.get("entries")
    if not isinstance(entries, list):
        raise DraftError("questions.yaml has no `entries` list to add to; add the printed entry by hand.")
    expected = {**old_doc, "entries": [*entries, entry]}
    newline = "\r\n" if "\r\n" in old_text else "\n"
    item = render_yaml(entry).replace("\n", newline)
    base = old_text if old_text.endswith("\n") or not old_text else old_text + newline
    candidates = [base + item, base + "".join(line[2:] for line in item.splitlines(keepends=True))]
    if (empty := _EMPTY_ENTRIES.search(old_text)) is not None:
        candidates.append(
            old_text[:empty.start()] + "entries:" + empty["comment"] + newline + item.rstrip("\r\n")
            + old_text[empty.end():]
        )
    for text in candidates:
        if _load(text) == expected:
            return text
    raise DraftError(
        "cannot add the entry to questions.yaml safely: its `entries` list must end the file, indented zero or two "
        "spaces, or be an `entries: []` line; add the printed entry by hand."
    )


def _open_dir(path: Path) -> int:
    """A descriptor of directory `path`, opened one component at a time from the root without following a symlink:
    every later read, write and rename happens in that directory and no other. A `..` component is refused, never
    folded away: the config loader resolves it after the symlink before it, so folding it could name another estate."""
    if ".." in Path(path).parts:
        raise DraftError(
            "the path to questions.yaml has a `..` component; pass its direct path, or add the printed entry by hand."
        )
    parts = Path(os.path.abspath(path)).parts  # with no `..`, only `.` and repeated slashes go; nothing is followed
    fd = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[1:]:
            if stat.S_ISLNK(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode):
                raise DraftError(
                    "a directory on the path to questions.yaml is a symlink; pass its real path, or add the printed "
                    "entry by hand."
                )
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


EstateIdentity = tuple[int, int, int, int]  # (st_dev, st_ino) of the estate directory, then of its gateway file


def _estate_at(path: Path) -> tuple[int, EstateIdentity]:
    """A descriptor of the gateway file's directory (`_open_dir`) and the identity of both. Refused: a gateway file
    that is a symlink, which the loader would follow into another estate, or not a regular file. Errors never name the
    path, which can hold an address."""
    try:
        dir_fd = _open_dir(path.parent)
    except OSError as exc:
        raise DraftError(f"the --config directory cannot be opened ({type(exc).__name__}).") from None
    try:
        status = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(status.st_mode):
            raise DraftError(
                "the --config file is a symlink or not a regular file; pass the estate's own file, or add the printed "
                "entry by hand."
            )
        directory = os.fstat(dir_fd)
    except BaseException as exc:
        os.close(dir_fd)
        if isinstance(exc, OSError):
            raise DraftError(f"the --config file cannot be read ({type(exc).__name__}).") from None
        raise
    return dir_fd, (directory.st_dev, directory.st_ino, status.st_dev, status.st_ino)


def open_estate(config_path: str | Path) -> tuple[Path, int, EstateIdentity]:
    """For `--write`, before the config loads: the absolute gateway file path, a descriptor of its directory and the
    identity of both (`_estate_at`). The path has no `..` and no symlink, so the config loaded from it describes the
    directory the descriptor holds, unless the directory or the file is replaced while it loads: `confirm_estate`
    checks that after the load. `write_draft(..., dir_fd=)` then writes there: the estate checked is the estate
    written. The caller closes the descriptor."""
    path = Path(config_path)  # `..` is refused as written (`_open_dir`), before `abspath` could fold it away
    dir_fd, identity = _estate_at(path)
    return Path(os.path.abspath(path)), dir_fd, identity


def confirm_estate(path: Path, identity: EstateIdentity) -> None:
    """After the config loads, before the write: refused unless `path` (from `open_estate`) still names, through no
    symlink, the same directory and gateway file. A directory renamed onto the estate's path, or a gateway file
    renamed over it, while the config loaded would leave the config describing one estate and the descriptor holding
    another. A swap undone before this check is not seen."""
    changed = "the estate at --config changed while its config loaded; nothing was changed, run it again."
    try:
        dir_fd, now = _estate_at(path)
    except DraftError:
        raise DraftError(changed) from None
    os.close(dir_fd)
    if now != identity:
        raise DraftError(changed)


def _lock(dir_fd: int) -> None:
    """An exclusive advisory lock on the directory, waited for up to LOCK_TIMEOUT_S: cooperating `--write` runs take
    turns over the whole read, check and replace. The directory is never replaced, so the lock outlives every swap of
    the file; closing `dir_fd` releases it."""
    import fcntl  # POSIX only, like `--write` itself

    deadline = time.monotonic() + LOCK_TIMEOUT_S
    while True:
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise DraftError("another `question-draft --write` is still changing questions.yaml; try again.") from None
            time.sleep(0.05)


def _read_at(dir_fd: int, name: str) -> tuple[bytes | None, os.stat_result | None]:
    """The bytes and status of regular file `name` in the directory, or `(None, None)` when it is absent."""
    try:
        before = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None, None
    if stat.S_ISLNK(before.st_mode):
        raise DraftError(f"{name} is a symlink; add the printed entry by hand.")
    if not stat.S_ISREG(before.st_mode):
        raise DraftError(f"{name} is not a regular file; add the printed entry by hand.")
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd), "rb") as handle:
        status = os.fstat(handle.fileno())
        data = handle.read(q.MAX_FILE_BYTES + 1)
    if len(data) > q.MAX_FILE_BYTES:
        raise DraftError(f"{name} is larger than {q.MAX_FILE_BYTES} bytes.")
    return data, status


def _identity(status: os.stat_result | None) -> tuple[int, ...] | None:
    """What the final check compares: a changed mode, owner or link count moves `st_ctime_ns` even when the bytes and
    `st_mtime_ns` stay the same."""
    if status is None:
        return None
    return (status.st_dev, status.st_ino, status.st_mode, status.st_size, status.st_mtime_ns, status.st_ctime_ns)


def _writable(dir_fd: int, name: str, status: os.stat_result) -> None:
    if not stat.S_IMODE(status.st_mode) & stat.S_IWUSR or not os.access(name, os.W_OK, dir_fd=dir_fd):
        raise DraftError(f"{name} is read-only; nothing was changed.")


def write_draft(path: Path, entry: dict[str, Any], *, issue_repo: str = "", dir_fd: int | None = None) -> None:
    """Add `entry` to questions.yaml at `path`, or create the file with it, and replace the file atomically (a
    temporary file in the same directory, then `os.replace`): only when the complete result passes
    `questions.parse_questions`, so a duplicate id or a full list leaves the file as it was. Earlier text, comments
    and line endings included, is kept byte for byte. With `dir_fd` (`open_estate`), the file `path.name` in that
    directory, whatever `path` names by then.

    Refused, the file unchanged: a path with `..`, through a symlinked directory or to a symlink, a file that is not
    writable, and a file changed by someone else while the entry was added (its bytes, mode or other metadata).
    Cooperating writers take turns: each holds a lock on the directory from the read to the replace (`_lock`). A
    writer that ignores the lock can still change the file between the last check and the rename."""
    path = Path(path)
    name = path.name
    owned = dir_fd is None
    if owned:
        dir_fd = _open_dir(path.parent)
    try:
        _lock(dir_fd)
        old, before = _read_at(dir_fd, name)
        if old is None:
            text = f"refdesk_questions_version: {q.QUESTIONS_VERSION}\nentries:\n{render_yaml(entry)}"
            mode = None  # a new file gets 0o666 less the umask, as `open` creates it
        else:
            _writable(dir_fd, name, before)
            try:
                old_text = old.decode("utf-8")
            except UnicodeDecodeError:
                raise DraftError(f"{name}: not UTF-8.") from None
            old_doc = _load(old_text)
            if not isinstance(old_doc, dict):
                raise DraftError(f"{name}: not a valid questions file; fix it before adding a question.")
            text = _appended(old_text, old_doc, entry)
            mode = stat.S_IMODE(before.st_mode)
        data = text.encode("utf-8")
        if len(data) > q.MAX_FILE_BYTES:
            raise DraftError(f"{name} would be larger than {q.MAX_FILE_BYTES} bytes.")
        try:
            q.parse_questions(_load(text), source=name, issue_repo=issue_repo)
        except q.QuestionsError as exc:
            raise DraftError(f"{name} would be {problem(exc, prefix='')}") from None
        _replace(dir_fd, name, data, mode, old, before)
    finally:
        if owned:
            os.close(dir_fd)


def _replace(dir_fd: int, name: str, data: bytes, mode: int | None, old: bytes | None,
             before: os.stat_result | None) -> None:
    """Write `data` to a new temporary file in the directory, then rename it over `name`, unless `name` no longer holds
    `old` (as `before` described it) or is no longer writable.

    The copy of an existing file is created 0o600 and takes the file's `mode` only just before the rename: a ledger
    only its owner can read is never readable by others while its copy fills. A new file gets 0o666 less the umask,
    as `open` creates it."""
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o666 if mode is None else 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            now, after = _read_at(dir_fd, name)
            if before is not None and after is not None:
                _writable(dir_fd, name, after)
            if now != old or _identity(after) != _identity(before):
                raise DraftError(f"{name} changed while the entry was being added; nothing was changed, run it again.")
            if mode is not None:
                os.fchmod(handle.fileno(), mode)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise
    with contextlib.suppress(OSError):
        os.fsync(dir_fd)
