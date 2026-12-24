"""Draft one `questions.yaml` entry: `refdesk question-draft` and the maintainer `draft_question` tool.

A draft is checked as the gateway loads questions.yaml (`questions.parse_questions`: the questions.v1 schema, the
text, secret and email checks, the reserved `__other__` id, unique choice ids and the 24 KiB authored budget, again
after `bigquery.project_map` renames its tables) and against the estate: an id questions.yaml already has, or an
evidence metric that is not a valid executable metric, fails it. What `refdesk inspect` would warn about (a table that
is not declared, an unknown metric, a filter or group_by column that is not one of the metric's dimensions) comes back
as `warnings`.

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
import stat
import sys
import tempfile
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
    """The open questions.v1 entry `params` describe, not yet checked: `created_at` is today (UTC) unless given, and an
    optional field that is empty (`""`, `[]`, null, or an `issue` of 0) is left out. `allow_other` is always written."""
    if unknown := set(params) - {*REQUIRED_FIELDS, *OPTIONAL_FIELDS}:
        raise DraftError(f"unknown draft field(s): {', '.join(sorted(repr(key)[:66] for key in unknown))}.")
    if missing := [name for name in REQUIRED_FIELDS if _empty(params.get(name))]:
        raise DraftError(f"missing required draft field(s): {', '.join(missing)}.")
    given = {
        key: copy.deepcopy(value) for key, value in params.items()
        if not _empty(value) and not (key == "issue" and type(value) is int and value == 0)
    }
    created = given.get("created_at") or (today or dt.datetime.now(dt.timezone.utc).date()).isoformat()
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


def _entry_relative(message: str) -> str:
    """A loader message about the draft's one-entry document, with its paths relative to the entry."""
    return message.replace("invalid at entries/0/", "invalid at ").replace("invalid at entries/0:", "invalid:")


def _parsed(entry: dict[str, Any], issue_repo: str) -> q.QuestionEntry:
    doc = {"refdesk_questions_version": q.QUESTIONS_VERSION, "entries": [entry]}
    try:
        q._check_text(doc, (), SOURCE)  # before the schema, so no schema message quotes a secret or an address
        (parsed,) = q.parse_questions(doc, source=SOURCE, issue_repo=issue_repo)
    except q.QuestionsError as exc:
        raise DraftError(_entry_relative(str(exc))) from None
    return parsed


def draft_question(config: GatewayConfig, params: Mapping[str, Any], *, today: dt.date | None = None) -> dict[str, Any]:
    """`{yaml, entry, revision, question_digest, authored_bytes, warnings}` for the entry `params` describe
    (`build_entry`), checked as the loader checks questions.yaml and against `config`'s estate; DraftError when either
    refuses it. Writes nothing."""
    issue_repo = config.demand.issue_repo
    entry = build_entry(params, today=today)
    parsed = _parsed(entry, issue_repo)
    if parsed.id in {question.id for question in config.questions}:
        raise DraftError(f"questions.yaml already has a question `{parsed.id}`; choose a new id (never reuse one).")
    try:
        mapped = map_shipped_entries((parsed,), config.project_map, source=SOURCE)
        q.check_authored_budget(mapped, source=SOURCE, issue_repo=issue_repo)  # mapped table names can be longer
    except ValueError as exc:
        raise DraftError(_entry_relative(str(exc))) from None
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
    if not isinstance(params, dict):
        raise DraftError("--from-json: must hold one JSON object of draft fields.")
    return params


def _load(text: str) -> Any:
    try:
        return yaml.load(text, Loader=q._QuestionsLoader)  # a SafeLoader subclass
    except yaml.YAMLError:
        return None


def _appended(old_text: str, old_doc: dict[str, Any], entry: dict[str, Any]) -> str:
    """`old_text` with `entry` added as the last item of its `entries` list, earlier bytes kept. The entry is added
    at the end, indented two spaces or none (as the list is), or in place of an empty `entries: []`; a candidate counts
    only when it loads as `old_doc` with this entry last."""
    entries = old_doc.get("entries")
    if not isinstance(entries, list):
        raise DraftError("questions.yaml has no `entries` list to add to; add the printed entry by hand.")
    expected = {**old_doc, "entries": [*entries, entry]}
    item = render_yaml(entry)
    base = old_text if old_text.endswith("\n") or not old_text else old_text + "\n"
    candidates = [base + item, base + "".join(line[2:] for line in item.splitlines(keepends=True))]
    if (empty := re.search(r"(?m)^entries:[ \t]*\[\][ \t]*$", old_text)) is not None:
        candidates.append(old_text[:empty.start()] + "entries:\n" + item.rstrip("\n") + old_text[empty.end():])
    for text in candidates:
        if _load(text) == expected:
            return text
    raise DraftError(
        "cannot add the entry to questions.yaml safely (its `entries` list is not the last block in the file); add "
        "the printed entry by hand."
    )


def write_draft(path: Path, entry: dict[str, Any], *, issue_repo: str = "") -> None:
    """Add `entry` to questions.yaml at `path`, or create the file with it, and replace the file atomically (a
    temporary file in the same directory, then `os.replace`): only when the complete result passes
    `questions.parse_questions`, so a duplicate id or a full list leaves the file as it was. Earlier text, comments
    included, is kept byte for byte."""
    path = Path(path)
    if path.is_symlink():
        raise DraftError(f"{path} is a symlink; add the printed entry by hand.")
    try:
        old = path.read_bytes()
    except FileNotFoundError:
        old = None
    if old is None:
        text = f"refdesk_questions_version: {q.QUESTIONS_VERSION}\nentries:\n{render_yaml(entry)}"
        umask = os.umask(0)
        os.umask(umask)
        mode = 0o666 & ~umask
    else:
        try:
            old_text = old.decode("utf-8")
        except UnicodeDecodeError:
            raise DraftError(f"{path.name}: not UTF-8.") from None
        old_doc = _load(old_text)
        if not isinstance(old_doc, dict):
            raise DraftError(f"{path.name}: not a valid questions file; fix it before adding a question.")
        text = _appended(old_text, old_doc, entry)
        mode = stat.S_IMODE(path.stat().st_mode)
    data = text.encode("utf-8")
    if len(data) > q.MAX_FILE_BYTES:
        raise DraftError(f"{path.name} would be larger than {q.MAX_FILE_BYTES} bytes.")
    try:
        q.parse_questions(_load(text), source=path.name, issue_repo=issue_repo)
    except q.QuestionsError as exc:
        raise DraftError(str(exc)) from None
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
