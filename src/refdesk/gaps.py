"""`gaps.yaml`: data gaps the data team already tracks, shown to agents so a user hears "already tracked".

Entries hold pattern-validated identifiers and, for a `partly_shipped` gap, one short operator-reviewed note
(`schemas/gaps.v1.schema.json`). A caller sees a gap only when every table it names resolves to one declared table
the caller may read, and the column or metric it names, when that exists, is visible to the caller too.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from refdesk.config import GatewayConfig, MetricSpec, TableSpec, load_schema
from refdesk.policy import PolicyEngine
from refdesk.shipped import _only_printable_ascii, _StrictLoader

GAPS_VERSION = 1
MAX_FILE_BYTES = 128 * 1024
MAX_SHOWN_GAPS = 20
STATUSES = ("open", "in_progress", "partly_shipped", "shipped")


@dataclass(frozen=True)
class GapEntry:
    id: str
    status: str                      # one of STATUSES
    tables: tuple[str, ...]          # at least one; every table must be visible to the caller
    entity: str = ""                 # the missing column or metric
    issue: int | None = None
    remaining: str = ""              # partly_shipped only

    @property
    def active(self) -> bool:
        return self.status != "shipped"


def parse_gaps(doc: Any, *, source: str = "gaps.yaml") -> tuple[GapEntry, ...]:
    """Validate a parsed gaps document against `gaps.v1` and return its entries; raise ValueError if invalid."""
    if not _only_printable_ascii(doc):
        raise ValueError(f"{source}: every value must be printable ASCII text.")
    validator = jsonschema.Draft202012Validator(load_schema("gaps.v1"))
    error = jsonschema.exceptions.best_match(validator.iter_errors(doc))
    if error is not None:
        where = "/".join(str(part) for part in error.absolute_path) or "(root)"
        raise ValueError(f"{source}: invalid at {where}: {error.message[:300]}")
    # JSON Schema counts 1.0 as an integer; YAML `12.0` would render as `#12.0` and `/issues/12.0`.
    if type(doc["refdesk_gaps_version"]) is not int:
        raise ValueError(f"{source}: invalid at refdesk_gaps_version: must be the integer 1.")
    for position, item in enumerate(doc["entries"]):
        if "issue" in item and type(item["issue"]) is not int:
            raise ValueError(f"{source}: invalid at entries/{position}/issue: must be an integer.")
    entries = tuple(
        GapEntry(
            id=item["id"],
            status=item["status"],
            tables=tuple(item["tables"]),
            entity=item.get("entity", ""),
            issue=item.get("issue"),
            remaining=item.get("remaining", ""),
        )
        for item in doc["entries"]
    )
    ids = [entry.id for entry in entries]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{source}: entry ids must be unique.")
    return entries


def load_gaps(path: str | Path, *, missing_ok: bool = True) -> tuple[GapEntry, ...]:
    """Entries of the gaps file at `path`; `()` when it is absent and `missing_ok`. Anything invalid raises."""
    path = Path(path)
    try:
        handle = path.open("rb")
    except FileNotFoundError:  # only a missing file counts as absent; a failure after opening it raises
        if missing_ok:
            return ()
        raise
    with handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{path.name}: larger than {MAX_FILE_BYTES} bytes.")
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=_StrictLoader)  # a SafeLoader subclass
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"{path.name}: not valid UTF-8 YAML ({str(exc)[:300]}).") from None
    return parse_gaps(doc, source=path.name)


def _matching_tables(config: GatewayConfig, name: str, visible_fq: set[str] | None = None) -> list[TableSpec]:
    """The served declarations `name` (`dataset.table` or `project.dataset.table`, any case) names: a `gateway.yaml`
    overlay and the contract it supersedes are one table. With `visible_fq`, only those tables count."""
    key = name.strip().strip("`").lower()
    return [
        t for t in config.physical_tables().values()
        if key in (t.fq_name.lower(), t.short_name.lower()) and (visible_fq is None or t.fq_name.lower() in visible_fq)
    ]


def _unique_table(config: GatewayConfig, name: str, visible_fq: set[str] | None = None) -> TableSpec | None:
    """The one declared table `name` names; with `visible_fq`, a hidden table neither resolves nor makes a visible one
    ambiguous."""
    matches = _matching_tables(config, name, visible_fq)
    return matches[0] if len(matches) == 1 else None


_PART = re.compile(r"[A-Za-z0-9_-]+")
_DOTTED = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")


def qualified_column(value: str) -> tuple[str, str] | None:
    """`(table, column)` of a `dataset.table.column` or `project.dataset.table.column` reference, else None."""
    parts = (value or "").strip().strip("`").split(".")
    if len(parts) in (3, 4) and all(_PART.fullmatch(part) for part in parts):
        return ".".join(parts[:-1]), parts[-1]
    return None


def gap_visible(
    config: GatewayConfig,
    entry: GapEntry,
    groups: tuple[str, ...],
    visible_fq: set[str],
    policy: PolicyEngine,
    is_metric_visible: Callable[[MetricSpec], bool],
) -> bool:
    """Every table resolves to exactly one declared table in `visible_fq` (fully qualified, lowercased). A qualified
    entity (`dataset.table.column`) must name one of those tables, and its column, when declared there, must be
    readable by `groups`. Any other entity that names a declared column of the gap's tables must be readable as well,
    and an entity that is a declared metric's exact name, qualified or not, must name one visible metric. An entity
    that names nothing declared yet (the usual gap) adds no condition."""
    specs: list[TableSpec] = []
    for name in entry.tables:
        table = _unique_table(config, name)
        if table is None or table.fq_name.lower() not in visible_fq:
            return False
        specs.append(table)
    if not specs:
        return False
    if not entry.entity:
        return True
    qualified = qualified_column(entry.entity)
    if qualified:
        table = _unique_table(config, qualified[0])
        if table is None or table not in specs or not policy.can_access_table(groups, table).allowed:
            return False  # a qualifier outside the gap's own tables, unresolved or hidden, hides the gap
        column = table.column_map().get(qualified[1].lower())
        if column is not None and not policy.can_access_column(groups, table, column).allowed:
            return False
    elif entry.entity.count(".") >= 2:
        return False  # three or more dots but not a column reference: nothing to check it against
    else:
        column_name = entry.entity.rsplit(".", 1)[-1].lower()
        for table in specs:
            column = table.column_map().get(column_name)
            if column is not None and not policy.can_access_column(groups, table, column).allowed:
                return False
    # Checked after any column too: a standalone metric may carry a dotted name that reads as a column reference.
    metrics = [m for m in config.metrics if m.name.lower() == entry.entity.lower()]
    return not metrics or (len(metrics) == 1 and is_metric_visible(metrics[0]))


def active_gaps(entries: Iterable[GapEntry], is_visible: Callable[[GapEntry], bool]) -> list[GapEntry]:
    """Gaps not yet `shipped` that `is_visible` accepts, in file order, at most `MAX_SHOWN_GAPS`."""
    out: list[GapEntry] = []
    for entry in entries:
        if len(out) >= MAX_SHOWN_GAPS:
            break
        if entry.active and is_visible(entry):
            out.append(entry)
    return out


def _names(value: str) -> set[str]:
    """An identifier as written and, for a dotted identifier, its last part, lowercased: `curated.orders.discount_code`
    also names `discount_code`. Free text (`Fulfilment v2.status`) is only itself."""
    value = (value or "").strip().strip("`").lower()
    if not value:
        return set()
    return {value, value.rsplit(".", 1)[-1]} if _DOTTED.fullmatch(value) else {value}


def matching_gaps(
    config: GatewayConfig,
    entries: Iterable[GapEntry],
    *,
    related_tables: Iterable[str] = (),
    missing_entity: str = "",
    stuck_metric: str = "",
    is_visible: Callable[[GapEntry], bool],
    visible_fq: set[str],
) -> list[GapEntry]:
    """Active, visible gaps a `report_feedback` call is about, at most `MAX_SHOWN_GAPS`.

    The report names tables when it has `related_tables` or a qualified `missing_entity` (`dataset.table.column`).
    Those names resolve only against the caller's visible tables (`visible_fq`), so a hidden table and one that does
    not exist give the same reply. When the report names tables, a gap matches only if one of them is the gap's.
    Then a gap with an entity matches when that entity is the report's `missing_entity` (case-insensitive, either
    side qualified or not) or its whole `stuck_metric`; a gap without one matches on the table overlap alone."""
    names = [name for name in related_tables if isinstance(name, str)]
    qualified = qualified_column(missing_entity)
    if qualified:
        names.append(qualified[0])
    named_tables = bool(names)
    tables = {t.fq_name.lower() for name in names if (t := _unique_table(config, name, visible_fq)) is not None}
    asked = _names(missing_entity) | ({(stuck_metric or "").strip().lower()} - {""})
    if not named_tables and not asked:
        return []
    out: list[GapEntry] = []
    for entry in entries:
        if len(out) >= MAX_SHOWN_GAPS:
            break
        if not entry.active:
            continue
        gap_tables = {t.fq_name.lower() for name in entry.tables if (t := _unique_table(config, name)) is not None}
        if named_tables and not gap_tables & tables:
            continue
        if not (_names(entry.entity) & asked if entry.entity else named_tables):
            continue
        if is_visible(entry):
            out.append(entry)
    return out


def stale_gap_warnings(gaps: Iterable[GapEntry], shipped: Iterable[Any]) -> list[str]:
    """One warning per active gap that shares its `id` or `issue` with a `shipped.yaml` entry: it has shipped, so
    agents would keep calling it open."""
    shipped = tuple(shipped)
    shipped_ids = {entry.id for entry in shipped}
    shipped_issues = {entry.issue for entry in shipped if entry.issue is not None}
    warnings = []
    for gap in gaps:
        if not gap.active:
            continue
        reasons = []
        if gap.id in shipped_ids:
            reasons.append(f"id `{gap.id}`")
        if gap.issue is not None and gap.issue in shipped_issues:
            reasons.append(f"issue #{gap.issue}")
        if reasons:
            warnings.append(
                f"gaps.yaml entry `{gap.id}` is `{gap.status}` but shipped.yaml has an entry with the same "
                f"{' and '.join(reasons)}. Remove it from gaps.yaml or set its status to `shipped`."
            )
    return warnings


def undeclared_table_warnings(config: GatewayConfig) -> list[str]:
    """One warning per table an active gap names that resolves to no declared table, or to more than one: no caller
    can see that gap. Quiet when the config declares no tables."""
    if not config.tables:
        return []
    warnings = []
    for gap in config.gaps:
        if not gap.active:
            continue
        for name in gap.tables:
            matches = len(_matching_tables(config, name))
            if matches == 1:
                continue
            problem, fix = (
                ("is not a declared table", "Name a declared table (`dataset.table` or `project.dataset.table`) or "
                 "remove the entry.")
                if matches == 0 else
                (f"matches {matches} declared tables", "Name it as `project.dataset.table`.")
            )
            warnings.append(
                f"gaps.yaml entry `{gap.id}` names table `{name}`, which {problem}, so list_tables and report_feedback "
                f"never show the gap. {fix}"
            )
    return warnings


def render_gap(entry: GapEntry, issue_repo: str = "") -> dict[str, Any]:
    """A gap as an agent sees it. `issue_url` is built from `demand.issue_repo` only, never from the file."""
    out: dict[str, Any] = {"id": entry.id, "status": entry.status, "tables": list(entry.tables)}
    if entry.entity:
        out["entity"] = entry.entity
    if entry.issue is not None:
        out["issue"] = entry.issue
        if issue_repo:
            out["issue_url"] = f"https://github.com/{issue_repo}/issues/{entry.issue}"
    if entry.remaining:
        out["remaining"] = entry.remaining
    return out
