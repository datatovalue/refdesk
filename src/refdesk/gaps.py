"""`gaps.yaml`: data gaps the data team already tracks, shown to agents so a user hears "already tracked".

Entries hold pattern-validated identifiers and, for a `partly_shipped` gap, one short operator-reviewed note
(`schemas/gaps.v1.schema.json`). A caller sees a gap only when every table it names resolves to one declared table
the caller may read, and the column or metric it names, when that exists, is visible to the caller too.
"""
from __future__ import annotations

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
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        if missing_ok:
            return ()
        raise
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{path.name}: larger than {MAX_FILE_BYTES} bytes.")
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=_StrictLoader)  # a SafeLoader subclass
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"{path.name}: not valid UTF-8 YAML ({str(exc)[:300]}).") from None
    return parse_gaps(doc, source=path.name)


def _unique_table(config: GatewayConfig, name: str) -> TableSpec | None:
    key = name.strip().strip("`").lower()
    matches = [t for t in config.tables if key in (t.fq_name.lower(), t.short_name.lower())]
    return matches[0] if len(matches) == 1 else None


def gap_visible(
    config: GatewayConfig,
    entry: GapEntry,
    groups: tuple[str, ...],
    visible_fq: set[str],
    policy: PolicyEngine,
    is_metric_visible: Callable[[MetricSpec], bool],
) -> bool:
    """Every table resolves to exactly one declared table in `visible_fq` (fully qualified, lowercased). An entity
    that names a declared column of one of them, or a declared metric, must be visible to `groups` as well; an
    entity that names nothing declared yet (the usual gap) adds no condition."""
    specs: list[TableSpec] = []
    for name in entry.tables:
        table = _unique_table(config, name)
        if table is None or table.fq_name.lower() not in visible_fq:
            return False
        specs.append(table)
    if not specs:
        return False
    if entry.entity:
        column_name = entry.entity.rsplit(".", 1)[-1].lower()
        for table in specs:
            column = table.column_map().get(column_name)
            if column is not None and not policy.can_access_column(groups, table, column).allowed:
                return False
        metrics = [m for m in config.metrics if m.name.lower() == entry.entity.lower()]
        if metrics and (len(metrics) != 1 or not is_metric_visible(metrics[0])):
            return False
    return True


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
    """An identifier as written and its last dotted part, lowercased: `curated.orders.discount_code` also names
    `discount_code`."""
    value = value.strip().strip("`").lower()
    return {value, value.rsplit(".", 1)[-1]} - {""}


def report_tables(config: GatewayConfig, related_tables: Iterable[str], missing_entity: str = "") -> set[str]:
    """Fully qualified, lowercased names of the declared tables a report names: its `related_tables`, and the table
    of a qualified `missing_entity` (`dataset.table.column`). Names that resolve to no single declared table are
    dropped."""
    names = [name for name in related_tables if isinstance(name, str)]
    entity = (missing_entity or "").strip().strip("`")
    if entity.count(".") >= 2:
        names.append(entity.rsplit(".", 1)[0])
    out: set[str] = set()
    for name in names:
        table = _unique_table(config, name)
        if table is not None:
            out.add(table.fq_name.lower())
    return out


def matching_gaps(
    config: GatewayConfig,
    entries: Iterable[GapEntry],
    *,
    related_tables: Iterable[str] = (),
    missing_entity: str = "",
    stuck_metric: str = "",
    is_visible: Callable[[GapEntry], bool],
) -> list[GapEntry]:
    """Active, visible gaps a `report_feedback` call is about, at most `MAX_SHOWN_GAPS`.

    A gap that names an entity matches when that entity is the report's `missing_entity` or `stuck_metric`
    (case-insensitive, either side qualified or not) and, when the report names tables, one of them is the gap's.
    A gap without an entity matches when one of its tables is one the report names."""
    tables = report_tables(config, related_tables, missing_entity)
    asked = _names(missing_entity or "") | _names(stuck_metric or "")
    if not tables and not asked:
        return []
    out: list[GapEntry] = []
    for entry in entries:
        if len(out) >= MAX_SHOWN_GAPS:
            break
        if not entry.active:
            continue
        gap_tables = {t.fq_name.lower() for name in entry.tables if (t := _unique_table(config, name)) is not None}
        if entry.entity:
            if not _names(entry.entity) & asked or (tables and not gap_tables & tables):
                continue
        elif not gap_tables & tables:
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
