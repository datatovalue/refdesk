"""`shipped.yaml`: the estate's log of shipped data changes, and the What's New notice built from it.

Entries hold pattern-validated identifiers only (`schemas/shipped.v1.schema.json`). Display text comes from a
fixed template in `render_entry_summary`, so nothing written into the file reaches an MCP session as free text.
"""
from __future__ import annotations

import datetime as dt
import os
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Iterable

import jsonschema
import yaml

from refdesk.config import TIER_A_CHANGE_TYPES, GatewayConfig, MetricSpec, TableSpec, WhatsNewConfig, load_schema
from refdesk.policy import PolicyEngine

SHIPPED_VERSION = 1
MAX_FILE_BYTES = 256 * 1024
_WINDOWS_WRITE_LOCK = threading.Lock()
_SUMMARY = {
    "expose_existing_column": "Column {column} is now available on {tables}.",
    "add_canonical_metric": "The canonical metric {metric} is now available for {tables}.",
    "add_table": "A new table is available: {tables}.",
    "change_definition": (
        "The definition of {tables} changed on {shipped}. Read its description before you compare with older figures."
    ),
    "materialize_recurring_query": "A new pre-computed table is available: {tables}.",
    "other": "A requested data change shipped for {tables}.",
}
# Change types a person picks for a human-reviewed spec (`shipped-add --change-type`); entries of these name tables only.
REVIEWED_CHANGE_TYPES = tuple(kind for kind in _SUMMARY if kind not in TIER_A_CHANGE_TYPES)


@dataclass(frozen=True)
class ShippedEntry:
    id: str                          # the demand cluster key, dc_<16 hex>
    shipped: dt.date
    change_type: str                 # one of the `_SUMMARY` keys
    tables: tuple[str, ...]          # at least one; every table must be visible to the caller
    column: str = ""                 # expose_existing_column only
    metric: str = ""                 # add_canonical_metric only
    issue: int | None = None
    feedback_ids: tuple[str, ...] = ()

    def to_doc(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "id": self.id, "shipped": self.shipped.isoformat(), "change_type": self.change_type, "tables": list(self.tables),
        }
        if self.column:
            doc["column"] = self.column
        if self.metric:
            doc["metric"] = self.metric
        if self.issue is not None:
            doc["issue"] = self.issue
        if self.feedback_ids:
            doc["feedback_ids"] = list(self.feedback_ids)
        return doc


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses aliases and duplicate keys instead of silently resolving them."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.composer.ComposerError(None, None, "aliases are not allowed", self.peek_event().start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
                seen.add(key)
            except TypeError:
                raise yaml.constructor.ConstructorError(None, None, "unhashable key", key_node.start_mark) from None
            if duplicate:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        return super().construct_mapping(node, deep=deep)


def _only_printable_ascii(value: Any) -> bool:
    """Every string in the document is printable ASCII: schema patterns then hold exactly (Python's `$` would
    otherwise accept a trailing newline)."""
    if isinstance(value, str):
        return value.isascii() and value.isprintable()
    if isinstance(value, dict):
        return all(_only_printable_ascii(k) and _only_printable_ascii(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_only_printable_ascii(item) for item in value)
    return True


def _dates_as_text(doc: Any) -> Any:
    """YAML reads an unquoted `shipped: 2026-12-17` as a date; the schema compares text. Datetimes stay invalid."""
    if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
        return doc
    entries = [
        {**item, "shipped": item["shipped"].isoformat()}
        if isinstance(item, dict) and type(item.get("shipped")) is dt.date else item
        for item in doc["entries"]
    ]
    return {**doc, "entries": entries}


def parse_shipped(doc: Any, *, source: str = "shipped.yaml") -> tuple[ShippedEntry, ...]:
    """Validate a parsed shipped document against `shipped.v1` and return its entries; raise ValueError if invalid."""
    doc = _dates_as_text(doc)
    if not _only_printable_ascii(doc):
        raise ValueError(f"{source}: every value must be printable ASCII text.")
    validator = jsonschema.Draft202012Validator(
        load_schema("shipped.v1"), format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
    )
    error = jsonschema.exceptions.best_match(validator.iter_errors(doc))
    if error is not None:
        where = "/".join(str(part) for part in error.absolute_path) or "(root)"
        raise ValueError(f"{source}: invalid at {where}: {error.message[:300]}")
    entries = tuple(
        ShippedEntry(
            id=item["id"],
            shipped=dt.date.fromisoformat(item["shipped"]),
            change_type=item["change_type"],
            tables=tuple(item["tables"]),
            column=item.get("column", ""),
            metric=item.get("metric", ""),
            issue=item.get("issue"),
            feedback_ids=tuple(item.get("feedback_ids", ())),
        )
        for item in doc["entries"]
    )
    ids = [entry.id for entry in entries]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{source}: entry ids must be unique.")
    return entries


def load_shipped(path: str | Path, *, missing_ok: bool = False) -> tuple[ShippedEntry, ...]:
    """Entries of the shipped file at `path`; `()` when it is absent and `missing_ok`. Anything invalid raises."""
    path = Path(path)
    try:
        handle = path.open("rb")
    except FileNotFoundError:
        if missing_ok:
            return ()
        raise
    with handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    return _parse_shipped_bytes(data, path)


def load_shipped_with_status(path: str | Path) -> tuple[tuple[ShippedEntry, ...], bool]:
    """`(entries, missing)` for the shipped file at `path`: `((), True)` only when opening the file itself finds
    nothing (absent, or a dangling link). Every later failure raises, a missing `shipped.v1` schema included, so an
    existing ledger is never read as an absent one."""
    path = Path(path)
    try:
        handle = path.open("rb")
    except FileNotFoundError:
        return (), True
    with handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    return _parse_shipped_bytes(data, path), False


def _parse_shipped_bytes(data: bytes, path: Path) -> tuple[ShippedEntry, ...]:
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{path.name}: larger than {MAX_FILE_BYTES} bytes.")
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=_StrictLoader)  # a SafeLoader subclass
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"{path.name}: not valid UTF-8 YAML ({str(exc)[:300]}).") from None
    return parse_shipped(doc, source=path.name)


@contextmanager
def _lock_shipped_writer(path: Path):
    # Keep the lock on the same inode while shipped.yaml is replaced and other writers wait.
    with path.with_suffix(path.suffix + ".lock").open("ab") as lock:
        try:
            import fcntl
        except ImportError:
            import msvcrt

            with _WINDOWS_WRITE_LOCK:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield


def add_entry(
    path: str | Path,
    *,
    entry_id: str,
    change_type: str,
    tables: Iterable[str],
    shipped: dt.date | None = None,
    column: str = "",
    metric: str = "",
    issue: int | None = None,
    feedback_ids: Iterable[str] = (),
) -> ShippedEntry:
    """Append one validated entry to the shipped file at `path` (created when absent) and return it.

    The file is rewritten in canonical form, so comments are not kept. A duplicate `entry_id` or an invalid field
    raises ValueError and leaves the file unchanged.
    """
    path = Path(path).resolve()
    entry = ShippedEntry(
        id=entry_id,
        shipped=shipped or dt.datetime.now(dt.timezone.utc).date(),
        change_type=change_type,
        tables=tuple(tables),
        column=column,
        metric=metric,
        issue=issue,
        feedback_ids=tuple(feedback_ids),
    )
    if type(entry.shipped) is not dt.date:
        raise ValueError("`shipped` must be a date.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock_shipped_writer(path):
        doc = {
            "refdesk_shipped_version": SHIPPED_VERSION,
            "entries": [e.to_doc() for e in (*load_shipped(path, missing_ok=True), entry)],
        }
        parse_shipped(doc, source=path.name)
        encoded = yaml.safe_dump(doc, sort_keys=False, default_flow_style=False).encode("utf-8")
        if len(encoded) > MAX_FILE_BYTES:
            raise ValueError(f"{path.name}: larger than {MAX_FILE_BYTES} bytes.")
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644  # keep it readable to the image's runtime user
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".shipped-", suffix=".yaml")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, mode)
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
    return entry


def render_entry_summary(entry: ShippedEntry) -> str:
    """The display sentence for an entry, from a fixed template over its validated identifiers and date."""
    return _SUMMARY[entry.change_type].format(
        column=entry.column, metric=entry.metric, tables=", ".join(entry.tables), shipped=entry.shipped.isoformat(),
    )


def _announcement_key(entry: ShippedEntry, table_key: Callable[[str], str]) -> str:
    """What an entry tells a caller: its sentence over its tables (each as `table_key` names it, in sorted order) and
    its column in lower case, as BigQuery compares column names, so two entries announcing the same change on the
    same tables count once however each names them."""
    tables = tuple(sorted({table_key(name) for name in entry.tables}))
    return render_entry_summary(replace(entry, tables=tables, column=entry.column.lower()))


def _entry_table(config: GatewayConfig, name: str) -> TableSpec | None:
    """The one served declaration an entry's `name` (fq or short) resolves to, case aside; None when none or several.
    A `gateway.yaml` overlay and the contract it supersedes are one table (`GatewayConfig.physical_tables`)."""
    key = name.lower()
    matches = [t for t in config.physical_tables().values() if key in (t.fq_name.lower(), t.short_name.lower())]
    return matches[0] if len(matches) == 1 else None


def entry_table_key(config: GatewayConfig) -> Callable[[str], str]:
    """A `visible_entries` table key: the declared table's fq name for a name that resolves (so `dataset.table` and
    `project.dataset.table` are one table), else the name itself; lower case either way."""

    def key(name: str) -> str:
        table = _entry_table(config, name)
        return (table.fq_name if table else name).lower()

    return key


def entry_visible(
    config: GatewayConfig,
    entry: ShippedEntry,
    groups: tuple[str, ...],
    visible_fq: set[str],
    policy: PolicyEngine,
    is_metric_visible: Callable[[MetricSpec], bool],
) -> bool:
    """Require every table to resolve uniquely and every named table, column and metric to be visible."""
    specs: list[TableSpec] = []
    for name in entry.tables:
        table = _entry_table(config, name)
        if table is None or table.fq_name.lower() not in visible_fq:
            return False
        specs.append(table)
    if not specs:
        return False
    if entry.column:
        for table in specs:
            column = table.column_map().get(entry.column.lower())
            if column is None or not policy.can_access_column(groups, table, column).allowed:
                return False
    if entry.metric:
        metrics = [m for m in config.metrics if m.name == entry.metric]
        if len(metrics) != 1 or not is_metric_visible(metrics[0]):
            return False
    return True


def visible_entries(
    entries: Iterable[ShippedEntry],
    *,
    today: dt.date,
    cfg: WhatsNewConfig,
    is_visible: Callable[[ShippedEntry], bool],
    table_key: Callable[[str], str] = str.lower,
) -> list[ShippedEntry]:
    """Entries shipped within `cfg.max_age_days` of `today` (none from the future) that `is_visible` accepts,
    newest first (a later file position wins a tie), at most `cfg.max_entries`. An entry announcing what a newer
    shown entry already announces (`_announcement_key` under `table_key`, e.g. `entry_table_key`) is left out before
    the cap, so it takes no slot."""
    fresh = [
        (entry.shipped, position, entry)
        for position, entry in enumerate(entries)
        if 0 <= (today - entry.shipped).days <= cfg.max_age_days
    ]
    out: list[ShippedEntry] = []
    shown: set[str] = set()
    for _, _, entry in sorted(fresh, key=lambda item: item[:2], reverse=True):
        if len(out) >= cfg.max_entries:
            break
        key = _announcement_key(entry, table_key)
        # Only a shown entry suppresses its duplicates: one hidden from this caller never hides a visible one.
        if key not in shown and is_visible(entry):
            out.append(entry)
            shown.add(key)
    return out
