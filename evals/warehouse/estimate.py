"""Dry-run byte estimates: `declared_bytes * column_fraction * partition_fraction` per base table.

Deterministic and monotone (more columns or more partitions never estimate fewer bytes), and independent of the
grading oracle: partition pruning is decided by evaluating the query's own partition predicates against a fixed
calendar of `[now - 500 days, now + 30 days]`, never against table rows.
"""
from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Iterable, Sequence

import duckdb
from sqlglot import exp

from evals.warehouse import seed
from evals.warehouse.transpile import (
    HarnessUnsupportedSQL,
    Source,
    TableKey,
    calendar_predicate_sql,
    is_cte_reference,
    parse_bigquery,
    pin_clocks,
    validate_local_surface,
)

CALENDAR_PAST_DAYS = 500
CALENDAR_FUTURE_DAYS = 30
METADATA_BYTES = 10 * 2**20  # INFORMATION_SCHEMA reads bill the 10 MiB minimum


class Calendar:
    """A hardened, locked DuckDB connection that only ever evaluates date predicates on a generated calendar."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.con = seed.hardened_connection()
        seed.lock(self.con)

    def settings(self) -> dict[str, str]:
        with self._lock:
            return seed.settings(self.con)

    def dates(self, predicate_sql: str, lo: dt.date, hi: dt.date) -> frozenset[dt.date]:
        sql = (
            f"SELECT d FROM (SELECT CAST(range AS DATE) AS d FROM range(DATE '{lo.isoformat()}', "
            f"DATE '{(hi + dt.timedelta(days=1)).isoformat()}', INTERVAL 1 DAY)) AS calendar WHERE {predicate_sql}"
        )
        with self._lock:
            try:
                return frozenset(row[0] for row in self.con.execute(sql).fetchall())
            except duckdb.Error as exc:
                raise HarnessUnsupportedSQL(f"cannot evaluate partition predicate locally: {exc}"[:500]) from exc


CALENDAR = Calendar()


def _conjuncts(where: exp.Expression | None) -> list[exp.Expression]:
    if where is None:
        return []
    cond = where.this
    return list(cond.flatten()) if isinstance(cond, exp.And) else [cond]


def _partition_predicate(cond: exp.Expression, alias: str, partition_col: str) -> bool:
    if any(True for _ in cond.find_all(exp.Subquery, exp.Select, exp.AggFunc, exp.Window, exp.Parameter, exp.Placeholder)):
        return False
    columns = list(cond.find_all(exp.Column))
    if not columns:
        return False
    for col in columns:
        if col.name.lower() != partition_col.lower():
            return False
        if col.table and col.table.lower() != alias.lower():
            return False
    return True


def _dates_for_read(node: exp.Table, partition_col: str, lo: dt.date, hi: dt.date) -> frozenset[dt.date] | None:
    select = node.parent_select
    if select is None:
        return None
    alias = node.alias_or_name
    preds = [c for c in _conjuncts(select.args.get("where")) if _partition_predicate(c, alias, partition_col)]
    if not preds:
        return None
    cond = exp.and_(*(p.copy() for p in preds))
    for col in list(cond.find_all(exp.Column)):
        col.replace(exp.column("d"))
    return CALENDAR.dates(calendar_predicate_sql(cond, "d"), lo, hi)


def _calendar_bounds(now_utc: dt.datetime, calendar: tuple[dt.date, dt.date] | None) -> tuple[dt.date, dt.date]:
    if calendar is not None:
        return calendar
    today = now_utc.date()
    return today - dt.timedelta(days=CALENDAR_PAST_DAYS), today + dt.timedelta(days=CALENDAR_FUTURE_DAYS)


def _union(reads: Iterable[frozenset[dt.date] | None]) -> frozenset[dt.date] | None:
    out: frozenset[dt.date] = frozenset()
    for dates in reads:
        if dates is None:
            return None
        out |= dates
    return out


def _matches(node: exp.Table, wanted: Sequence[str], default_project: str | None, default_dataset: str | None) -> bool:
    have = [node.catalog or default_project or "", node.db or default_dataset or "", node.name]
    return have[-len(wanted):] == list(wanted)


def requested_dates(
    sql: str,
    table: str,
    *,
    now_utc: dt.datetime,
    partition_col: str,
    calendar: tuple[dt.date, dt.date] | None = None,
    default_project: str | None = None,
    default_dataset: str | None = None,
) -> frozenset[dt.date] | None:
    """The partition dates of `table` the query can read, or None when some read of it has no partition predicate.

    Only top-level WHERE conjuncts of the SELECT that reads the table and that mention nothing but its partition
    column count. An empty set means the query reads no partition; a table the query never reads gives frozenset().
    """
    tree = parse_bigquery(sql)
    validate_local_surface(tree)
    pin_clocks(tree, now_utc)
    wanted = table.split(".")
    lo, hi = _calendar_bounds(now_utc, calendar)
    reads = [
        node for node in tree.find_all(exp.Table)
        if not is_cte_reference(node) and _matches(node, wanted, default_project, default_dataset)
    ]
    return _union(_dates_for_read(node, partition_col, lo, hi) for node in reads)


def partition_range(
    sql: str,
    table: str,
    *,
    now_utc: dt.datetime,
    partition_col: str,
    default_project: str | None = None,
    default_dataset: str | None = None,
) -> tuple[dt.date, dt.date, int] | None:
    """(first date, last date, day count) of `requested_dates`; None when unbounded or when no partition is read."""
    dates = requested_dates(sql, table, now_utc=now_utc, partition_col=partition_col,
                            default_project=default_project, default_dataset=default_dataset)
    if not dates:
        return None
    return min(dates), max(dates), len(dates)


def _star_reads(node: exp.Table) -> bool:
    select = node.parent_select
    if select is None:
        return True
    alias = node.alias_or_name.lower()
    for proj in select.expressions:
        if isinstance(proj, exp.Star):
            return True
        if isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star) and proj.table.lower() == alias:
            return True
    return False


def estimate_bytes(tree: exp.Expression, sources: Sequence[Source], *, now_utc: dt.datetime) -> int:
    """Bytes a dry run reports for a resolved statement (`transpile.prepare` marks each table with its source)."""
    named = {c.name.lower() for c in tree.find_all(exp.Column) if not isinstance(c.this, exp.Star)}
    lo, hi = _calendar_bounds(now_utc, None)
    columns: dict[TableKey, set[str]] = {}
    dates: dict[TableKey, list[frozenset[dt.date] | None]] = {}
    scans = {}
    for node in tree.find_all(exp.Table):
        index = node.meta.get("eval_source")
        if index is None:
            continue
        scan = sources[index].scan
        scans[scan.base] = scan
        read = set(scan.visible) if _star_reads(node) else named & scan.visible
        columns.setdefault(scan.base, set()).update(read)
        dates.setdefault(scan.base, []).append(
            _dates_for_read(node, scan.partition_column, lo, hi) if scan.partition_column else None
        )
    total = 0
    for base, scan in scans.items():
        width = sum(scan.widths.values())
        column_fraction = sum(scan.widths[c] for c in columns[base]) / width if width else 1.0
        partition_fraction = 1.0
        requested = _union(dates[base])
        if requested is not None and scan.partition_days:
            newest = now_utc.date()
            window = {newest - dt.timedelta(days=i) for i in range(scan.partition_days)}
            partition_fraction = len(requested & window) / scan.partition_days
        total += int(scan.declared_bytes * column_fraction * partition_fraction)
    return total
