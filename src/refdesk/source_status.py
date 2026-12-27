"""Warehouse-neutral source completeness status contract, parser, matcher and warning renderer.

When an upstream feed stops loading while downstream marts keep rebuilding, warehouse table modification timestamps
(`data_as_of_utc`, `stale`) stay fresh while recent figures are silently incomplete. This module owns:

1. Config models (`SourceStatusColumns`, `SourceStatusConfig`) and strict identifier/table-reference parsing, including
   1-part table names resolved against `bigquery.default_dataset` (never silently skipped).
2. Strict row parsing for both `ARRAY` columns (`ARRAY<STRING>`, `ARRAY<DATE>`) and flat comma-separated `STRING`
   columns required under `bigquery.strict_flat_schema`.
3. Cross-date-safe overlap matching (from earliest affected day onward by default; opt-in exact-date matching for
   tables declared in `exact_date_tables`), mixed direct+view safety, and per-row freshness checks.
4. Gateway-authored warning summaries rendered from typed columns and strict no-space ASCII source identifiers.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal

TableKey = tuple[str, str, str]  # (project, dataset, table)

# Strict no-space ASCII slug identifier (rejects plain-English sentences while allowing names like retail_pos_feed, eu-v2.1).
SOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", re.ASCII)
COLUMN_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$", re.ASCII)
PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$", re.ASCII)
DATASET_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,128}$", re.ASCII)
TABLE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$", re.ASCII)
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$", re.ASCII)

MAX_STATUS_ROWS = 500
MAX_SOURCES_SHOWN = 10
MAX_DATE_RANGES_IN_SUMMARY = 5
MAX_MISSING_DATES_PER_SOURCE = 14
STATUS_READ_TIMEOUT_S = 5.0
STATUS_FAILURE_CACHE_S = 60.0
MAX_CONCURRENT_STATUS_READS = 2
FUTURE_CHECK_TOLERANCE_S = 300  # >5 min in the future fails freshness check (prevents year-2099 sentinel bypass)

SOURCE_STATUS_INSTRUCTION = (
    "If a tool result carries a source completeness warning, name the affected source and missing dates, note that "
    "totals may be too low and ratios may be off in either direction, and compare only complete days or complete "
    "sources; say nothing about source completeness when no warning is present."
)

UNAVAILABLE_SUMMARY = (
    "Source completeness warning: source completeness could not be checked; "
    "treat recent figures as unverified for missing upstream feeds."
)


class StatusValidationError(ValueError):
    """Raised when the configured status table returns malformed rows or exceeds MAX_STATUS_ROWS."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def physical_table_key(project: str, dataset: str, table: str) -> str:
    """Canonical physical identity: lowercased project, exact dataset and table (matching `config.physical_key`)."""
    return f"{project.lower()}.{dataset}.{table}"


def _require_int_range(value: Any, low: int, high: int, setting: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"`{setting}` must be an integer from {low} to {high} (got {value!r}).")
    return value


def _validate_column_name(value: Any, setting: str, *, required: bool) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"`{setting}` is required and must be a column name.")
        return None
    if not isinstance(value, str) or not COLUMN_NAME_RE.fullmatch(value):
        raise ValueError(
            f"`{setting}` must be a plain SQL column identifier matching ^[A-Za-z_][A-Za-z0-9_]{{0,127}}$ "
            f"(got {value!r:.80})."
        )
    return value


def parse_table_ref(
    raw: Any,
    *,
    data_project: str,
    default_dataset: str,
    project_map: Mapping[str, str] | None = None,
    setting: str = "table",
) -> TableKey:
    """Parse a 1-, 2-, or 3-part warehouse table reference into `(project, dataset, table)`.

    1-part references (`orders_daily`) resolve against `default_dataset` when set, and fail loudly when
    `default_dataset` is empty so table names are never silently skipped.
    """
    if not isinstance(raw, str):
        raise ValueError(f"`{setting}` must be a table reference string (got {raw!r:.80}).")
    cleaned = raw.strip()
    if not cleaned or "`" in cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"`{setting}` must be a plain table name without spaces or backticks (got {raw!r:.80}).")
    parts = cleaned.split(".")
    if len(parts) == 1:
        table = parts[0]
        if not TABLE_ID_RE.fullmatch(table):
            raise ValueError(f"`{setting}` has an invalid table name `{cleaned[:80]}`.")
        if not default_dataset:
            raise ValueError(
                f"`{setting}` uses unqualified table name `{table}`, which requires `bigquery.default_dataset` to be "
                "set (or qualify it as `dataset.table`)."
            )
        return (data_project, default_dataset, table)
    if len(parts) == 2:
        dataset, table = parts
        if not DATASET_ID_RE.fullmatch(dataset) or not TABLE_ID_RE.fullmatch(table):
            raise ValueError(f"`{setting}` has an invalid `dataset.table` reference `{cleaned[:80]}`.")
        return (data_project, dataset, table)
    if len(parts) == 3:
        project, dataset, table = parts
        if not PROJECT_ID_RE.fullmatch(project) or not DATASET_ID_RE.fullmatch(dataset) or not TABLE_ID_RE.fullmatch(table):
            raise ValueError(f"`{setting}` has an invalid `project.dataset.table` reference `{cleaned[:80]}`.")
        if project_map:
            project = project_map.get(project.lower(), project)
        return (project, dataset, table)
    raise ValueError(f"`{setting}` must be `table`, `dataset.table`, or `project.dataset.table` (got {raw!r:.80}).")


@dataclass(frozen=True)
class SourceStatusColumns:
    """Column names read from the operator's source-status table or view."""

    source: str = "source"
    tables: str = "tables"
    complete_through: str = "complete_through"
    is_late: str = "is_late"
    loaded_through: str | None = "loaded_through"
    missing_days: str | None = "missing_days"
    missing_dates: str | None = "missing_dates"
    checked_at_utc: str | None = "checked_at_utc"

    def __post_init__(self) -> None:
        _validate_column_name(self.source, "source_status.columns.source", required=True)
        _validate_column_name(self.tables, "source_status.columns.tables", required=True)
        _validate_column_name(self.complete_through, "source_status.columns.complete_through", required=True)
        _validate_column_name(self.is_late, "source_status.columns.is_late", required=True)
        _validate_column_name(self.loaded_through, "source_status.columns.loaded_through", required=False)
        _validate_column_name(self.missing_days, "source_status.columns.missing_days", required=False)
        _validate_column_name(self.missing_dates, "source_status.columns.missing_dates", required=False)
        _validate_column_name(self.checked_at_utc, "source_status.columns.checked_at_utc", required=False)

    def select_columns(self) -> tuple[str, ...]:
        """Deduplicated SQL column names in deterministic order for the fixed SELECT."""
        ordered = (
            self.source,
            self.tables,
            self.complete_through,
            self.is_late,
            self.loaded_through,
            self.missing_days,
            self.missing_dates,
            self.checked_at_utc,
        )
        return tuple(dict.fromkeys(col for col in ordered if col is not None))


@dataclass(frozen=True)
class SourceStatusConfig:
    """Optional `source_status:` configuration in `gateway.yaml`."""

    table: str  # canonical `project.dataset.table` (2-part resolved at load)
    columns: SourceStatusColumns = field(default_factory=SourceStatusColumns)
    exact_date_tables: tuple[str, ...] = ()  # canonical `project.dataset.table` entries
    cache_ttl_s: int = 300
    max_age_s: int = 86400
    max_bytes_billed_mib: int = 100
    date_columns: tuple[tuple[str, str | None], ...] = ()  # (canonical `project.dataset.table`, column_name or None opt-out)

    def __post_init__(self) -> None:
        if not isinstance(self.table, str) or len(self.table.split(".")) != 3:
            raise ValueError(
                f"`source_status.table` must be a resolved `project.dataset.table` reference (got {self.table!r:.80})."
            )
        proj, ds, tbl = self.table.split(".")
        if not (PROJECT_ID_RE.fullmatch(proj) and DATASET_ID_RE.fullmatch(ds) and TABLE_ID_RE.fullmatch(tbl)):
            raise ValueError(f"`source_status.table` has an invalid reference `{self.table[:80]}`.")
        if not isinstance(self.columns, SourceStatusColumns):
            raise ValueError("`source_status.columns` must be a SourceStatusColumns instance.")
        if not isinstance(self.exact_date_tables, tuple) or not all(
            isinstance(t, str) and len(t.split(".")) == 3 for t in self.exact_date_tables
        ):
            raise ValueError("`source_status.exact_date_tables` must be a tuple of `project.dataset.table` strings.")
        for entry in self.exact_date_tables:
            ep, ed, et = entry.split(".")
            if not (PROJECT_ID_RE.fullmatch(ep) and DATASET_ID_RE.fullmatch(ed) and TABLE_ID_RE.fullmatch(et)):
                raise ValueError(f"`source_status.exact_date_tables` has an invalid reference `{entry[:80]}`.")
        _require_int_range(self.cache_ttl_s, 0, 3600, "source_status.cache_ttl_s")
        _require_int_range(self.max_age_s, 60, 604800, "source_status.max_age_s")
        _require_int_range(self.max_bytes_billed_mib, 10, 1024, "source_status.max_bytes_billed_mib")
        if not isinstance(self.date_columns, tuple) or not all(
            isinstance(pair, tuple) and len(pair) == 2 and isinstance(pair[0], str)
            and (pair[1] is None or isinstance(pair[1], str))
            for pair in self.date_columns
        ):
            raise ValueError(
                "`source_status.date_columns` must be a tuple of `(project.dataset.table, column_name | None)` pairs."
            )
        seen_date_keys: set[str] = set()
        for entry, col in self.date_columns:
            parts = entry.split(".")
            if len(parts) != 3 or not (
                PROJECT_ID_RE.fullmatch(parts[0]) and DATASET_ID_RE.fullmatch(parts[1]) and TABLE_ID_RE.fullmatch(parts[2])
            ):
                raise ValueError(f"`source_status.date_columns` has an invalid table reference `{entry[:80]}`.")
            pk = physical_table_key(*parts)
            if pk in seen_date_keys:
                raise ValueError(f"`source_status.date_columns` specifies `{entry}` more than once.")
            seen_date_keys.add(pk)
            if col is not None:
                _validate_column_name(col, f"source_status.date_columns[{entry}]", required=True)

    @property
    def table_key(self) -> TableKey:
        proj, ds, tbl = self.table.split(".")
        return (proj, ds, tbl)

    @property
    def max_bytes_billed(self) -> int:
        return self.max_bytes_billed_mib * (2**20)

    @property
    def exact_date_keys(self) -> frozenset[str]:
        return frozenset(physical_table_key(*t.split(".")) for t in self.exact_date_tables)

    @property
    def date_column_map(self) -> dict[str, str | None]:
        return {physical_table_key(*t.split(".")): col for t, col in self.date_columns}


def build_status_query(config: SourceStatusConfig) -> str:
    """Fixed read-only SQL query over the configured status table (`LIMIT 501` detects row-cap overflow)."""
    cols = ", ".join(f"`{col}`" for col in config.columns.select_columns())
    return f"SELECT {cols} FROM `{config.table}` LIMIT {MAX_STATUS_ROWS + 1}"


def is_check_timestamp_stale(ts: datetime | None, now_utc: datetime, max_age_s: int) -> bool:
    """True if `ts` is missing, older than `max_age_s`, or >5 min in the future (guarding sentinel timestamps)."""
    if ts is None:
        return True
    age = (now_utc - ts).total_seconds()
    return age > max_age_s or age < -FUTURE_CHECK_TOLERANCE_S


@dataclass(frozen=True)
class SourceStatusRow:
    """One parsed, validated row from the source-status table."""

    source: str
    source_sanitized: bool
    tables: tuple[TableKey, ...]
    complete_through: date | None
    loaded_through: date | None
    is_late: bool
    missing_days: int | None
    missing_dates: tuple[date, ...]
    checked_at_utc: datetime | None

    @property
    def is_unhealthy(self) -> bool:
        return self.is_late or (self.missing_days is not None and self.missing_days > 0) or bool(self.missing_dates)

    def has_unexplained_missing_days(self, ref_date: date | None) -> bool:
        """True when `missing_days` exceeds what `missing_dates` plus any completed-day late tail before `ref_date`
        can explain."""
        if self.missing_days is None or self.missing_days <= 0:
            return False
        if self.is_late:
            if self.complete_through is None or self.complete_through >= date.max:
                return True
            if ref_date is None:
                return not self.missing_dates
            if self.complete_through > ref_date:
                return True
            # Completed days strictly between `complete_through` and `ref_date` (check day itself is in progress).
            tail_days = max(0, (ref_date - self.complete_through).days - 1)
            if self.missing_dates:
                non_tail_listed = sum(1 for d in self.missing_dates if d <= self.complete_through or d >= ref_date)
                in_tail_listed = sum(1 for d in self.missing_dates if self.complete_through < d < ref_date)
                accounted = non_tail_listed + max(tail_days, in_tail_listed)
            else:
                accounted = tail_days
            return self.missing_days > accounted
        return self.missing_days > len(self.missing_dates)

    def earliest_affected_date(self, ref_date: date | None = None) -> date | None:
        """Earliest date affected by this source's gap/delay, or None when the start date cannot be bounded."""
        if not self.is_unhealthy:
            return None
        if self.is_late and (
            self.complete_through is None
            or self.complete_through >= date.max
            or (ref_date is not None and self.complete_through > ref_date)
        ):
            return None
        if self.has_unexplained_missing_days(ref_date):
            return None
        if not self.is_late and not self.missing_dates and (self.missing_days is not None and self.missing_days > 0):
            return None
        candidates: list[date] = []
        if self.missing_dates:
            candidates.append(self.missing_dates[0])
        if self.is_late and self.complete_through is not None and self.complete_through < date.max:
            candidates.append(self.complete_through + timedelta(days=1))
        return min(candidates) if candidates else None


@dataclass(frozen=True)
class SourceStatusSnapshot:
    """Cached snapshot of the operator's source-status table."""

    status: Literal["ok", "stale", "unavailable"]
    rows: tuple[SourceStatusRow, ...] = ()
    checked_at_utc: datetime | None = None
    table_modified_utc: datetime | None = None
    sanitized_count: int = 0
    error_class: str = ""
    reason: str = ""


def sanitize_source_name(raw: Any) -> tuple[str, bool]:
    """Keep strict no-space ASCII identifiers; replace anything else with `unnamed_source`."""
    if isinstance(raw, str):
        cleaned = raw.strip()
        if SOURCE_NAME_RE.fullmatch(cleaned):
            return cleaned, False
    return "unnamed_source", True


def _parse_date_value(raw: Any, field_name: str, *, allow_none: bool) -> date | None:
    if raw is None:
        if allow_none:
            return None
        raise StatusValidationError("invalid_row", f"Status column `{field_name}` cannot be null.")
    if isinstance(raw, datetime):
        raise StatusValidationError("invalid_row", f"Status column `{field_name}` must be a DATE, not TIMESTAMP.")
    if isinstance(raw, date):
        return raw
    if isinstance(raw, str):
        cleaned = raw.strip()
        if ISO_DATE_RE.fullmatch(cleaned):
            try:
                return date.fromisoformat(cleaned)
            except ValueError as exc:
                raise StatusValidationError("invalid_row", f"Status column `{field_name}` has invalid calendar date.") from exc
    raise StatusValidationError("invalid_row", f"Status column `{field_name}` must be a DATE or ISO YYYY-MM-DD.")


def _parse_bool_value(raw: Any, field_name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    raise StatusValidationError("invalid_row", f"Status column `{field_name}` must be BOOL.")


def _parse_missing_days(raw: Any, field_name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise StatusValidationError("invalid_row", f"Status column `{field_name}` must be a non-negative INT64.")
    return raw


def _parse_timestamp(raw: Any, field_name: str) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return (raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise StatusValidationError("invalid_row", f"Status column `{field_name}` is not a valid TIMESTAMP.") from exc
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    raise StatusValidationError("invalid_row", f"Status column `{field_name}` must be a TIMESTAMP.")


def parse_tables_cell(
    raw: Any,
    *,
    data_project: str,
    default_dataset: str,
    project_map: Mapping[str, str] | None = None,
) -> tuple[TableKey, ...]:
    """Parse `tables` as `ARRAY<STRING>` or single/comma-separated `STRING` into canonical `TableKey` tuples."""
    if raw is None:
        raise StatusValidationError("invalid_row", "Status column `tables` cannot be null.")
    tokens: list[str]
    if isinstance(raw, (list, tuple)):
        tokens = []
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                raise StatusValidationError("invalid_row", "Status `tables` array contains a non-string or blank entry.")
            tokens.append(item.strip())
    elif isinstance(raw, str):
        if not raw.strip():
            return ()
        parts = raw.split(",")
        tokens = []
        for part in parts:
            stripped = part.strip()
            if not stripped:
                raise StatusValidationError("invalid_row", "Status `tables` string contains an empty comma-separated entry.")
            tokens.append(stripped)
    else:
        raise StatusValidationError("invalid_row", "Status column `tables` must be ARRAY<STRING> or STRING.")

    keys: list[TableKey] = []
    seen: set[str] = set()
    for token in tokens:
        try:
            key = parse_table_ref(
                token,
                data_project=data_project,
                default_dataset=default_dataset,
                project_map=project_map,
                setting="source_status.tables",
            )
        except ValueError as exc:
            raise StatusValidationError("invalid_table_ref", str(exc)) from exc
        pk = physical_table_key(*key)
        if pk not in seen:
            seen.add(pk)
            keys.append(key)
    return tuple(keys)


def parse_missing_dates_cell(raw: Any) -> tuple[date, ...]:
    """Parse `missing_dates` as `ARRAY<DATE>` or comma-separated ISO `YYYY-MM-DD` `STRING`, sorted and deduplicated."""
    if raw is None:
        return ()
    dates: list[date] = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            parsed = _parse_date_value(item, "missing_dates", allow_none=False)
            assert parsed is not None
            dates.append(parsed)
    elif isinstance(raw, str):
        if not raw.strip():
            return ()
        for part in raw.split(","):
            stripped = part.strip()
            if not stripped:
                raise StatusValidationError(
                    "invalid_row", "Status `missing_dates` string contains an empty comma-separated entry."
                )
            parsed = _parse_date_value(stripped, "missing_dates", allow_none=False)
            assert parsed is not None
            dates.append(parsed)
    else:
        raise StatusValidationError("invalid_row", "Status column `missing_dates` must be ARRAY<DATE> or STRING.")
    return tuple(sorted(set(dates)))


def parse_status_rows(
    raw_rows: Sequence[Mapping[str, Any]],
    *,
    config: SourceStatusConfig,
    data_project: str,
    default_dataset: str,
    project_map: Mapping[str, str] | None = None,
    table_modified_utc: datetime | None = None,
) -> SourceStatusSnapshot:
    """Validate and parse raw rows returned from the configured source-status table."""
    if len(raw_rows) > MAX_STATUS_ROWS:
        raise StatusValidationError(
            "row_cap_exceeded",
            f"Source status table returned more than {MAX_STATUS_ROWS} rows; narrow it to one row per active source.",
        )
    cols = config.columns
    rows: list[SourceStatusRow] = []
    sanitized_count = 0
    latest_checked: datetime | None = None
    mod_utc = table_modified_utc.astimezone(timezone.utc) if table_modified_utc is not None else None

    for raw in raw_rows:
        for req in (cols.source, cols.tables, cols.complete_through, cols.is_late):
            if req not in raw:
                raise StatusValidationError("missing_column", f"Status table result is missing required column `{req}`.")
        source_name, sanitized = sanitize_source_name(raw[cols.source])
        if sanitized:
            sanitized_count += 1
        tables = parse_tables_cell(
            raw[cols.tables], data_project=data_project, default_dataset=default_dataset, project_map=project_map,
        )
        complete_through = _parse_date_value(raw[cols.complete_through], cols.complete_through, allow_none=True)
        is_late = _parse_bool_value(raw[cols.is_late], cols.is_late)
        loaded_through = (
            _parse_date_value(raw[cols.loaded_through], cols.loaded_through, allow_none=True)
            if cols.loaded_through is not None and cols.loaded_through in raw
            else None
        )
        missing_days = (
            _parse_missing_days(raw[cols.missing_days], cols.missing_days)
            if cols.missing_days is not None and cols.missing_days in raw
            else None
        )
        missing_dates = (
            parse_missing_dates_cell(raw[cols.missing_dates])
            if cols.missing_dates is not None and cols.missing_dates in raw
            else ()
        )
        checked_at = (
            _parse_timestamp(raw[cols.checked_at_utc], cols.checked_at_utc)
            if cols.checked_at_utc is not None and cols.checked_at_utc in raw
            else None
        )
        if checked_at is not None and (latest_checked is None or checked_at > latest_checked):
            latest_checked = checked_at
        rows.append(
            SourceStatusRow(
                source=source_name,
                source_sanitized=sanitized,
                tables=tables,
                complete_through=complete_through,
                loaded_through=loaded_through,
                is_late=is_late,
                missing_days=missing_days,
                missing_dates=missing_dates,
                checked_at_utc=checked_at,
            )
        )

    checked_at_utc = latest_checked or mod_utc
    return SourceStatusSnapshot(
        status="ok",
        rows=tuple(rows),
        checked_at_utc=checked_at_utc,
        table_modified_utc=mod_utc,
        sanitized_count=sanitized_count,
    )


def format_missing_dates(dates: Sequence[date], *, max_ranges: int = MAX_DATE_RANGES_IN_SUMMARY) -> str:
    """Compress sorted dates into contiguous ranges: `2026-12-10, 2026-12-22..2026-12-26`."""
    if not dates:
        return ""
    ordered = sorted(set(dates))
    ranges: list[str] = []
    start = prev = ordered[0]
    for cur in ordered[1:]:
        if cur == prev + timedelta(days=1):
            prev = cur
        else:
            ranges.append(start.isoformat() if start == prev else f"{start.isoformat()}..{prev.isoformat()}")
            start = prev = cur
    ranges.append(start.isoformat() if start == prev else f"{start.isoformat()}..{prev.isoformat()}")
    if len(ranges) <= max_ranges:
        return ", ".join(ranges)
    extra = len(ranges) - max_ranges
    return f"{', '.join(ranges[:max_ranges])} (+{extra} more date ranges)"


def format_max_age(seconds: int) -> str:
    """Human-readable duration for stale-check warnings."""
    if seconds % 86400 == 0:
        days = seconds // 86400
        return f"{days} day" if days == 1 else f"{days} days"
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return f"{hours} hour" if hours == 1 else f"{hours} hours"
    if seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"
    return f"{seconds} seconds"


def _describe_source(row: SourceStatusRow, display_source: str) -> str:
    state = "is late" if row.is_late else "has missing data"
    details: list[str] = []
    if row.complete_through is not None:
        details.append(f"complete through {row.complete_through.isoformat()}")
    if row.loaded_through is not None:
        details.append(f"loaded through {row.loaded_through.isoformat()}")
    days = row.missing_days if row.missing_days is not None else (len(row.missing_dates) if row.missing_dates else None)
    if days is not None and days > 0:
        label = "1 missing day" if days == 1 else f"{days} missing days"
        if row.missing_dates:
            details.append(f"{label}: {format_missing_dates(row.missing_dates)}")
        else:
            details.append(label)
    elif row.missing_dates:
        details.append(f"missing dates: {format_missing_dates(row.missing_dates)}")
    if details:
        return f"{display_source} {state} ({', '.join(details)})"
    return f"{display_source} {state}"


def _window_overlaps_exact(
    row: SourceStatusRow, q_start: date | None, q_end: date | None, *, ref_date: date | None,
) -> bool:
    """Exact-date overlap rule for tables declared in `exact_date_tables`."""
    if row.has_unexplained_missing_days(ref_date):
        return True
    if row.is_late:
        if (
            q_end is None
            or row.complete_through is None
            or row.complete_through >= date.max
            or (ref_date is not None and row.complete_through > ref_date)
            or q_end > row.complete_through
        ):
            return True
    if row.missing_dates:
        for d in row.missing_dates:
            if (q_start is None or d >= q_start) and (q_end is None or d <= q_end):
                return True
    elif not row.is_late and row.missing_days is not None and row.missing_days > 0:
        return True
    return False


def _window_overlaps_cross_date(row: SourceStatusRow, q_end: date | None, *, ref_date: date | None) -> bool:
    """Default cross-date-safe rule: matches any query reaching on or after the earliest affected day."""
    earliest = row.earliest_affected_date(ref_date)
    return q_end is None or earliest is None or q_end >= earliest


def evaluate_source_status(
    snapshot: SourceStatusSnapshot,
    config: SourceStatusConfig,
    *,
    direct_tables: Sequence[TableKey],
    referenced_tables: Sequence[TableKey],
    table_windows: Mapping[str, Sequence[tuple[date | None, date | None]] | None],
    now_utc: datetime,
    hidden_tables: frozenset[str] = frozenset(),
    direct_views: frozenset[str] = frozenset(),
) -> dict[str, Any] | None:
    """Return the `source_status` payload to attach to a tool result, or None when healthy/unaffected."""
    if snapshot.status == "unavailable":
        return {
            "status": "unavailable",
            "scope": "table_only",
            "summary": UNAVAILABLE_SUMMARY,
        }

    # Empty status table cannot confirm any source is healthy (e.g. half-finished truncate-and-reload).
    if not snapshot.rows:
        return {
            "status": "stale",
            "scope": "table_only",
            "summary": (
                "Source completeness warning: source completeness status table is empty; "
                "recent figures may reflect unrecorded feed delays."
            ),
            **({"checked_at_utc": snapshot.checked_at_utc.isoformat()} if snapshot.checked_at_utc else {}),
        }

    direct_keys = {physical_table_key(*k) for k in direct_tables}
    ref_keys = {physical_table_key(*k) for k in referenced_tables}
    all_keys = direct_keys | ref_keys
    # Any table the SQL named directly that is a view (known from contract metadata or dry-run expansion): if the query
    # also reads another table `mkey` that appears in `ref_keys`, `mkey` may have been read through that other view
    # under a different date filter, so `mkey` must fall back to table-level matching. A directly queried view `mkey`
    # itself is NOT masked by itself when dry-run happens to list it in `ref_keys`.
    direct_view_keys = (direct_keys - ref_keys) | (direct_keys & direct_views)
    exact_keys = config.exact_date_keys

    relevant_rows: list[SourceStatusRow] = []
    matched: list[tuple[SourceStatusRow, str]] = []  # (row, display_source)
    any_table_only = False

    for row in snapshot.rows:
        row_keys = [physical_table_key(*t) for t in row.tables if physical_table_key(*t) in all_keys]
        if not row_keys:
            continue
        relevant_rows.append(row)
        if not row.is_unhealthy:
            continue

        effective_ts = row.checked_at_utc or snapshot.table_modified_utc
        ref_date = (effective_ts or now_utc).date()
        row_matched = False
        row_table_only = False
        for mkey in row_keys:
            other_direct_views = direct_view_keys - {mkey}
            if mkey not in direct_keys or (other_direct_views and (mkey in ref_keys or mkey in direct_view_keys)):
                # Reached via a view (exclusively, alongside a base-table direct read, or alongside a second view that
                # could wrap `mkey` after dry-run expansion): fall back to table-level matching.
                row_matched = True
                row_table_only = True
                continue
            windows = table_windows.get(mkey)
            if not windows:
                row_matched = True
                row_table_only = True
                continue
            exact = mkey in exact_keys
            for q_start, q_end in windows:
                if exact:
                    if _window_overlaps_exact(row, q_start, q_end, ref_date=ref_date):
                        row_matched = True
                else:
                    if _window_overlaps_cross_date(row, q_end, ref_date=ref_date):
                        row_matched = True
        if row_matched:
            # If the row matched ONLY via base tables the caller may not query directly, keep the warning and dates
            # while masking the source label so hidden upstream table names do not leak through authorized views.
            all_hidden = bool(hidden_tables) and all(mkey in hidden_tables for mkey in row_keys)
            display_source = "unnamed_source" if all_hidden else row.source
            matched.append((row, display_source))
            if row_table_only:
                any_table_only = True

    # Evaluate staleness on the queried tables' rows (healthy or unhealthy) so a fresh unrelated row never masks a
    # stale check. When no monitoring row maps to the queried tables, warn only when NO row in the status table is
    # fresh (whole monitoring pipeline stale), and never quote an unrelated/restricted row's check timestamp.
    if relevant_rows:
        effective_times = [r.checked_at_utc or snapshot.table_modified_utc for r in relevant_rows]
        stale_times = [ts for ts in effective_times if is_check_timestamp_stale(ts, now_utc, config.max_age_s)]
        is_stale = snapshot.status == "stale" or bool(stale_times)
        valid_times = [ts for ts in effective_times if ts is not None]
        if is_stale:
            non_none_stale = [ts for ts in stale_times if ts is not None]
            reported_ts: datetime | None = min(non_none_stale) if non_none_stale else None
        else:
            reported_ts = min(valid_times) if valid_times else snapshot.checked_at_utc
        unmapped_stale = False
    else:
        has_any_fresh = any(
            not is_check_timestamp_stale(r.checked_at_utc or snapshot.table_modified_utc, now_utc, config.max_age_s)
            for r in snapshot.rows
        )
        is_stale = snapshot.status == "stale" or not has_any_fresh
        reported_ts = None
        unmapped_stale = is_stale
    checked_iso = reported_ts.isoformat() if reported_ts is not None else None

    if not matched and not is_stale:
        return None

    if is_stale:
        if unmapped_stale:
            stale_note = (
                "Source completeness warning: no fresh source completeness check is available; "
                "recent figures may reflect unrecorded feed delays."
            )
        elif reported_ts is not None and (reported_ts - now_utc).total_seconds() > FUTURE_CHECK_TOLERANCE_S:
            stale_note = (
                f"Source completeness warning: source completeness status has a future check timestamp "
                f"({checked_iso}); recent figures may reflect unrecorded feed delays."
            )
        elif checked_iso is not None:
            stale_note = (
                f"Source completeness warning: source completeness status was last checked at {checked_iso} "
                f"(older than {format_max_age(config.max_age_s)}); recent figures may reflect unrecorded feed delays."
            )
        else:
            stale_note = (
                "Source completeness warning: source completeness status has no recorded check timestamp; "
                "recent figures may reflect unrecorded feed delays."
            )
        if not matched:
            out: dict[str, Any] = {
                "status": "stale",
                "scope": "table_only",
                "summary": stale_note,
            }
            if checked_iso is not None:
                out["checked_at_utc"] = checked_iso
            return out
    else:
        stale_note = ""

    scope: Literal["date_range", "table_only"] = "table_only" if any_table_only else "date_range"
    shown = matched[:MAX_SOURCES_SHOWN]
    overflow = len(matched) - len(shown)

    parts = [_describe_source(row, display) for row, display in shown]
    if overflow > 0:
        parts.append(f"+{overflow} more incomplete {'source' if overflow == 1 else 'sources'}")
    sources_clause = "; ".join(parts)

    summary_parts: list[str] = []
    if stale_note:
        summary_parts.append(stale_note)
        summary_parts.append(f"Known incomplete sources: {sources_clause}.")
    else:
        summary_parts.append(f"Source completeness warning: {sources_clause}.")
    if scope == "table_only":
        summary_parts.append("The query date range could not be determined; verify whether its dates overlap.")
    summary_parts.append(
        "Totals may be too low and ratios may be off in either direction; "
        "name affected sources and dates, and compare only complete days or complete sources."
    )

    sources_payload: list[dict[str, Any]] = []
    for row, display in shown:
        item: dict[str, Any] = {
            "source": display,
            "complete_through": row.complete_through.isoformat() if row.complete_through is not None else None,
            "is_late": row.is_late,
        }
        if row.loaded_through is not None:
            item["loaded_through"] = row.loaded_through.isoformat()
        if row.missing_days is not None:
            item["missing_days"] = row.missing_days
        if row.missing_dates:
            item["missing_dates"] = [d.isoformat() for d in row.missing_dates[:MAX_MISSING_DATES_PER_SOURCE]]
            if len(row.missing_dates) > MAX_MISSING_DATES_PER_SOURCE:
                item["missing_dates_truncated"] = True
        sources_payload.append(item)

    result: dict[str, Any] = {
        "status": "stale" if is_stale else "incomplete",
        "scope": scope,
        "summary": " ".join(summary_parts),
        "sources": sources_payload,
    }
    if overflow > 0:
        result["sources_truncated"] = True
    if checked_iso is not None:
        result["checked_at_utc"] = checked_iso
    return result


def compact_source_status(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Minimal warning keeping only `status`, `scope`, and `summary` under 64 KiB cap pressure."""
    return {
        "status": payload["status"],
        "scope": payload["scope"],
        "summary": payload["summary"],
    }
