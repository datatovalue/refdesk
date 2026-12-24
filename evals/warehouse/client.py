"""`LocalBigQueryClient`: the parts of `google.cloud.bigquery.Client` Refdesk calls, on a hardened DuckDB warehouse.

Built once per world from `estate/warehouse.yaml`, the seed SQL, `history.yaml` and the Terraform views; the
DuckDB configuration is locked before the first query. SQL the warehouse cannot run faithfully is recorded as a
`HarnessFault` (through `fault_sink`, default the `faults` list, with the `current_call_id` of the call that ran it)
and then raised as `HarnessUnsupportedSQL`, whether that happens in `query()` or later in `result()`; it is never
written to a file.
"""
from __future__ import annotations

import contextlib
import contextvars
import datetime as dt
import decimal
import logging
import math
import re
import threading
import uuid
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb
from google.api_core import exceptions as gexc
from google.cloud import bigquery
from google.cloud.bigquery.table import Row
from sqlglot import exp

from evals.warehouse import estimate, seed, sink, transpile
from evals.warehouse.catalog import ESTATE_DIR, Catalog, Relation, load_catalog
from evals.warehouse.transpile import HarnessUnsupportedSQL, Prepared, Scan, Source, TableKey
from refdesk.telemetry import LOGGER_NAME

UTC = dt.timezone.utc
MiB = 2**20
MIN_BILLED_BYTES = 10 * MiB
MAX_MATERIALIZED_ROWS = 100_000
SINK_DECLARED_BYTES = 64 * MiB
VIEW_DDL_AGE = dt.timedelta(days=30)
META = ("memory", "_meta")
COLUMNS_SCHEMA = {
    "table_catalog": "STRING", "table_schema": "STRING", "table_name": "STRING", "column_name": "STRING",
    "ordinal_position": "INT64", "is_nullable": "STRING", "data_type": "STRING",
}
JOBS_SCHEMA = {
    "project_id": "STRING", "job_id": "STRING", "creation_time": "TIMESTAMP", "state": "STRING",
    "error_result": "STRUCT<reason STRING, message STRING>", "total_bytes_billed": "INT64", "query": "STRING",
}
_LEGACY = {"INT64": "INTEGER", "FLOAT64": "FLOAT", "BOOL": "BOOLEAN"}
_VOLATILE = {"rand", "generate_uuid", "session_user"}

# Set by the harness around each tool call; the sink and fault records join on it.
current_call_id: contextvars.ContextVar[str] = contextvars.ContextVar("evals_current_call_id", default="")


@dataclass(frozen=True)
class HarnessFault:
    code: str          # "harness_unsupported_sql" or "harness_unscoped_telemetry"
    sql: str
    detail: str
    call_id: str


# --- Types ---------------------------------------------------------------------------------------------------------

T = exp.DataType.Type
_SCALAR: dict[Any, str] = {}
for _names, _bq in (
    (("DATE",), "DATE"), (("TIMESTAMPTZ", "TIMESTAMPLTZ"), "TIMESTAMP"), (("TIMESTAMP", "DATETIME"), "DATETIME"),
    (("TIME",), "TIME"),
    (("BIGINT", "INT", "SMALLINT", "TINYINT", "MEDIUMINT", "HUGEINT", "INT128", "UBIGINT", "UINT", "USMALLINT",
      "UTINYINT", "UHUGEINT", "UINT128"), "INT64"),
    (("DOUBLE", "FLOAT"), "FLOAT64"), (("DECIMAL",), "NUMERIC"), (("BIGDECIMAL",), "BIGNUMERIC"), (("BOOLEAN",), "BOOL"),
    (("VARCHAR", "TEXT", "CHAR", "NCHAR", "NVARCHAR"), "STRING"), (("JSON",), "JSON"),
    (("BINARY", "VARBINARY", "BLOB"), "BYTES"), (("INTERVAL",), "INTERVAL"),
):
    for _name in _names:
        if hasattr(T, _name):
            _SCALAR[getattr(T, _name)] = _bq


def _known(dtype: exp.DataType | None) -> bool:
    if dtype is None:
        return False
    if dtype.this == T.ARRAY:
        return bool(dtype.expressions) and _known(dtype.expressions[0])
    if dtype.this == T.STRUCT:
        return all(isinstance(f, exp.ColumnDef) and _known(f.args.get("kind")) for f in dtype.expressions)
    return dtype.this in _SCALAR


def _duck_type(type_text: str) -> exp.DataType | None:
    try:
        return exp.DataType.build(type_text, dialect="duckdb")
    except Exception:  # noqa: BLE001 - an unparseable DuckDB type name only loses typing, never data
        return None


def bq_type_name(dtype: exp.DataType | None) -> str:
    if dtype is None:
        return "STRING"
    if dtype.this == T.ARRAY and dtype.expressions:
        return f"ARRAY<{bq_type_name(dtype.expressions[0])}>"
    if dtype.this == T.STRUCT:
        return "STRUCT<" + ", ".join(f"{f.name} {bq_type_name(f.args.get('kind'))}" for f in dtype.expressions) + ">"
    return _SCALAR.get(dtype.this, "STRING")


def _schema_field(name: str, dtype: exp.DataType | None) -> bigquery.SchemaField:
    if dtype is not None and dtype.this == T.ARRAY and dtype.expressions:
        inner = _schema_field(name, dtype.expressions[0])
        return bigquery.SchemaField(name, inner.field_type, mode="REPEATED", fields=inner.fields)
    if dtype is not None and dtype.this == T.STRUCT:
        return bigquery.SchemaField(name, "RECORD", fields=[_schema_field(f.name, f.args.get("kind")) for f in dtype.expressions])
    scalar = bq_type_name(dtype)
    return bigquery.SchemaField(name, _LEGACY.get(scalar, scalar))


def _nested(type_text: str) -> bool:
    return "[" in type_text or type_text.startswith(("STRUCT", "MAP", "UNION"))


def null_element_field(value: Any, path: str) -> str | None:
    """The field path of the first array in `value` holding a NULL element (BigQuery refuses to return one)."""
    if isinstance(value, (list, tuple)):
        for item in value:
            if item is None:
                return path
            found = null_element_field(item, path)
            if found:
                return found
    elif isinstance(value, dict):
        for key, item in value.items():
            found = null_element_field(item, f"{path}.{key}")
            if found:
                return found
    return None


def coerce(value: Any, dtype: exp.DataType | None) -> Any:
    """The Python value BigQuery's client returns for `dtype`; values that do not fit are left as DuckDB gave them."""
    if dtype is not None and dtype.this == T.ARRAY and value is None:
        return []  # BigQuery returns a NULL array as an empty one
    if value is None or dtype is None:
        return value
    if dtype.this == T.ARRAY:
        inner = dtype.expressions[0] if dtype.expressions else None
        return [coerce(v, inner) for v in value] if isinstance(value, list) else value
    if dtype.this == T.STRUCT:
        if not isinstance(value, dict):
            return value
        kinds = {f.name: f.args.get("kind") for f in dtype.expressions if isinstance(f, exp.ColumnDef)}
        return {k: coerce(v, kinds.get(k)) for k, v in value.items()}
    kind = _SCALAR.get(dtype.this)
    if kind == "DATE" and isinstance(value, dt.datetime) and value.time() == dt.time(0) and value.tzinfo is None:
        return value.date()
    if kind == "TIMESTAMP":
        if isinstance(value, dt.datetime):
            return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC)
        if isinstance(value, dt.date):
            return dt.datetime(value.year, value.month, value.day, tzinfo=UTC)
    if kind == "DATETIME" and isinstance(value, dt.datetime) and value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    if kind == "INT64" and isinstance(value, (float, decimal.Decimal)) and math.isfinite(value) and value == int(value):
        return int(value)
    if kind == "FLOAT64" and isinstance(value, (int, decimal.Decimal)) and not isinstance(value, bool):
        return float(value)
    if kind in ("NUMERIC", "BIGNUMERIC") and isinstance(value, float):
        # DuckDB computed this value in floating point (SQRT, say); BigQuery computes it exactly. A double cannot show
        # which way the exact value rounds, so it is a harness limit rather than a guess. (Division and AVG are
        # rewritten to stay exact; see `transpile.numeric_divisions`.)
        raise HarnessUnsupportedSQL(f"a {kind} result computed in floating point cannot be returned exactly: {value!r}")
    if kind in ("NUMERIC", "BIGNUMERIC") and isinstance(value, int) and not isinstance(value, bool):
        return decimal.Decimal(value)
    if kind == "BOOL" and isinstance(value, int) and not isinstance(value, bool):
        return bool(value)
    return value


# --- Jobs and results ----------------------------------------------------------------------------------------------

class LocalRowIterator:
    """Rows already materialised in Python, with BigQuery's `total_rows` and `schema`."""

    def __init__(self, schema: list[bigquery.SchemaField], rows: list[tuple], total_rows: int) -> None:
        self.schema = schema
        self.total_rows = total_rows
        self._rows = rows
        self._index = {f.name: i for i, f in enumerate(schema)}

    def __iter__(self) -> Iterator[Row]:
        return (Row(values, self._index) for values in self._rows)


@dataclass
class _Result:
    schema: list[bigquery.SchemaField]
    rows: list[tuple]
    total_rows: int


class LocalQueryJob:
    def __init__(
        self, *, job_id: str | None, query: str, statement_type: str, referenced_tables: list[bigquery.TableReference],
        bytes_processed: int, bytes_billed: int, cache_hit: bool, dry_run: bool,
        result: _Result | None = None, error: Exception | None = None,
        fault: Callable[[HarnessUnsupportedSQL], None] | None = None,
    ) -> None:
        self.job_id = job_id
        self.query = query
        self.statement_type = statement_type
        self.referenced_tables = referenced_tables
        self.total_bytes_processed = bytes_processed
        self.total_bytes_billed = bytes_billed
        self.cache_hit = cache_hit
        self.slot_millis = 0 if (dry_run or cache_hit or error) else 1 + bytes_processed // MiB
        self.dry_run = dry_run
        self.state = "DONE"
        self.error_result = getattr(error, "errors", [None])[0] if error else None
        self._result, self._error = result, error
        self._fault, self._fault_recorded, self._fault_lock = fault, False, threading.RLock()
        self._properties = {"statistics": {"query": {"referencedRoutines": [], "totalBytesProcessed": str(bytes_processed)}}}

    def done(self, *_: Any, **__: Any) -> bool:
        return True

    def cancel(self, *_: Any, **__: Any) -> bool:
        return False  # the job finished before `query()` returned

    def result(self, timeout: float | None = None, max_results: int | None = None, **_: Any) -> LocalRowIterator:
        if self._error is not None:
            raise self._error
        if self._result is None:
            return LocalRowIterator([], [], 0)
        rows, total = self._result.rows, self._result.total_rows
        wanted = total if max_results is None else max(0, min(int(max_results), total))
        if wanted > len(rows):
            exc = HarnessUnsupportedSQL(f"{wanted} of {total} result rows requested; the local warehouse keeps {len(rows)}")
            self._record_fault(exc)
            raise exc
        return LocalRowIterator(self._result.schema, rows[:wanted], total)

    def _record_fault(self, exc: HarnessUnsupportedSQL) -> None:
        # Once per job, however often its result is read. The lock is held until the sink returns, so no reader
        # raises before the fault is recorded.
        with self._fault_lock:
            if self._fault is None or self._fault_recorded:
                return
            self._fault_recorded = True
            self._fault(exc)


# --- Client --------------------------------------------------------------------------------------------------------

def _ident(name: str) -> exp.Identifier:
    return exp.to_identifier(name, quoted=True)


def _table(project: str, dataset: str, name: str) -> exp.Table:
    return exp.Table(this=_ident(name), db=_ident(dataset), catalog=_ident(project))


def _from(expr: exp.Expression) -> exp.Expression:
    return exp.Subquery(this=expr) if isinstance(expr, exp.Select) else expr


class LocalBigQueryClient:
    def __init__(
        self,
        *,
        now_utc: dt.datetime | None = None,
        estate_dir: Path = ESTATE_DIR,
        terraform_dir: Path = sink.TERRAFORM_DIR,
        fault_sink: Callable[[HarnessFault], None] | None = None,
        max_materialized_rows: int = MAX_MATERIALIZED_ROWS,
    ) -> None:
        now = now_utc or dt.datetime.now(UTC)
        if now.tzinfo is None:
            raise ValueError("now_utc must be timezone-aware")
        self.now_utc = now.astimezone(UTC)
        self.catalog: Catalog = load_catalog(estate_dir / "warehouse.yaml")
        self.project = self.catalog.billing_project
        self.location = self.catalog.location
        self.faults: list[HarnessFault] = []
        self._fault_sink = fault_sink or self.faults.append
        self.trial_id = "0"
        self.sink_scope_id = f"warehouse-{uuid.uuid4().hex}"
        self._max_rows = max_materialized_rows
        self._lock = threading.RLock()
        self._patches: frozenset[str] = frozenset()
        self._cache: dict[tuple[str, frozenset[str]], _Result] = {}
        self._job_seq = 0
        self._live_seq = 0
        self._handler: sink.SinkHandler | None = None
        self._logger_level: int | None = None
        self._con = seed.hardened_connection()
        seed.create_tables(self._con, self.catalog)
        seed.seed_tables(self._con, self.catalog, self.now_utc, estate_dir / "seed")
        self._create_meta()
        self._routes = sink.sink_routes(terraform_dir)
        self._sink_datasets = sorted(set(self._routes.values()))
        sink.create_raw_tables(self._con, self.project, self._sink_datasets)
        self._load_history(sink.load_history(self.now_utc, estate_dir / "history.yaml"))
        self._sink_sources: dict[TableKey, Source] = {
            (self.project, ds, sink.RAW_TABLE): self._sink_source((self.project, ds, sink.RAW_TABLE), dict(sink.RAW_BQ_TYPES), ())
            for ds in self._sink_datasets
        }
        self.views = sink.view_definitions(self.project, terraform_dir)
        for view in self.views:
            self._install_view(view)
        seed.lock(self._con)

    # -- setup --

    def _create_meta(self) -> None:
        con = self._con
        con.execute(f"CREATE SCHEMA {seed.quote(*META)}")
        con.execute(f"CREATE TABLE {seed.quote(*META, 'columns')} (" + ", ".join(
            f"{name} {'BIGINT' if t == 'INT64' else 'VARCHAR'}" for name, t in COLUMNS_SCHEMA.items()) + ")")
        con.execute(f"CREATE TABLE {seed.quote(*META, 'jobs')} (project_id VARCHAR, job_id VARCHAR, creation_time TIMESTAMPTZ, "
                    "state VARCHAR, error_result STRUCT(reason VARCHAR, message VARCHAR), total_bytes_billed BIGINT, query VARCHAR)")
        rows = [
            (rel.project, rel.dataset, rel.name, col.name, i, "YES", col.type)
            for rel in self.catalog.relations.values() for i, col in enumerate(rel.columns, start=1)
        ]
        con.executemany(f"INSERT INTO {seed.quote(*META, 'columns')} VALUES (?, ?, ?, ?, ?, ?, ?)", rows)

    def _record_job(self, job_id: str, created: dt.datetime, sql: str, billed: int, error: dict | None) -> None:
        with self._lock:
            self._con.execute(
                f"INSERT INTO {seed.quote(*META, 'jobs')} VALUES (?, ?, ?, 'DONE', ?, ?, ?)",
                [self.project, job_id, created, error, billed, sql],
            )

    def _load_history(self, history: sink.History) -> None:
        for job in history.jobs:
            error = {"reason": job.error_reason, "message": job.error_reason} if job.error_reason else None
            self._record_job(job.job_id, job.creation_time, job.query, job.total_bytes_billed, error)
        for n, (timestamp, payload) in enumerate(history.events):
            dataset = self._routes.get(str(payload.get("event")))
            if dataset is None:
                raise ValueError(f"history.yaml event {payload.get('event')!r} is not routed by any log sink")
            sink.insert_event(self._con, self.project, dataset, timestamp=timestamp, insert_id=f"seed-{n:05d}", payload=payload)

    def _sink_source(self, key: TableKey, columns: dict[str, str], referenced: tuple[TableKey, ...]) -> Source:
        scan = Scan(base=key, declared_bytes=SINK_DECLARED_BYTES, widths={c.lower(): 16 for c in columns},
                    visible=frozenset(c.lower() for c in columns))
        return Source(key=key, replacement=_table(*key), columns=columns, referenced=referenced or (key,), scan=scan,
                      cacheable=False)

    def _install_view(self, view: sink.ViewDef) -> None:
        prepared = transpile.prepare(
            view.sql, parameters=None, now_utc=self.now_utc, sources=self._sink_sources, job_project=self.project,
            default_dataset=None, location=self.location,
        )
        key = (self.project, view.dataset, view.table_id)
        # A view dataset no sink writes (mcp_questions_read) has no raw table to create its schema.
        self._con.execute(f"CREATE SCHEMA IF NOT EXISTS {seed.quote(self.project, view.dataset)}")
        self._con.execute(f"CREATE VIEW {seed.quote(*key)} AS {prepared.duck_sql}")
        described = self._con.execute(f"DESCRIBE {seed.quote(*key)}").fetchall()
        annotated = prepared.output_types or ()
        columns = {}
        for i, row in enumerate(described):
            dtype = annotated[i] if i < len(annotated) and _known(annotated[i]) else _duck_type(str(row[1]))
            columns[row[0]] = bq_type_name(dtype)
        referenced = tuple(dict.fromkeys(t for s in prepared.sources for t in s.referenced))
        self._sink_sources[key] = self._sink_source(key, columns, referenced)

    # -- sources --

    def _cutoff(self, rel: Relation) -> dt.date | None:
        days = [self.catalog.patches[p].cutoff_days_ago for p in self._patches if self.catalog.patches[p].table == rel.fq]
        return self.now_utc.date() - dt.timedelta(days=min(days)) if days else None

    def _physical(self, rel: Relation) -> exp.Expression:
        table = _table(rel.project, rel.dataset, rel.name)
        cutoff = self._cutoff(rel)
        if cutoff is None:
            return table
        return exp.select("*").from_(table).where(
            exp.LTE(this=exp.column(rel.partition_column, quoted=True), expression=exp.cast(exp.Literal.string(cutoff.isoformat()), "DATE"))
        )

    def _sources(self) -> dict[TableKey, Source]:
        sources: dict[TableKey, Source] = dict(self._sink_sources)
        for rel in self.catalog.relations.values():
            base = self.catalog.base(rel)
            key = (rel.project, rel.dataset, rel.name)
            physical = self._physical(base)
            if rel.kind == "view":
                replacement = exp.select(*(exp.column(c.name, quoted=True) for c in rel.columns)).from_(_from(physical))
            else:
                replacement = physical
            scan = Scan(
                base=(base.project, base.dataset, base.name), declared_bytes=base.declared_bytes,
                widths={c.name.lower(): c.width for c in base.columns}, visible=frozenset(c.name.lower() for c in rel.columns),
                partition_column=base.partition_column, partition_days=base.partition_days,
            )
            sources[key] = Source(key=key, replacement=replacement, columns={c.name: c.type for c in rel.columns},
                                  referenced=((base.project, base.dataset, base.name),), scan=scan)
        region = f"region-{self.location.lower()}"
        for project in sorted({self.project, self.catalog.data_project}):
            meta_scan = Scan(base=(project, region, "INFORMATION_SCHEMA"), declared_bytes=estimate.METADATA_BYTES,
                             widths={}, visible=frozenset())
            columns = exp.select("*").from_(_table(*META, "columns")).where(
                exp.EQ(this=exp.column("table_catalog"), expression=exp.Literal.string(project)))
            jobs = exp.select("*").from_(_table(*META, "jobs")).where(
                exp.EQ(this=exp.column("project_id"), expression=exp.Literal.string(project)))
            for name, replacement, schema, cacheable in (
                ("INFORMATION_SCHEMA.COLUMNS", columns, COLUMNS_SCHEMA, True),
                ("INFORMATION_SCHEMA.JOBS_BY_PROJECT", jobs, JOBS_SCHEMA, False),
                ("INFORMATION_SCHEMA.JOBS", jobs, JOBS_SCHEMA, False),
            ):
                key = (project, region, name)
                sources[key] = Source(key=key, replacement=replacement, columns=schema, referenced=(key,),
                                      scan=meta_scan, cacheable=cacheable)
        return sources

    # -- BigQuery client surface --

    def get_table(self, table: Any, retry: Any = None, timeout: float | None = None) -> bigquery.Table:
        name = table if isinstance(table, str) else f"{table.project}.{table.dataset_id}.{table.table_id}"
        parts = name.replace(":", ".").split(".")
        if len(parts) == 2:
            parts = [self.project, *parts]
        rel = self.catalog.relations.get(".".join(parts)) if len(parts) == 3 else None
        if rel is None:
            raise transpile.not_found(f"Not found: Table {name}")
        base = self.catalog.base(rel)
        patched = [self.catalog.patches[p] for p in self._patches if self.catalog.patches[p].table == rel.fq]
        resource: dict[str, Any] = {
            "tableReference": {"projectId": rel.project, "datasetId": rel.dataset, "tableId": rel.name},
            "type": "VIEW" if rel.kind == "view" else "TABLE",
            "description": rel.description,
            "location": self.location,
            "schema": {"fields": [_schema_field(c.name, transpile._bq_type(c.type)).to_api_repr()
                                  | {"description": c.description} for c in rel.columns]},
        }
        if rel.kind == "view":
            resource["lastModifiedTime"] = str(int((self.now_utc - VIEW_DDL_AGE).timestamp() * 1000))
        else:
            offset = max((p.refresh_offset for p in patched), default=rel.refresh_offset or dt.timedelta(0))
            resource["lastModifiedTime"] = str(int((self.now_utc - offset).timestamp() * 1000))
            with self._lock:
                count = self._con.execute(f"SELECT COUNT(*) FROM {_from(self._physical(base)).sql('duckdb')}").fetchone()[0]
            resource["numRows"] = str(count)
            if rel.partition_column:
                resource["timePartitioning"] = {"type": "DAY", "field": rel.partition_column}
                resource["requirePartitionFilter"] = rel.require_partition_filter
            if rel.clustering:
                resource["clustering"] = {"fields": list(rel.clustering)}
        return bigquery.Table.from_api_repr(resource)

    def query(self, query: str, job_config: bigquery.QueryJobConfig | None = None, timeout: float | None = None,
              **_: Any) -> LocalQueryJob:
        cfg = job_config or bigquery.QueryJobConfig()
        dry_run = bool(cfg.dry_run)
        try:
            if cfg.use_legacy_sql:
                raise HarnessUnsupportedSQL("legacy SQL is not supported")
            ds = cfg.default_dataset
            prepared = transpile.prepare(
                query, parameters=list(cfg.query_parameters or ()), now_utc=self.now_utc, sources=self._sources(),
                job_project=self.project, default_dataset=(ds.project, ds.dataset_id) if ds else None,
                location=self.location,
            )
            if prepared.duck_sql is None and not dry_run:
                raise HarnessUnsupportedSQL(f"{prepared.statement_type} statements are never executed locally")
        except HarnessUnsupportedSQL as exc:
            self._fault(query, exc)
            raise
        except (gexc.BadRequest, gexc.NotFound) as exc:
            if dry_run:
                raise
            return self._failed_job(query, exc)
        if prepared.duck_sql is None:  # a dry run of a non-query statement only reports its type
            return LocalQueryJob(job_id=None, query=query, statement_type=prepared.statement_type, referenced_tables=[],
                                 bytes_processed=0, bytes_billed=0, cache_hit=False, dry_run=True)
        referenced = [
            bigquery.TableReference(bigquery.DatasetReference(p, d), t)
            for p, d, t in dict.fromkeys(t for s in prepared.sources for t in s.referenced)
        ]
        try:
            processed = estimate.estimate_bytes(prepared.tree, prepared.sources, now_utc=self.now_utc)
        except HarnessUnsupportedSQL as exc:
            self._fault(query, exc)
            raise
        if dry_run:
            self._run(prepared, query, plan_only=True)
            return LocalQueryJob(job_id=None, query=query, statement_type="SELECT", referenced_tables=referenced,
                                 bytes_processed=processed, bytes_billed=0, cache_hit=False, dry_run=True)
        key = (prepared.duck_sql, self._patches)
        cacheable = cfg.use_query_cache is not False and self._cacheable(prepared)
        with self._lock:
            cached = self._cache.get(key) if cacheable else None
        billed = 0 if cached else max(MIN_BILLED_BYTES, math.ceil(processed / MiB) * MiB)
        limit = cfg.maximum_bytes_billed
        if cached is None and limit is not None and billed > int(limit):
            return self._failed_job(query, transpile.bad_request(
                f"Query exceeded limit for bytes billed: {int(limit)}. {billed} or higher required.",
                reason="bytesBilledLimitExceeded"))
        try:
            result = cached or self._run(prepared, query)
        except (gexc.BadRequest, gexc.NotFound) as exc:
            return self._failed_job(query, exc)
        if cacheable and cached is None:
            with self._lock:
                self._cache[key] = result
        job_id = self._next_job_id()
        self._record_job(job_id, self.now_utc, query, billed, None)
        call_id = current_call_id.get()  # `result()` may be read in another context; the fault is this call's
        return LocalQueryJob(job_id=job_id, query=query, statement_type="SELECT", referenced_tables=referenced,
                             bytes_processed=processed, bytes_billed=billed, cache_hit=cached is not None,
                             dry_run=False, result=result, fault=lambda exc: self._fault(query, exc, call_id=call_id))

    # -- execution --

    def _cacheable(self, prepared: Prepared) -> bool:
        if not all(s.cacheable for s in prepared.sources):
            return False
        for node in prepared.tree.find_all(exp.Func):
            name = node.name if isinstance(node, exp.Anonymous) else node.sql_name()
            if isinstance(node, exp.Rand) or name.lower() in _VOLATILE:
                return False
        return True

    def _next_job_id(self) -> str:
        with self._lock:
            self._job_seq += 1
            return f"evaljob_{self._job_seq:06d}"

    def _failed_job(self, query: str, error: Exception) -> LocalQueryJob:
        job_id = self._next_job_id()
        detail = (getattr(error, "errors", None) or [{}])[0]
        self._record_job(job_id, self.now_utc, query, 0, {"reason": detail.get("reason", "invalidQuery"),
                                                          "message": detail.get("message", str(error))})
        return LocalQueryJob(job_id=job_id, query=query, statement_type="SELECT", referenced_tables=[], bytes_processed=0,
                             bytes_billed=0, cache_hit=False, dry_run=False, error=error)

    def _fault(self, sql: str, exc: BaseException, *, call_id: str | None = None) -> None:
        self._fault_sink(HarnessFault(code="harness_unsupported_sql", sql=sql, detail=str(exc)[:2000],
                                      call_id=current_call_id.get() if call_id is None else call_id))

    def _map_error(self, exc: duckdb.Error, prepared: Prepared) -> Exception:
        message = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        if isinstance(exc, duckdb.BinderException) and re.search(r'Referenced column "[^"]+" not found', str(exc)):
            name = transpile.unresolved_column(prepared.tree, prepared.sources)
            if name:
                return transpile.bad_request(f"Unrecognized name: {name} at [1:1]")
        if isinstance(exc, duckdb.OutOfRangeException) and "HUGEINT" in message:
            # GoogleSQL has no HUGEINT: only the harness's own wide accumulators (the NUMERIC AVG sum) use one.
            return HarnessUnsupportedSQL(f"DuckDB {type(exc).__name__}: {message}"[:2000])
        if isinstance(exc, (duckdb.ConversionException, duckdb.OutOfRangeException)):
            return transpile.bad_request(message)
        if isinstance(exc, duckdb.InvalidInputException) and "numeric overflow" in message.lower():
            return transpile.bad_request("numeric overflow")
        if isinstance(exc, duckdb.InvalidInputException) and "division by zero" in message.lower():
            found = re.search(r"division by zero: .+", message)
            return transpile.bad_request(found.group(0) if found else "division by zero")
        if isinstance(exc, duckdb.OutOfMemoryException):
            return transpile.bad_request(f"Resources exceeded during query execution: {message}", reason="resourcesExceeded")
        return HarnessUnsupportedSQL(f"DuckDB {type(exc).__name__}: {message}"[:2000])

    def _run(self, prepared: Prepared, query: str, *, plan_only: bool = False) -> _Result:
        """Execute (or only bind and plan) under the lock, materialising every kept row into Python before release.

        Every row is read and checked against BigQuery's result rules; only the first `max_materialized_rows` are
        kept, so `total_rows` is exact and the retention cap never hides an invalid row.
        """
        assert prepared.duck_sql is not None
        invalid: str | None = None
        try:
            with self._lock:
                if plan_only:
                    self._con.execute(f"EXPLAIN {prepared.duck_sql}").fetchall()
                    return _Result([], [], 0)
                cursor = self._con.execute(prepared.duck_sql)
                description = cursor.description or []
                nested = [(i, d[0]) for i, d in enumerate(description) if _nested(str(d[1]))]
                rows: list[tuple] = []
                total = 0
                while invalid is None:
                    chunk = cursor.fetchmany(2048)
                    if not chunk:
                        break
                    total += len(chunk)
                    invalid = next((found for row in chunk for i, name in nested
                                    if (found := null_element_field(row[i], name))), None)
                    if len(rows) < self._max_rows:
                        rows.extend(chunk[: self._max_rows - len(rows)])
        except duckdb.Error as exc:
            mapped = self._map_error(exc, prepared)
            if isinstance(mapped, HarnessUnsupportedSQL):
                self._fault(query, mapped)
            raise mapped from exc
        if invalid is not None:  # BigQuery fails the whole job
            raise transpile.bad_request(f"Array cannot have a null element; error in writing field {invalid}")
        names = [d[0] for d in description]
        seen: set[str] = set()
        dupes = sorted({n for n in names if n.lower() in seen or seen.add(n.lower())})
        if dupes:
            raise transpile.bad_request(f"Duplicate column names in the result are not supported. Found duplicate(s): {', '.join(dupes)}")
        annotated = prepared.output_types if prepared.output_types and len(prepared.output_types) == len(names) else None
        types = [
            annotated[i] if annotated and _known(annotated[i]) else _duck_type(str(d[1]))
            for i, d in enumerate(description)
        ]
        schema = [_schema_field(n, t) for n, t in zip(names, types)]
        try:
            typed = [tuple(coerce(v, t) for v, t in zip(row, types)) for row in rows]
        except HarnessUnsupportedSQL as exc:
            self._fault(query, exc)
            raise
        return _Result(schema=schema, rows=typed, total_rows=total)

    # -- per-trial state --

    def set_world_patches(self, names: Sequence[str]) -> None:
        unknown = sorted(set(names) - set(self.catalog.patches))
        if unknown:
            raise ValueError(f"Unknown world patches {unknown}; known: {sorted(self.catalog.patches)}")
        with self._lock:
            self._patches = frozenset(names)

    @property
    def world_patches(self) -> frozenset[str]:
        return self._patches

    def clear_query_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    def clear_live_jobs(self) -> None:
        """Forget jobs run since startup; seeded history jobs stay."""
        with self._lock:
            self._con.execute(f"DELETE FROM {seed.quote(*META, 'jobs')} WHERE job_id LIKE 'evaljob\\_%' ESCAPE '\\'")
            self._job_seq = 0

    def clear_live_sink_rows(self) -> None:
        """Delete live telemetry and feedback rows; the seeded `seed-` history stays."""
        with self._lock:
            for ds in self._sink_datasets:
                self._con.execute(f"DELETE FROM {seed.quote(self.project, ds, sink.RAW_TABLE)} WHERE insertId NOT LIKE 'seed-%'")
            self._live_seq = 0

    def settings(self) -> dict[str, str]:
        with self._lock:
            return seed.settings(self._con)

    # -- telemetry sink --

    def _live_insert(self) -> tuple[dt.datetime, str]:
        """Timestamp and insertId of the next live sink row: just before `now`, in emit order (caller holds the lock)."""
        self._live_seq += 1
        return self.now_utc - dt.timedelta(seconds=1) + dt.timedelta(microseconds=self._live_seq), f"live-{self.trial_id}-{self._live_seq:06d}"

    @contextlib.contextmanager
    def sink_scope(self) -> Iterator[None]:
        """`refdesk` log records emitted in this block go to this warehouse's sink tables only, even while other
        warehouses in the process listen too. asyncio tasks and `to_thread` calls started inside it inherit the scope;
        a plain `threading.Thread` does not."""
        token = sink.current_sink_scope.set(self.sink_scope_id)
        try:
            yield
        finally:
            sink.current_sink_scope.reset(token)

    def _unscoped_record(self, payload: dict[str, Any]) -> None:
        self._fault_sink(HarnessFault(
            code="harness_unscoped_telemetry", sql="",
            detail=f"{payload.get('event')!r} event logged outside sink_scope() while several warehouses listen; "
                   "recorded in none of them",
            call_id=current_call_id.get(),
        ))

    def attach_logging(self) -> sink.SinkHandler:
        """Route `refdesk` log records into the sink tables until `detach_logging`."""
        if self._handler is not None:
            return self._handler
        self._handler = sink.SinkHandler(
            self._con, self._lock, billing_project=self.project, routes=self._routes, next_row=self._live_insert,
            call_id=current_call_id.get, scope=self.sink_scope_id, on_unscoped=self._unscoped_record,
        )
        logger = logging.getLogger(LOGGER_NAME)
        if logger.getEffectiveLevel() > logging.INFO:
            self._logger_level = logger.level
            logger.setLevel(logging.INFO)
        logger.addHandler(self._handler)
        return self._handler

    def detach_logging(self) -> None:
        if self._handler is not None:
            logger = logging.getLogger(LOGGER_NAME)
            logger.removeHandler(self._handler)
            if self._logger_level is not None:
                logger.setLevel(self._logger_level)
                self._logger_level = None
            self._handler = None

    def close(self) -> None:
        self.detach_logging()
        with self._lock:
            self._con.close()
