"""The telemetry and demand loop in memory: log sinks, the real Terraform views, and the seeded history.

`terraform/views.tf` and `terraform/logging.tf` are the only source of the view SQL and the sink routing; nothing
here restates them. Parsing fails loudly on anything it cannot account for, so a Terraform change that the local
warehouse cannot follow breaks the eval tests instead of silently diverging.
"""
from __future__ import annotations

import contextlib
import contextvars
import datetime as dt
import json
import logging
import re
import sys
import threading
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb
import yaml
from sqlglot import exp

from evals.warehouse.catalog import ESTATE_DIR
from evals.warehouse.seed import quote
from evals.warehouse.transpile import is_cte_reference, parse_bigquery
from refdesk.query_guard import pin_current_date, sql_fingerprint
from refdesk.telemetry import LOGGER_NAME, JsonLineFormatter

TERRAFORM_DIR = Path(__file__).resolve().parents[2] / "terraform"
RAW_TABLE = "run_googleapis_com_stdout"
RAW_COLUMNS = (("timestamp", "TIMESTAMPTZ"), ("insertId", "VARCHAR"), ("receiveTimestamp", "TIMESTAMPTZ"),
               ("jsonPayload", "JSON"), ("eval_call_id", "VARCHAR"))
RAW_BQ_TYPES = {"timestamp": "TIMESTAMP", "insertId": "STRING", "receiveTimestamp": "TIMESTAMP", "jsonPayload": "JSON"}
_VAR_BILLING = "${var.billing_project_id}"
_HEREDOC = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*<<(-?)([A-Za-z_]+)\s*$")
_VIEW_BLOCK = re.compile(r"^\s*(view|materialized_view)\s*\{", flags=re.M)
_DYNAMIC_VIEW_BLOCK = re.compile(r'^\s*dynamic\s+"(view|materialized_view)"\s*\{', flags=re.M)

# The warehouse whose sink tables a `refdesk` log record belongs to (`LocalBigQueryClient.sink_scope()`). Every
# client in a process listens on the one `refdesk` logger, so without a scope a record would land in all of them.
current_sink_scope: contextvars.ContextVar[str | None] = contextvars.ContextVar("evals_current_sink_scope", default=None)

# The locals holding view SQL: the telemetry and feedback views, and the questions views (enable_questions).
VIEW_LOCALS = ("ri_views_sql", "question_views_sql")
_LOCAL_REF = re.compile(
    r"local\.(ri_views_sql|question_views_sql)(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*\"([^\"]+)\"\s*\])?"
)


class TerraformParseError(ValueError):
    """terraform/*.tf holds something the eval warehouse cannot reproduce exactly."""


@dataclass(frozen=True)
class ViewDef:
    key: str          # key in locals.ri_views_sql or locals.question_views_sql
    dataset: str      # BigQuery dataset of the consuming google_bigquery_table
    table_id: str
    sql: str          # BigQuery SQL with ${var.billing_project_id} substituted


# --- Terraform -----------------------------------------------------------------------------------------------------

def parse_ri_views_sql(text: str) -> dict[str, str]:
    """`locals { ri_views_sql = { name = <<-SQL ... SQL } }` heredocs, indentation stripped as Terraform does."""
    return parse_views_local(text, "ri_views_sql")


def parse_views_local(text: str, local: str) -> dict[str, str]:
    """`locals { <local> = { name = <<-SQL ... SQL } }` heredocs, indentation stripped as Terraform does."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if re.match(rf"^\s*{local}\s*=\s*\{{\s*$", line)]
    if len(starts) != 1:
        raise TerraformParseError(f"expected one `{local} = {{` block, found {len(starts)}")
    views: dict[str, str] = {}
    i = starts[0] + 1
    while True:
        if i >= len(lines):
            raise TerraformParseError(f"unterminated `{local}` block")
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            i += 1
            continue
        if stripped == "}":
            break
        match = _HEREDOC.match(line)
        if not match:
            raise TerraformParseError(f"`{local}` entry is not a heredoc: {stripped[:80]!r}")
        key, indented, marker = match.groups()
        if key in views:
            raise TerraformParseError(f"duplicate `{local}` key {key!r}")
        body: list[str] = []
        i += 1
        while i < len(lines) and lines[i].strip() != marker:
            body.append(lines[i])
            i += 1
        if i >= len(lines):
            raise TerraformParseError(f"unterminated heredoc for {key!r}")
        if indented:
            indent = min((len(b) - len(b.lstrip()) for b in body if b.strip()), default=0)
            body = [b[indent:] for b in body]
        views[key] = "\n".join(body).strip() + "\n"
        i += 1
    if not views:
        raise TerraformParseError(f"`{local}` is empty")
    return views


def _blocks(text: str, resource_type: str) -> Iterable[tuple[str, str]]:
    for match in re.finditer(rf'resource\s+"{resource_type}"\s+"([A-Za-z0-9_-]+)"\s*\{{', text):
        depth, j = 1, match.end()
        while depth and j < len(text):
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            j += 1
        body = text[match.end():j - 1]
        if "<<" in body:
            raise TerraformParseError(f"heredoc inside resource {match.group(1)!r} is not supported")
        yield match.group(1), body


def _attr(body: str, name: str) -> str | None:
    values = re.findall(rf"^\s*{name}\s*=\s*(.+?)\s*$", body, flags=re.M)
    if len(values) > 1:
        raise TerraformParseError(f"attribute {name!r} set {len(values)} times")
    return values[0] if values else None


def _datasets(texts: Iterable[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for text in texts:
        for name, body in _blocks(text, "google_bigquery_dataset"):
            value = _attr(body, "dataset_id") or ""
            literal = re.fullmatch(r'"([A-Za-z0-9_]+)"', value)
            if not literal:
                raise TerraformParseError(f"dataset resource {name!r} has a non-literal dataset_id {value!r}")
            out[name] = literal.group(1)
    return out


def _dataset_ref(value: str | None, datasets: dict[str, str], where: str) -> str:
    # `[0]`: a dataset behind `count` (the questions datasets, created only with enable_questions).
    ref = re.fullmatch(r"google_bigquery_dataset\.([A-Za-z0-9_-]+)(?:\[0\])?\.dataset_id", value or "")
    literal = re.fullmatch(r'"([A-Za-z0-9_]+)"', value or "")
    if ref and ref.group(1) in datasets:
        return datasets[ref.group(1)]
    if literal:
        return literal.group(1)
    raise TerraformParseError(f"{where}: cannot resolve dataset_id {value!r}")


def view_definitions(billing_project: str, terraform_dir: Path = TERRAFORM_DIR) -> list[ViewDef]:
    """Every `ri_views_sql` and `question_views_sql` entry with the one `google_bigquery_table` that installs it, in
    dependency order. Views behind `count` are all installed: the eval warehouse is a deployment with every stage on."""
    texts = {p.name: p.read_text(encoding="utf-8") for p in sorted(terraform_dir.glob("*.tf"))}
    sql_by_key: dict[str, str] = {}
    keys_by_local: dict[str, list[str]] = {}
    for local in VIEW_LOCALS:
        views_files = [name for name, text in texts.items() if re.search(rf"^\s*{local}\s*=", text, flags=re.M)]
        if local == "ri_views_sql" and len(views_files) != 1:
            raise TerraformParseError(f"expected `ri_views_sql` in one file, found {views_files}")
        if len(views_files) > 1:
            raise TerraformParseError(f"expected `{local}` in at most one file, found {views_files}")
        if not views_files:
            continue
        parsed = parse_views_local(texts[views_files[0]], local)
        clash = sorted(set(parsed) & set(sql_by_key))
        if clash:
            raise TerraformParseError(f"view definitions in two locals: {clash}")
        sql_by_key.update(parsed)
        keys_by_local[local] = list(parsed)
    datasets = _datasets(texts.values())
    consumers: dict[str, list[tuple[str, str]]] = {}   # key -> [(dataset, table_id)]
    accounted = 0
    for fname, text in texts.items():
        for name, body in _blocks(text, "google_bigquery_table"):
            refs = list(_LOCAL_REF.finditer(body))
            where = f"{fname}: google_bigquery_table.{name}"
            dynamic = _DYNAMIC_VIEW_BLOCK.search(body)
            if dynamic:  # its for_each decides how many views it deploys, which a static parse cannot enumerate
                raise TerraformParseError(f"{where}: dynamic {dynamic.group(1)!r} block cannot be enumerated")
            if not refs:
                if _VIEW_BLOCK.search(body):  # a deployed view the eval warehouse would silently lack
                    raise TerraformParseError(f"{where}: view query does not come from local.ri_views_sql or local.question_views_sql")
                continue
            dataset = _dataset_ref(_attr(body, "dataset_id"), datasets, where)
            for_each = _attr(body, "for_each")
            query = _attr(body, "query")
            each_local = re.fullmatch(r"local\.([A-Za-z_]+)", for_each or "")
            if each_local and each_local.group(1) in keys_by_local:
                if _attr(body, "table_id") != "each.key" or query != "each.value":
                    raise TerraformParseError(f"{where}: for_each over {each_local.group(1)} must use table_id = each.key, query = each.value")
                for key in keys_by_local[each_local.group(1)]:
                    consumers.setdefault(key, []).append((dataset, key))
                accounted += 1
                refs = refs[1:]
            match = _LOCAL_REF.fullmatch(query or "")
            if refs and match and (match.group(2) or match.group(3)):
                key = match.group(2) or match.group(3)
                if key not in sql_by_key:
                    raise TerraformParseError(f"{where}: references missing view definition {key!r}")
                table_id = re.fullmatch(r'"([A-Za-z0-9_]+)"', _attr(body, "table_id") or "")
                if not table_id:
                    raise TerraformParseError(f"{where}: table_id must be a string literal")
                consumers.setdefault(key, []).append((dataset, table_id.group(1)))
                accounted += 1
                refs = refs[1:]
            if refs:
                raise TerraformParseError(f"{where}: unaccounted reference to a view SQL local")
    for text in texts.values():  # an `output` exporting the whole map installs nothing
        accounted += len(re.findall(
            r'output\s+"[A-Za-z0-9_-]+"\s*\{\s*value\s*=\s*local\.(?:ri_views_sql|question_views_sql)\s*\n', text))
    total_refs = sum(len(_LOCAL_REF.findall(text)) for text in texts.values())
    if total_refs != accounted:
        raise TerraformParseError(f"{total_refs - accounted} reference(s) to a view SQL local outside a view resource")
    unconsumed = sorted(set(sql_by_key) - set(consumers))
    if unconsumed:
        raise TerraformParseError(f"view definitions no google_bigquery_table installs: {unconsumed}")
    duplicated = sorted(k for k, v in consumers.items() if len(v) != 1)
    if duplicated:
        raise TerraformParseError(f"view definitions installed more than once: {duplicated}")
    targets = [t for v in consumers.values() for t in v]
    if len(set(targets)) != len(targets):
        raise TerraformParseError("two view resources share one dataset.table_id")
    defs: dict[str, ViewDef] = {}
    for key, sql in sql_by_key.items():
        body = sql.replace(_VAR_BILLING, billing_project)
        leftover = re.search(r"[$%]\{[^}]*\}?", body)
        if leftover:
            raise TerraformParseError(f"view {key!r} keeps an unresolved Terraform template {leftover.group(0)!r}")
        dataset, table_id = consumers[key][0]
        defs[key] = ViewDef(key=key, dataset=dataset, table_id=table_id, sql=body)
    return _dependency_order(list(defs.values()), billing_project)


def _references(view: ViewDef, billing_project: str) -> set[tuple[str, str, str]]:
    """(project, dataset, table) of every table the view's SQL reads; `dataset.table` resolves to the billing project."""
    try:
        tree = parse_bigquery(view.sql)
    except Exception as exc:  # noqa: BLE001 - any parse failure means the view cannot be installed faithfully
        raise TerraformParseError(f"view {view.key!r} does not parse as GoogleSQL: {exc}"[:300]) from exc
    refs = set()
    for node in tree.find_all(exp.Table):
        if is_cte_reference(node) or not node.db:
            continue
        refs.add((node.catalog or billing_project, node.db, node.name))
    return refs


def _dependency_order(views: list[ViewDef], billing_project: str) -> list[ViewDef]:
    keys = {(billing_project, v.dataset, v.table_id): v.key for v in views}
    deps = {
        v.key: {keys[ref] for ref in _references(v, billing_project) if ref in keys and keys[ref] != v.key}
        for v in views
    }
    ordered: list[ViewDef] = []
    done: set[str] = set()
    pending = {v.key: v for v in views}
    while pending:
        ready = sorted(k for k in pending if deps[k] <= done)
        if not ready:
            raise TerraformParseError(f"view dependency cycle among {sorted(pending)}")
        for key in ready:
            ordered.append(pending.pop(key))
            done.add(key)
    return ordered


def sink_routes(terraform_dir: Path = TERRAFORM_DIR) -> dict[str, str]:
    """{event name: dataset} from the `google_logging_project_sink` filters in terraform/*.tf."""
    texts = [p.read_text(encoding="utf-8") for p in sorted(terraform_dir.glob("*.tf"))]
    datasets = _datasets(texts)
    routes: dict[str, str] = {}
    for text in texts:
        for name, body in _blocks(text, "google_logging_project_sink"):
            dest = re.search(r"/datasets/\$\{google_bigquery_dataset\.([A-Za-z0-9_-]+)(?:\[0\])?\.dataset_id\}", body)
            if not dest or dest.group(1) not in datasets:
                raise TerraformParseError(f"log sink {name!r}: cannot resolve its destination dataset")
            if 'jsonPayload.logger=\\"refdesk\\"' not in body:
                raise TerraformParseError(f"log sink {name!r} does not filter on the refdesk logger")
            event_filter = re.search(r'jsonPayload\.event=(\((?:[^()])*\)|\\"[a-z_]+\\")', body)
            if not event_filter:
                raise TerraformParseError(f"log sink {name!r}: cannot read its event filter")
            for event in re.findall(r'\\"([a-z_]+)\\"', event_filter.group(1)):
                if event in routes:
                    raise TerraformParseError(f"event {event!r} is routed to two sinks")
                routes[event] = datasets[dest.group(1)]
    if not routes:
        raise TerraformParseError("no log sinks found")
    return routes


# --- Raw tables, live events and history ---------------------------------------------------------------------------

def create_raw_tables(con: duckdb.DuckDBPyConnection, billing_project: str, datasets: Iterable[str]) -> None:
    columns = ", ".join(f"{quote(n)} {t}" for n, t in RAW_COLUMNS)
    con.execute(f"ATTACH IF NOT EXISTS ':memory:' AS {quote(billing_project)}")
    for dataset in sorted(set(datasets)):
        con.execute(f"CREATE SCHEMA IF NOT EXISTS {quote(billing_project, dataset)}")
        con.execute(f"CREATE TABLE {quote(billing_project, dataset, RAW_TABLE)} ({columns})")


def insert_event(
    con: duckdb.DuckDBPyConnection, billing_project: str, dataset: str, *,
    timestamp: dt.datetime, insert_id: str, payload: dict[str, Any], call_id: str = "",
) -> None:
    con.execute(
        f"INSERT INTO {quote(billing_project, dataset, RAW_TABLE)} VALUES (?, ?, ?, ?, ?)",
        [timestamp, insert_id, timestamp, json.dumps(payload, default=str), call_id],
    )


class SinkHandler(logging.Handler):
    """Routes `refdesk` log records into the raw sink tables exactly like the production log sinks.

    A record belongs to the warehouse whose `scope` is the `current_sink_scope` where it was logged. With no scope
    set it belongs to the only listening warehouse; when several listen it belongs to none of them, and each reports
    it through `on_unscoped` instead of guessing.
    """

    def __init__(
        self, con: duckdb.DuckDBPyConnection, lock: threading.RLock, *, billing_project: str,
        routes: dict[str, str], next_row: Callable[[], tuple[dt.datetime, str]], call_id: Callable[[], str],
        scope: str, on_unscoped: Callable[[dict[str, Any]], None],
    ) -> None:
        super().__init__(level=logging.INFO)
        self._con, self._lock = con, lock
        self._billing, self._routes = billing_project, routes
        self._next_row, self._call_id = next_row, call_id
        self._scope, self._on_unscoped = scope, on_unscoped
        self._formatter = JsonLineFormatter()

    def emit(self, record: logging.LogRecord) -> None:
        active = current_sink_scope.get()
        if active is not None and active != self._scope:
            return  # another warehouse's trial
        try:
            payload = json.loads(self._formatter.format(record))
        except (TypeError, ValueError):
            return
        dataset = self._routes.get(str(payload.get("event")))
        if dataset is None or payload.get("logger") != LOGGER_NAME:
            return  # production drops it too
        if active is None and sum(isinstance(h, SinkHandler) for h in logging.getLogger(LOGGER_NAME).handlers) > 1:
            self._on_unscoped(payload)
            return
        with self._lock:
            timestamp, insert_id = self._next_row()
            insert_event(self._con, self._billing, dataset, timestamp=timestamp, insert_id=insert_id,
                         payload=payload, call_id=self._call_id())


class _StdoutLines:
    """`sys.stdout` as `refdesk.question_answers` writes to it in the harness: each line (an answer to a data-team
    question, or the startup schema record, never sent through `logging`) is logged on the `refdesk` logger, so the
    sink handlers file it as Cloud Logging files a Cloud Run container's stdout and trial recorders see it. Nothing
    reaches the real stdout. Writes arrive under `question_answers`' own lock, one whole line at a time."""

    def __init__(self) -> None:
        self._pending = ""

    def write(self, text: str) -> int:
        *lines, self._pending = (self._pending + text).split("\n")
        for line in lines:
            if line:
                logging.getLogger(LOGGER_NAME).info(line)
        return len(text)

    def flush(self) -> None:
        pass


class _SysWithStdout:
    """`sys`, with `stdout` replaced."""

    def __init__(self, stdout: _StdoutLines) -> None:
        self.stdout = stdout

    def __getattr__(self, name: str) -> Any:
        return getattr(sys, name)


@contextlib.contextmanager
def answer_lines_to_sink() -> Iterator[None]:
    """Route the gateway's direct stdout lines into the log sinks while the block runs (see `_StdoutLines`)."""
    from unittest import mock

    from refdesk import question_answers

    with mock.patch.object(question_answers, "sys", _SysWithStdout(_StdoutLines())):
        yield


@dataclass(frozen=True)
class SeedJob:
    job_id: str
    creation_time: dt.datetime
    state: str
    error_reason: str | None
    total_bytes_billed: int
    query: str


@dataclass(frozen=True)
class History:
    events: tuple[tuple[dt.datetime, dict[str, Any]], ...]
    jobs: tuple[SeedJob, ...]


def _ago(now_utc: dt.datetime, hours: Any, where: str) -> dt.datetime:
    if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not 0 < hours <= 28 * 24:
        raise ValueError(f"{where}: ago_hours must be within the last 28 days (got {hours!r}).")
    return now_utc - dt.timedelta(hours=hours)


def load_history(now_utc: dt.datetime, path: Path = ESTATE_DIR / "history.yaml") -> History:
    """`history.yaml`: event groups expanded over `ago_hours` x `actors`; a group's `job` seeds one job per event."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if set(raw) - {"actors", "events"}:
        raise ValueError(f"history.yaml: unknown keys {sorted(set(raw) - {'actors', 'events'})}")
    actors: dict[str, str] = raw.get("actors") or {}
    events: list[tuple[dt.datetime, dict[str, Any]]] = []
    jobs: list[SeedJob] = []
    for n, group in enumerate(raw.get("events") or []):
        where = f"history.yaml event group {n}"
        unknown = set(group) - {"event", "ago_hours", "actors", "fields", "job", "note"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        hours = group["ago_hours"] if isinstance(group["ago_hours"], list) else [group["ago_hours"]]
        names = group.get("actors") or [None]
        job = group.get("job")
        if job is not None and (set(job) - {"id", "query", "total_bytes_billed", "error_reason"} or "query" not in job):
            raise ValueError(f"{where}: `job` takes query, and optionally id, total_bytes_billed, error_reason")
        if job is not None and "id" in job and len(hours) * len(names) != 1:
            raise ValueError(f"{where}: an explicit job id needs exactly one event")
        for h in hours:
            for i, name in enumerate(names):
                if name is not None and name not in actors:
                    raise ValueError(f"{where}: unknown actor {name!r}")
                timestamp = _ago(now_utc, h, where) + dt.timedelta(minutes=7 * i)
                payload = {"event": group["event"], **(group.get("fields") or {}), "severity": "INFO", "logger": LOGGER_NAME}
                if name is not None:
                    payload["actor_id"] = actors[name]
                if job is not None:
                    # Like the gateway: BigQuery runs the SQL with CURRENT_DATE pinned at the request's instant, and
                    # the logged fingerprint is of that pinned SQL (literals stripped, so every day clusters together).
                    created = timestamp - dt.timedelta(seconds=2)
                    pinned, _ = pin_current_date(job["query"], now_utc=created)
                    fingerprint = sql_fingerprint(pinned)
                    if payload.setdefault("sql_fingerprint", fingerprint) != fingerprint:
                        raise ValueError(f"{where}: sql_fingerprint {payload['sql_fingerprint']!r} is not the job's ({fingerprint!r})")
                    job_id = job.get("id") or f"seedjob_{len(jobs) + 1:06d}"
                    jobs.append(SeedJob(
                        job_id=job_id, creation_time=created, state="DONE", error_reason=job.get("error_reason"),
                        total_bytes_billed=int(job.get("total_bytes_billed", 10 * 2**20)), query=pinned,
                    ))
                    payload["job_id"] = job_id
                events.append((timestamp, payload))
    if len({j.job_id for j in jobs}) != len(jobs):
        raise ValueError("history.yaml: duplicate job ids")
    events.sort(key=lambda e: e[0])
    return History(events=tuple(events), jobs=tuple(jobs))
