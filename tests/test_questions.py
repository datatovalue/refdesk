"""0.5 questions from the data team, read path: `questions.v1`, the questions.yaml loader and its 24 KiB authored
budget, `project_map`, closed-world visibility, list_questions and get_question (evidence in turn under one deadline,
one byte allowance and one throttle unit, never singleflight, fitted into 64 KiB), question_id in the telemetry views,
`refdesk inspect` and the DuckDB eval warehouse end to end.

Golden values come from the warehouse's raw rows or are computed here, never read back from the code under test. Every
module new in this change is imported inside the tests, so each test fails on its own against a gateway without
questions.
"""
from __future__ import annotations

import concurrent.futures
import copy
import dataclasses
import functools
import datetime as dt
import hashlib
import importlib
import json
import logging
import re
import shutil
import threading
import time
import unicodedata
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jsonschema
import pytest
import requests
import yaml
from google.api_core import exceptions as gexc
from google.api_core.exceptions import BadRequest
from google.auth.credentials import AnonymousCredentials
from google.cloud import bigquery
from mcp.server.mcpserver.exceptions import ToolError
from test_mcp_scoping import ORDERS_REF, VERSIONS, Wire
from test_mcp_scoping import gateway as http_gateway
from test_server_and_triage import FakeBQClient

import refdesk.server
from evals.warehouse import sink
from evals.warehouse.client import LocalBigQueryClient
from refdesk import cli, evidence, telemetry, triage
from refdesk import spec as spec_mod
from refdesk.config import MetricSpec, PolicyRule, load_gateway_config
from refdesk.mcp_common import CURSOR_ERROR, MAX_RESULT_BYTES, result_bytes
from refdesk.server import GatewayRuntime
from refdesk.triage import FeedbackInput
from refdesk.telemetry import current_actor_groups, current_actor_id

ROOT = Path(__file__).resolve().parents[1]
ACME_DIR = ROOT / "examples" / "acme-commerce"
UTC = dt.timezone.utc
NOW = dt.datetime(2026, 10, 16, 12, 0, tzinfo=UTC)  # three days after the ZZ spike in the eval warehouse
QID = "q_orders_zz_country_spike"
MARKETING, ANALYTICS, PRIVACY = "group:default/marketing", "group:default/analytics", "group:default/privacy"
ISSUE_REPO = load_gateway_config(ACME_DIR / "gateway.yaml").demand.issue_repo  # get_question adds an issue_url
TEL_SCHEMA = json.loads((ROOT / "schemas" / "telemetry.v1.schema.json").read_text(encoding="utf-8"))
TELEMETRY = "`acme-analytics-mcp.mcp_telemetry"
ORDERS = "`acme-analytics.curated_mart.orders_daily`"
MIB, GIB = 1024**2, 1024**3
AUTHORED_LIMIT = 24 * 1024
CJK, EMOJI = "\u6570", "\U0001f4c8"  # 数, 📈: 6 and 12 bytes as JSON ASCII escapes
RESOLUTION = {
    "decided_at": "2026-10-10", "decided_by": "group:default/analytics", "chosen_choice_id": "geoip_bug_backfill",
    "summary": "Edge GeoIP bug confirmed; orders_daily backfilled from ERP billing country.",
    "changed_refs": ["contracts/commerce/orders_daily.odcs.yaml"],
}
SUMMARY_FIELDS = {"id", "status", "revision", "created_at", "prompt", "who_can_answer", "issue", "issue_url"}
ANSWER_FIELDS = {"answers_status", "runtime_state", "answer_count", "caller_has_answered", "can_answer"}  # live state
ANSWERS_VIEW = "v_question_answers_public"  # the read-back view every answers read names
THIRD_METRIC = {
    "id": "zz_weekly_revenue", "title": "Weekly net revenue for country ZZ", "metric": "net_revenue",
    "start_date": "2026-09-28", "end_date": "2026-10-11", "date_grain": "week",
    "filters": [{"column": "country", "value": "ZZ"}],
}


def _q():
    return importlib.import_module("refdesk.questions")


@functools.cache
def _example() -> dict[str, Any]:
    return yaml.safe_load((ACME_DIR / "questions.yaml").read_text(encoding="utf-8"))["entries"][0]


def example() -> dict[str, Any]:
    """A fresh copy of the acme example question."""
    return copy.deepcopy(_example())


@functools.cache
def questions_schema() -> dict[str, Any]:
    return json.loads((ROOT / "schemas" / "questions.v1.schema.json").read_text(encoding="utf-8"))


# --- Documents and estates --------------------------------------------------------------------------------------

def entry(**changes: Any) -> dict[str, Any]:
    """The acme example question with `changes`; a value of None drops the key."""
    item = example()
    for key, value in changes.items():
        if value is None:
            item.pop(key, None)
        else:
            item[key] = value
    return item


def three_metrics(**changes: Any) -> dict[str, Any]:
    item = entry(**changes)
    item["evidence"]["metrics"].append(copy.deepcopy(THIRD_METRIC))
    return item


def doc(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"refdesk_questions_version": 1, "entries": list(entries)}


def estate(
    root: Path, *entries: dict[str, Any], absent: bool = False, text: str | None = None,
    gateway: dict[str, Any] | None = None, gaps: list[dict[str, Any]] | None = None,
) -> Path:
    """A copy of the acme estate at `root`: questions.yaml holds `entries` (or `text`; the example when neither is
    given; no file when `absent`), `gateway` is merged into gateway.yaml one level deep, and `gaps` becomes
    gaps.yaml. Returns the gateway.yaml path."""
    root = root / "estate"
    shutil.copytree(ACME_DIR, root)
    questions = root / "questions.yaml"
    if absent:
        questions.unlink()
    elif text is not None:
        questions.write_text(text, encoding="utf-8")
    elif entries:
        plain = json.loads(json.dumps(doc(*entries)))  # shared objects would otherwise become YAML aliases
        questions.write_text(yaml.safe_dump(plain, allow_unicode=True, sort_keys=False), encoding="utf-8")
    path = root / "gateway.yaml"
    if gateway:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        for key, value in gateway.items():
            raw[key] = {**raw.get(key, {}), **value} if isinstance(value, dict) else value
        path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    if gaps is not None:
        (root / "gaps.yaml").write_text(
            yaml.safe_dump({"refdesk_gaps_version": 1, "entries": gaps}, sort_keys=False), encoding="utf-8",
        )
    return path


def load(root: Path, *entries: dict[str, Any], **kwargs: Any):
    return load_gateway_config(estate(root, *entries, **kwargs))


def facts_of(text: str) -> list[dict[str, str]]:
    """`text` as at most eight facts of at most 240 characters each."""
    chunks = [text[i:i + 240] for i in range(0, len(text), 240)]
    assert 0 < len(chunks) <= 8
    return [{"statement": chunk, "certainty": "confirmed", "as_of_date": "2026-10-16"} for chunk in chunks]


@contextmanager
def as_caller(*groups: str, actor: str = ""):
    t_groups, t_actor = current_actor_groups.set(tuple(groups)), current_actor_id.set(actor)
    try:
        yield
    finally:
        current_actor_id.reset(t_actor)
        current_actor_groups.reset(t_groups)


def unknown(rt: GatewayRuntime, question_id: str = QID) -> None:
    """`question_id` reads as unknown to the current caller, with or without evidence."""
    for run_evidence in (True, False):
        with pytest.raises(ToolError, match=r"^Unknown question\.$"):
            rt.get_question(question_id, run_evidence=run_evidence)
    assert question_id not in [q["id"] for q in rt.list_questions("all")]


def valid_telemetry(event: dict[str, Any]) -> None:
    jsonschema.Draft202012Validator(TEL_SCHEMA).validate(
        {"logger": telemetry.LOGGER_NAME, "severity": "INFO", **event}
    )


def structured(reply) -> dict[str, Any]:
    assert reply.status == 200 and "error" not in reply.message, reply.raw
    result = reply.message["result"]
    assert not result.get("isError"), reply.raw
    return result["structuredContent"]


def wait_for(condition: Callable[[], bool], timeout_s: float = 10.0) -> None:
    end = time.monotonic() + timeout_s
    while not condition():
        assert time.monotonic() < end, "timed out waiting"
        time.sleep(0.005)


# --- Fixtures ---------------------------------------------------------------------------------------------------

@pytest.fixture
def frozen(monkeypatch):
    class Frozen(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)

    monkeypatch.setattr(refdesk.server, "datetime", Frozen)


@pytest.fixture(scope="module")
def warehouse():
    client = LocalBigQueryClient(now_utc=NOW)
    yield client
    client.close()


@pytest.fixture
def wh(warehouse, frozen):
    warehouse.clear_query_cache()
    yield warehouse
    warehouse.clear_query_cache()
    warehouse.clear_live_jobs()
    warehouse.clear_live_sink_rows()


@pytest.fixture
def events():
    captured: list[dict[str, Any]] = []

    class _Capture(logging.Handler):
        def emit(self, record):
            message = record.getMessage()
            if message.startswith("{"):
                captured.append(json.loads(message))

    logger = logging.getLogger(telemetry.LOGGER_NAME)
    handler, old_level = _Capture(level=logging.INFO), logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    yield captured
    logger.removeHandler(handler)
    logger.setLevel(old_level)


class _Proxy:
    def __init__(self, inner: Any, **overrides: Any):
        self._inner = inner
        self.__dict__.update(overrides)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


UNREPORTED = object()  # a scripted job that reports no billed bytes, as a failed or unfinished BigQuery job can


class _SlowPages:
    """A RowIterator whose rows after the first arrive `delay` seconds apart, as pages fetched one by one would."""

    def __init__(self, inner: Any, delay: float):
        self._inner, self._delay = inner, delay

    def __iter__(self):
        for index, row in enumerate(self._inner):
            if index:
                time.sleep(self._delay)
            yield row

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _ScriptedJob:
    def __init__(self, inner: Any, record: SimpleNamespace, delay: float, billed: Any, error: Exception | None,
                 cache_hit: bool | None, page_delay: float, cancel_delay: float):
        self._inner, self._record, self._delay, self._billed = inner, record, delay, billed
        self._error, self._cache_hit, self._page_delay, self._cancel_delay = error, cache_hit, page_delay, cancel_delay
        self.state = "RUNNING"  # BigQuery's job state: DONE once its scripted delay has passed

    def result(self, timeout=None, max_results=None, **kwargs):
        self._record.timeout, self._record.result_kwargs = timeout, kwargs
        try:
            if timeout is not None and self._delay > timeout:
                time.sleep(timeout)
                raise concurrent.futures.TimeoutError  # as google-cloud-bigquery's QueryJob.result does
            time.sleep(self._delay)
            self.state = "DONE"
            if self._error is not None:
                raise self._error
            rows = self._inner.result(timeout=timeout, max_results=max_results, **kwargs)
            return _SlowPages(rows, self._page_delay) if self._page_delay else rows
        finally:
            self._record.end = time.monotonic()

    def cancel(self, **kwargs):
        self._record.cancel_kwargs = kwargs
        time.sleep(self._cancel_delay)
        self._record.cancelled = True
        return True

    @property
    def total_bytes_billed(self):
        if self._billed is UNREPORTED:
            return None
        return self._billed if self._billed is not None else self._inner.total_bytes_billed

    @property
    def cache_hit(self):
        return self._inner.cache_hit if self._cache_hit is None else self._cache_hit

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _slow_call(delay: float, timeout: float | None) -> None:
    """A transport call that takes `delay` seconds, cut off at `timeout` as requests' read timeout would."""
    if timeout is not None and delay > timeout:
        time.sleep(max(timeout, 0.0) + 0.02)  # a read timeout fires just after its timeout
        raise requests.exceptions.ReadTimeout("read timed out")
    time.sleep(delay)


class Scripted:
    """The eval warehouse with each job's delay, billed bytes (`UNREPORTED`: none), row-fetch error and submission
    error (no job handle returned) scripted (by job order), every job's `cache_hit` when given, every dry run's scanned
    bytes overridden by `scanned`, table metadata failing when `broken_metadata`, each dry run and metadata read taking
    `dry_delay` and `metadata_delay` seconds (cut off at its `timeout`), each row after the first `page_delay` seconds
    and each cancel `cancel_delay` seconds. Records each dry run and each job's SQL, config, keyword arguments, result
    and cancel keyword arguments, timeout and start and end instants, and each metadata read's keyword arguments."""

    def __init__(self, inner, *, delays=(), billed=(), errors=(), submit_errors=(), cache_hit: bool | None = None,
                 scanned: int | None = None, broken_metadata: bool = False, dry_delay: float = 0.0,
                 metadata_delay: float = 0.0, page_delay: float = 0.0, cancel_delay: float = 0.0):
        self.inner, self.delays, self.billed, self.scanned = inner, list(delays), list(billed), scanned
        self.errors, self.submit_errors, self.cache_hit = list(errors), list(submit_errors), cache_hit
        self.page_delay, self.cancel_delay = page_delay, cancel_delay
        self.broken_metadata, self.dry_delay, self.metadata_delay = broken_metadata, dry_delay, metadata_delay
        self.dry_runs: list[str] = []
        self.dry_kwargs: list[dict[str, Any]] = []
        self.metadata_kwargs: list[dict[str, Any]] = []
        self.jobs: list[SimpleNamespace] = []
        self.answer_reads: list[str] = []
        self.lock = threading.Lock()

    def query(self, sql, job_config=None, **kwargs):
        if job_config is not None and job_config.dry_run:
            self.dry_runs.append(sql)
            self.dry_kwargs.append(kwargs)
            _slow_call(self.dry_delay, kwargs.get("timeout"))
            dry = self.inner.query(sql, job_config=job_config)
            return dry if self.scanned is None else _Proxy(dry, total_bytes_processed=self.scanned)
        if ANSWERS_VIEW in sql:  # the answers read-back is its own capped job, outside the evidence script
            self.answer_reads.append(sql)
            return self.inner.query(sql, job_config=job_config)
        with self.lock:
            index = len(self.jobs)
            record = SimpleNamespace(sql=sql, config=job_config, kwargs=kwargs, start=time.monotonic(), end=None,
                                     timeout=None, result_kwargs=None, cancel_kwargs=None, cancelled=False)
            self.jobs.append(record)
        if index < len(self.submit_errors) and self.submit_errors[index] is not None:
            raise self.submit_errors[index]
        delay = self.delays[index] if index < len(self.delays) else 0.0
        billed = self.billed[index] if index < len(self.billed) else None
        error = self.errors[index] if index < len(self.errors) else None
        return _ScriptedJob(self.inner.query(sql, job_config=job_config), record, delay, billed, error, self.cache_hit,
                            self.page_delay, self.cancel_delay)

    def get_table(self, *args, **kwargs):
        self.metadata_kwargs.append(kwargs)
        if self.broken_metadata:
            raise RuntimeError("metadata service unavailable")
        _slow_call(self.metadata_delay, kwargs.get("timeout"))
        return self.inner.get_table(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class _HeldPages(requests.Session):
    """The real BigQuery client's transport, where every request (a result page after the first) is held `hold_s`
    seconds, or until `released`, and then times out, as a stalled server would. Records each request's timeout."""

    is_mtls = False  # read by google-cloud-core, as on its own AuthorizedSession

    def __init__(self, hold_s: float):
        super().__init__()
        self.hold_s, self.timeouts, self.released = hold_s, [], threading.Event()

    def request(self, method, url, **kwargs):
        self.timeouts.append(kwargs.get("timeout"))
        self.released.wait(self.hold_s)
        raise requests.exceptions.ReadTimeout("read timed out")


def _api_cell(value: Any) -> Any:
    """`value` as BigQuery's REST API writes a cell: a string (a date in ISO form), or null."""
    return None if value is None else value.isoformat() if isinstance(value, dt.date) else str(value)


class _ShortFirstPageJob:
    """A scripted job whose rows come from the real client's RowIterator, built as `QueryJob.result` builds it: the
    first row in the job's own first page, the rest behind a page token fetched over the client's transport."""

    def __init__(self, job: _ScriptedJob, client: bigquery.Client):
        self._job, self._client = job, client

    def result(self, timeout=None, max_results=None, page_size=None, retry=None, **kwargs):
        local = self._job.result(timeout=timeout, max_results=max_results, page_size=page_size, retry=retry, **kwargs)
        first = [{"f": [{"v": _api_cell(value)} for value in row.values()]} for row in list(local)[:1]]
        return self._client._list_rows_from_query_results(
            self._job.job_id, "EU", "acme-analytics-mcp", list(local.schema), total_rows=local.total_rows,
            max_results=max_results, page_size=page_size, retry=retry, timeout=timeout,
            first_page_response={"rows": first, "pageToken": "page-2", "totalRows": str(local.total_rows)},
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._job, name)


class _ShortFirstPage(Scripted):
    """Scripted, each job's rows read through the real client's RowIterator (`_ShortFirstPageJob`) over `http`."""

    def __init__(self, inner, http: requests.Session):
        super().__init__(inner)
        self.client = bigquery.Client(project="acme-analytics-mcp", credentials=AnonymousCredentials(), _http=http)

    def query(self, sql, job_config=None, **kwargs):
        job = super().query(sql, job_config=job_config, **kwargs)
        if (job_config is not None and job_config.dry_run) or ANSWERS_VIEW in sql:
            return job
        return _ShortFirstPageJob(job, self.client)


def statuses(result: dict[str, Any]) -> list[tuple[str, str | None]]:
    return [(m["status"], m.get("reason")) for m in result["evidence"]["metrics"]]


# --- Schema and loader ------------------------------------------------------------------------------------------

def test_the_schemas_are_valid_and_the_example_loads():
    q = _q()
    jsonschema.Draft202012Validator.check_schema(questions_schema())
    example = yaml.safe_load((ACME_DIR / "questions.yaml").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(questions_schema()).validate(example)
    (loaded,) = q.load_questions(ACME_DIR / "questions.yaml")
    assert loaded.id == QID and loaded.status == "open" and len(loaded.evidence_metrics) == 2
    assert re.fullmatch(r"rev_[0-9a-f]{12}", loaded.revision)
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", loaded.question_digest)
    assert load_gateway_config(ACME_DIR / "gateway.yaml").questions == (loaded,)
    # telemetry.v1 takes an optional question_id with the questions.v1 slug pattern
    valid_telemetry({"event": "query", "question_id": QID})
    for bad in ("Q_upper", "x", "q id", "q" * 65):
        with pytest.raises(jsonschema.ValidationError):
            valid_telemetry({"event": "query", "question_id": bad})


def test_revision_covers_what_is_answered_and_the_digest_what_is_shown():
    q = _q()

    def hashes(item: dict[str, Any]) -> tuple[str, str]:
        (question,) = q.parse_questions(doc(item))
        return question.revision, question.question_digest

    def canonical(value: Any) -> bytes:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    revision, digest = hashes(entry())
    answered = {"prompt": example()["prompt"], "choices": example()["choices"], "allow_other": True}
    shown = {**answered, "context": example()["context"], "evidence": example()["evidence"]}
    assert revision == "rev_" + hashlib.sha256(canonical(answered)).hexdigest()[:12]
    assert digest == "sha256:" + hashlib.sha256(canonical(shown)).hexdigest()

    edited_fact = entry()
    edited_fact["evidence"]["facts"][0]["statement"] += " Rechecked on Oct 16."
    assert hashes(edited_fact)[0] == revision and hashes(edited_fact)[1] != digest
    lifecycle = entry(status="dismissed", dismissal_reason="Answered in the weekly data review.")
    assert hashes(lifecycle) == (revision, digest)
    assert hashes(entry(prompt=example()["prompt"] + " Reply by Friday."))[0] != revision
    assert hashes(entry(allow_other=False))[0] != revision


def _yaml_with_row(row: str) -> str:
    text = (ACME_DIR / "questions.yaml").read_text(encoding="utf-8")
    assert text.count('- ["eu-central", 48200, 34.8]') == 1
    return text.replace('- ["eu-central", 48200, 34.8]', row)


@pytest.mark.parametrize(("row", "message"), [
    ("- [eu-central, NO, 34.8]", r"rows/0/1: YAML read False as a bool; quote this value"),
    ("- [eu-central, 2026-10-05, 34.8]", r"rows/0/1: YAML read datetime\.date\(2026, 10, 5\) as a date; quote this"),
    ("- [eu-central, 2026-10-05 10:00:00, 34.8]", r"as a datetime; quote this value"),
    ("- [eu-central, .nan, 34.8]", r"rows/0/1: a cell must be a finite number"),
    ("- [eu-central, -.inf, 34.8]", r"a cell must be a finite number"),
    ('- ["eu-central", 48200]', r"rows/0: it has 2 cells for 3 columns"),
])
def test_static_table_cells_refuse_what_yaml_would_retype(tmp_path, row, message):
    q = _q()
    path = tmp_path / "questions.yaml"
    path.write_text(_yaml_with_row(row), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        q.load_questions(path)
    quoted = tmp_path / "quoted.yaml"
    quoted.write_text(_yaml_with_row('- ["eu-central", "NO", "2026-10-05"]'), encoding="utf-8")
    (question,) = q.load_questions(quoted)
    assert question.evidence_tables[0]["rows"][0] == ["eu-central", "NO", "2026-10-05"]


def _with(path: tuple[Any, ...], value: Any, item: dict[str, Any] | None = None) -> dict[str, Any]:
    item = copy.deepcopy(item) if item else example()
    node = item
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return item


@pytest.mark.parametrize(("bad", "message"), [
    (lambda: entry(status="resolved"), r"entries/0: 'resolution' is a required property"),
    (lambda: entry(status="dismissed"), r"'dismissal_reason' is a required property"),
    (lambda: entry(resolution=RESOLUTION), r"entries/0"),
    (lambda: entry(status="resolved", resolution={**RESOLUTION, "chosen_choice_id": "__other__"}, allow_other=False),
     r"chosen_choice_id: name one of the question's choice ids \(allow_other is false\)"),
    (lambda: entry(status="resolved", resolution={**RESOLUTION, "chosen_choice_id": "no_such_choice"}),
     r"name one of the question's choice ids or __other__"),
    (lambda: entry(answer_count=3), r"Additional properties are not allowed \('answer_count'"),
    (lambda: entry(prompt="Too short"), r"entries/0/prompt"),
    (lambda: entry(created_at="2026-02-30"), r"created_at: '2026-02-30' is not a calendar date"),
    (lambda: entry(issue=112.0), r"issue: must be an integer"),
    (lambda: _with(("choices", 1, "id"), "geoip_bug_backfill"), r"choice ids must be unique"),
    (lambda: _with(("evidence", "metrics", 1, "id"), "zz_daily_revenue"), r"evidence/metrics: ids must be unique"),
    (lambda: _with(("evidence", "metrics", 0, "start_date"), "2026-10-15"), r"start_date must be on or before end_date"),
    (lambda: _with(("evidence", "metrics", 0, "markers", 0, "date"), "2026-10-20"), r"outside start_date\.\.end_date"),
    (lambda: _with(("prompt",), "Did the \x1b[31mGeoIP\x1b[0m refresh cause the ZZ spike?"), r"prompt: remove control, bidi"),
    (lambda: _with(("prompt",), "Did the GeoIP \u202erefresh cause the ZZ spike?"), r"remove control, bidi or tag"),
    (lambda: _with(("who_can_answer",), "Fulfilment Lead \U000e0041\U000e0042"), r"remove control, bidi or tag"),
    (lambda: _with(("evidence", "facts", 0, "statement"), "Ask ops-lead@acme.example for the GeoIP log."), r"email address"),
    (lambda: _with(("choices", 0, "what_it_changes"), "Use token sk-abcdefghijklmnopqrstuv to backfill."), r"secret or token"),
])
def test_invalid_entries_fail_the_load(bad, message):
    q = _q()
    with pytest.raises(ValueError, match=message):
        q.parse_questions(doc(bad()))


def test_missing_dates_needs_a_date_grain_and_ids_are_unique_across_entries():
    q = _q()
    no_grain = entry()
    del no_grain["evidence"]["metrics"][1]["date_grain"]
    with pytest.raises(ValueError, match=r"evidence/metrics/1: 'date_grain' is a dependency of 'missing_dates'"):
        q.parse_questions(doc(no_grain))
    with pytest.raises(ValueError, match=r"entry ids must be unique"):
        q.parse_questions(doc(entry(), entry()))
    with pytest.raises(ValueError, match=r"refdesk_questions_version: must be the integer 1"):
        q.parse_questions({"refdesk_questions_version": 1.0, "entries": [entry()]})
    assert q.parse_questions(doc()) == ()


def test_questions_settings_default_and_validate(tmp_path):
    config_mod = importlib.import_module("refdesk.config")
    settings = config_mod.QuestionsConfig()
    assert (settings.requester_identity, settings.rate_limit_per_hour, settings.resolved_window_days,
            settings.read_cache_s, settings.mcp_app_global_entrypoint) == ("hashed", 30, 30, 30, False)
    for bad in ({"requester_identity": "plain"}, {"rate_limit_per_hour": "30"}, {"resolved_window_days": 0},
                {"read_cache_s": 2.5}, {"mcp_app_global_entrypoint": "yes"}):
        with pytest.raises(ValueError, match=r"`questions\."):
            config_mod.QuestionsConfig(**bad)
    cfg = load(tmp_path / "a", gateway={"questions": {"requester_identity": "email", "resolved_window_days": 7}})
    assert (cfg.questions_config.requester_identity, cfg.questions_config.resolved_window_days) == ("email", 7)
    with pytest.raises(ValueError, match="questions"):
        load(tmp_path / "b", gateway={"questions": {"answer_limit": 3}})
    # questions.yaml is read with the strict loader: a repeated key fails the load
    text = (ACME_DIR / "questions.yaml").read_text(encoding="utf-8").replace(
        "    status: open\n", "    status: open\n    status: dismissed\n", 1,
    )
    with pytest.raises(ValueError):
        load(tmp_path / "c", text=text)


# --- The 24 KiB authored budget ---------------------------------------------------------------------------------

def test_the_authored_budget_is_24_kib_whatever_the_script(monkeypatch):
    q = _q()

    def budget_entry(text: str) -> dict[str, Any]:
        return entry(id="q_budget", prompt=CJK * 300, evidence={"facts": facts_of(text)})

    def size(item: dict[str, Any]) -> int:
        with monkeypatch.context() as patch:
            patch.setattr(q, "MAX_AUTHORED_BYTES", 10**9)
            (question,) = q.parse_questions(doc(item))
        return q.authored_bytes(question)

    # The most CJK that fits, then ASCII up to the last byte: one more character of either script is over.
    low, high = 0, 1920
    while high - low > 1:
        middle = (low + high) // 2
        low, high = (middle, high) if size(budget_entry(CJK * middle)) <= AUTHORED_LIMIT else (low, middle)
    pad = (AUTHORED_LIMIT - size(budget_entry(CJK * low))) // 2
    fitting = CJK * low + "a" * pad
    assert AUTHORED_LIMIT - 2 < size(budget_entry(fitting)) <= AUTHORED_LIMIT
    (accepted,) = q.parse_questions(doc(budget_entry(fitting)))
    assert accepted.id == "q_budget"
    over = r"question `q_budget` takes \d+ bytes as get_question returns it before any metric rows; the limit is " \
           r"24576 \(24 KiB\)"
    for longer in (fitting + "a", CJK + fitting, fitting.replace(CJK, EMOJI, 1)):
        jsonschema.Draft202012Validator(questions_schema()).validate(doc(budget_entry(longer)))  # only the budget fails
        with pytest.raises(ValueError, match=over):
            q.parse_questions(doc(budget_entry(longer)))
    # Per character: ASCII 2 bytes, CJK 12 and an emoji 24 (text block and structuredContent, ASCII-escaped).
    assert size(budget_entry(CJK * 10)) - size(budget_entry("a" * 10)) == 100
    assert size(budget_entry(EMOJI * 10)) - size(budget_entry(CJK * 10)) == 120
    with pytest.raises(ValueError, match=over):
        q.parse_questions(doc(entry(id="q_budget", evidence={"facts": facts_of(EMOJI * 1000)})))


def test_the_authored_budget_prices_every_per_caller_field_at_its_longest():
    """Every field get_question must add beside the authored question is in the estimate at its longest value (the
    answer readback's two status words sit in AUTHORED_STAMP_RESERVE), so a new per-caller field cannot slip past the
    24 KiB budget."""
    from typing import get_args

    from refdesk.server import GetQuestionOutput

    q = _q()
    (question,) = q.parse_questions(doc(entry()))
    required = {name for name, field in GetQuestionOutput.model_fields.items() if field.is_required()}
    added = required - set(q.render_question(question)) - {"evidence_status", "answers_status", "runtime_state"}
    assert added == set(q._LONGEST_CALLER_FIELDS) == {"can_answer", "caller_identity_basis", "records_email"}
    for name, value in q._LONGEST_CALLER_FIELDS.items():
        values = get_args(GetQuestionOutput.model_fields[name].annotation) or (True, False)
        assert len(json.dumps(value)) == max(len(json.dumps(v)) for v in values), name


@pytest.mark.parametrize("version", VERSIONS)
def test_a_question_at_the_budget_fits_24_kib_on_the_wire(tmp_path, version):
    q = _q()
    text = CJK * 1920
    while True:  # the longest fact text that loads
        try:
            q.parse_questions(doc(entry(prompt=CJK * 300, evidence={"facts": facts_of(text)})), issue_repo=ISSUE_REPO)
            break
        except ValueError:
            text = text[:-1]
    cfg = load(tmp_path, entry(prompt=CJK * 300, evidence={"facts": facts_of(text)}))
    with http_gateway(cfg) as gw:
        reply = Wire(gw.client, version).call("get_question", {"question_id": QID})
        content = structured(reply)
        assert content["evidence_status"] == "none_declared"
        assert "".join(fact["statement"] for fact in content["evidence"]["facts"]) == text
        # 2025-06-18 has no envelope stamp: the 1024-byte reserve and the shorter evidence_status stay unused
        assert AUTHORED_LIMIT - 1048 < result_bytes(reply.message["result"]) <= AUTHORED_LIMIT


# --- project_map ------------------------------------------------------------------------------------------------

def test_project_map_maps_three_part_question_tables(tmp_path):
    mapped = {"bigquery": {"project_map": {"acme-analytics": "acme-analytics-dev"}}}
    item = entry(tables=["acme-analytics.curated_mart.orders_daily", "curated_mart.web_sessions_daily"])
    cfg = load(tmp_path / "a", item, gateway=mapped)
    (question,) = cfg.questions
    assert question.tables == ("acme-analytics-dev.curated_mart.orders_daily", "curated_mart.web_sessions_daily")
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient(rows=[]))
    with as_caller(MARKETING):
        assert [s["id"] for s in rt.list_questions()] == [QID]
        assert rt.get_question(QID, run_evidence=False)["tables"] == list(question.tables)
    with pytest.raises(ValueError, match=r"questions\.yaml entry `q_orders_zz_country_spike` table "
                                         r"`acme-analytics-dev\.curated_mart\.orders_daily` names project "
                                         r"`acme-analytics-dev`, which `project_map` maps `acme-analytics` to"):
        load(tmp_path / "b", entry(tables=["acme-analytics-dev.curated_mart.orders_daily"]), gateway=mapped)
    # without project_map the 3-part name stays as written
    (plain,) = load(tmp_path / "c", item).questions
    assert plain.tables == tuple(item["tables"])


# --- Closed world -----------------------------------------------------------------------------------------------

def test_only_the_audience_and_the_owner_see_a_question(tmp_path):
    cfg = load(tmp_path, entry(audience_groups=[MARKETING]))
    rt = GatewayRuntime(cfg, bq_client=FakeBQClient(rows=[]))
    for groups in ((MARKETING,), (ANALYTICS,)):  # the audience, and the owner outside it
        with as_caller(*groups):
            assert [s["id"] for s in rt.list_questions()] == [QID]
            assert rt.get_question(QID, run_evidence=False)["id"] == QID
    for groups in ((PRIVACY,), ("group:default/nobody",)):
        with as_caller(*groups):
            unknown(rt)
    with as_caller(MARKETING):
        unknown(rt, "q_never_declared")


def test_a_question_naming_an_unreadable_table_is_unknown(tmp_path):
    item = entry(tables=["curated_mart.orders_daily", "staging.customer_events"])
    rt = GatewayRuntime(load(tmp_path, item), bq_client=FakeBQClient(rows=[]))
    with as_caller(ANALYTICS):
        assert rt.get_question(QID, run_evidence=False)["tables"] == item["tables"]
    with as_caller(MARKETING):  # marketing has no staging grant
        unknown(rt)


def test_a_question_naming_an_invisible_metric_is_unknown(tmp_path):
    events_metric = MetricSpec(
        metric_id="metric:staging/event_count", name="event_count", display_name="Customer events",
        description="Customer events seen.", sql_expression="COUNT(*)",
        source_tables=("acme-analytics.staging.customer_events",),
    )
    cfg = load(tmp_path, entry(metrics=["metric:commerce/net_revenue", "metric:staging/event_count"]))
    rt = GatewayRuntime(dataclasses.replace(cfg, metrics=cfg.metrics + (events_metric,)), bq_client=FakeBQClient())
    with as_caller(ANALYTICS):
        assert rt.get_question(QID, run_evidence=False)["metrics"][1] == "metric:staging/event_count"
    with as_caller(MARKETING):
        unknown(rt)


@pytest.mark.parametrize("column", ["country", "order_date"])
def test_a_question_whose_evidence_the_caller_may_not_run_is_unknown(tmp_path, column):
    """Marketing may read orders_daily and see net_revenue, but not filter `country` (the evidence's filter) or read
    `order_date` (the metric's date field), so it may not run the evidence."""
    hidden = PolicyRule(
        rule_id="test.orders_column_hidden", effect="forbid", resource_kind="column",
        resource_id="dataset:commerce/orders_daily", principal_groups=(MARKETING,), column_names=(column,),
    )
    cfg = load(tmp_path)
    rt = GatewayRuntime(dataclasses.replace(cfg, policies=(*cfg.policies, hidden)), bq_client=FakeBQClient(rows=[]))
    with as_caller(ANALYTICS):
        assert rt.get_question(QID, run_evidence=False)["evidence_status"] == "not_requested"
    with as_caller(MARKETING):
        unknown(rt)


# --- list_questions ---------------------------------------------------------------------------------------------

def test_list_questions_filters_by_status_and_the_resolved_window(tmp_path, frozen):
    entries = (
        entry(),
        entry(id="q_recent", status="resolved", resolution=RESOLUTION),
        entry(id="q_old", status="resolved", resolution={**RESOLUTION, "decided_at": "2026-08-01"}),
        entry(id="q_dropped", status="dismissed", dismissal_reason="Duplicate of the GeoIP incident review."),
    )
    rt = GatewayRuntime(load(tmp_path / "a", *entries), bq_client=FakeBQClient(rows=[]))
    with as_caller(MARKETING):
        assert [s["id"] for s in rt.list_questions()] == [QID]
        (recent,) = rt.list_questions("resolved")  # decided 6 days ago; q_old 76 days ago is past the 30-day window
        assert recent["id"] == "q_recent" and recent["resolution"] == {
            k: RESOLUTION[k] for k in ("decided_at", "chosen_choice_id", "summary")
        }
        (dropped,) = rt.list_questions("dismissed")
        assert dropped["dismissal_reason"] == "Duplicate of the GeoIP incident review."
        assert [s["id"] for s in rt.list_questions("all")] == [QID, "q_recent", "q_dropped"]
        assert rt.get_question("q_old", run_evidence=False)["resolution"] == {**RESOLUTION, "decided_at": "2026-08-01"}
        open_summary = rt.list_questions()[0]
        assert set(open_summary) == SUMMARY_FIELDS | ANSWER_FIELDS
        assert open_summary["issue_url"] == f"https://github.com/{ISSUE_REPO}/issues/112"
        with pytest.raises(ToolError):
            rt.list_questions("closed")
    wider = GatewayRuntime(
        load(tmp_path / "b", *entries, gateway={"questions": {"resolved_window_days": 90}}), bq_client=FakeBQClient(),
    )
    with as_caller(MARKETING):
        assert [s["id"] for s in wider.list_questions("resolved")] == ["q_recent", "q_old"]


@pytest.mark.parametrize("version", VERSIONS)
def test_list_questions_pages_with_a_cursor_bound_to_status_and_caller(tmp_path, version):
    lean = {"choices": [{"id": "yes_fix", "label": "Fix it", "what_it_changes": "Backfill."},
                        {"id": "no_keep", "label": "Keep it", "what_it_changes": "Document it."}]}
    entries = [
        entry(id=f"q_page_{i:03d}", prompt=f"{i:03d} " + CJK * 200, evidence=None, context=None, **lean)
        for i in range(100)
    ]
    with http_gateway(load(tmp_path, *entries)) as gw:
        wire = Wire(gw.client, version)
        seen, pages, cursor = [], 0, ""
        first_cursor = None
        while True:
            reply = wire.call("list_questions", {"cursor": cursor} if cursor else {})
            content = structured(reply)
            assert result_bytes(reply.message["result"]) <= MAX_RESULT_BYTES
            assert all(set(item) <= SUMMARY_FIELDS | ANSWER_FIELDS for item in content["questions"])
            seen += [item["id"] for item in content["questions"]]
            pages += 1
            cursor = content.get("next_cursor") or ""
            first_cursor = first_cursor or cursor
            if not cursor:
                break
        assert seen == [e["id"] for e in entries] and pages > 2
        for other in (wire.call("list_questions", {"cursor": first_cursor, "status": "all"}),
                      Wire(gw.client, version, key="analytics").call("list_questions", {"cursor": first_cursor})):
            result = other.message["result"]
            assert result["isError"] is True and result["content"][0]["text"] == CURSOR_ERROR, other.raw


# --- get_question evidence --------------------------------------------------------------------------------------

def test_evidence_runs_in_turn_under_one_shared_deadline(tmp_path, wh, monkeypatch, events):
    monkeypatch.setattr(refdesk.server, "QUESTION_EVIDENCE_DEADLINE_S", 1.0)
    bq = Scripted(wh, delays=[0.3, 30.0])
    rt = GatewayRuntime(load(tmp_path, three_metrics()), bq_client=bq)
    with as_caller(MARKETING):
        result = rt.get_question(QID)
    assert result["evidence_status"] == "ran"
    assert statuses(result) == [("ok", None), ("unavailable", "deadline"), ("unavailable", "deadline")]
    first, second, third = result["evidence"]["metrics"]
    assert first["rows"] and "rows" not in second and "rows" not in third
    assert all(m["run_at_utc"] == NOW.isoformat() for m in (first, second, third))
    assert len(bq.jobs) == 2 and len(bq.dry_runs) == 2  # the third starts nothing once the deadline has passed
    assert bq.jobs[0].end <= bq.jobs[1].start  # one at a time
    wait_for(lambda: bq.jobs[1].cancelled)  # cancelled in the background
    # each job waits only for what is left of the shared second, never for query_timeout_s (60 s)
    assert int(bq.jobs[0].config.job_timeout_ms) <= 1000 and bq.jobs[0].timeout <= 1.0
    assert int(bq.jobs[1].config.job_timeout_ms) <= 700 and bq.jobs[1].timeout <= 0.7
    (timeout,) = [e for e in events if e["event"] == "query_error"]
    assert timeout["error_class"] == "timeout" and timeout["question_id"] == QID


def test_evidence_shares_one_byte_allowance(tmp_path, wh, events):
    cfg = load(tmp_path, three_metrics())
    allowance = cfg.limits.max_bytes_billed
    assert allowance == 5 * GIB
    # Billed 4.5 GiB, then 0.5 GiB less 5 MiB: the third has less than BigQuery's 10 MiB minimum left.
    bq = Scripted(wh, billed=[allowance - GIB // 2, GIB // 2 - 5 * MIB])
    with as_caller(MARKETING):
        result = GatewayRuntime(cfg, bq_client=bq).get_question(QID)
    assert statuses(result) == [("ok", None), ("ok", None), ("unavailable", "byte_budget")]
    assert [job.config.maximum_bytes_billed for job in bq.jobs] == [allowance, GIB // 2]
    assert len(bq.dry_runs) == 2
    # A dry run over what is left is refused before any job, with its own policy rule.
    bq = Scripted(wh, billed=[allowance - GIB // 2], scanned=GIB)
    events.clear()
    with as_caller(MARKETING):
        result = GatewayRuntime(cfg, bq_client=bq).get_question(QID)
    assert statuses(result) == [("ok", None), ("unavailable", "byte_budget"), ("unavailable", "byte_budget")]
    assert len(bq.jobs) == 1 and len(bq.dry_runs) == 3
    refused = [e for e in events if e["event"] == "query_rejected"]
    assert [(e["error_class"], e["policy_rule"], e["question_id"]) for e in refused] == [
        ("bytes_cap", "questions.evidence_byte_budget", QID)
    ] * 2


def test_evidence_never_leads_or_joins_an_in_flight_query(tmp_path, wh):
    cfg = load(tmp_path)
    args = ("metric:commerce/net_revenue", "2026-09-26", "2026-10-14")
    zz = {"filters": [{"column": "country", "values": ["ZZ"]}], "date_grain": "day", "max_rows": 25}

    def run_metric(rt):
        with as_caller(MARKETING):
            return rt.run_metric(*args, **zz)

    def get_question(rt):
        with as_caller(MARKETING):
            return rt.get_question(QID)

    # An ordinary run_metric leads a slow job; the evidence for the identical query does not wait on it.
    bq = Scripted(wh, delays=[1.5])
    rt = GatewayRuntime(cfg, bq_client=bq)
    with ThreadPoolExecutor(1) as pool:
        leader = pool.submit(run_metric, rt)
        wait_for(lambda: len(bq.jobs) == 1)
        result = get_question(rt)
        assert not leader.done()
        assert leader.result()["rows"] == result["evidence"]["metrics"][0]["rows"]
    assert [job.sql for job in bq.jobs].count(bq.jobs[0].sql) == 2
    # The evidence's slow job is not one an identical ordinary run_metric may join either.
    bq = Scripted(wh, delays=[1.5])
    rt = GatewayRuntime(cfg, bq_client=bq)
    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(get_question, rt)
        wait_for(lambda: len(bq.jobs) == 1)
        plain = run_metric(rt)
        assert not running.done()
        assert statuses(running.result()) == [("ok", None), ("ok", None)]
    assert plain["rows"] and [job.sql for job in bq.jobs].count(bq.jobs[0].sql) == 2


def test_evidence_takes_one_throttle_unit(tmp_path, wh):
    cfg = load(tmp_path, three_metrics())
    cfg = dataclasses.replace(cfg, limits=dataclasses.replace(cfg.limits, actor_requests_per_minute=3))
    bq = Scripted(wh)
    rt = GatewayRuntime(cfg, bq_client=bq)
    with as_caller(MARKETING):
        for _ in range(3):  # the first reads the answers summary (one unit); the others use its cache
            assert rt.get_question(QID, run_evidence=False)["evidence_status"] == "not_requested"
        assert statuses(rt.get_question(QID)) == [("ok", None)] * 3  # three metrics, one unit
        assert rt.run_metric("net_revenue", "2026-10-01", "2026-10-07")["value"] is not None  # the third unit
        for call in (lambda: rt.run_metric("net_revenue", "2026-10-01", "2026-10-07"), lambda: rt.get_question(QID)):
            with pytest.raises(ToolError, match=r"^Rate limit: this server allows 3 queries per minute"):
                call()
        assert rt.get_question(QID, run_evidence=False)["evidence_status"] == "not_requested"
    assert len(bq.jobs) == 4


def test_every_event_of_the_evidence_carries_its_question_id(tmp_path, wh, events):
    rt = GatewayRuntime(load(tmp_path), bq_client=Scripted(wh, broken_metadata=True))
    with as_caller(MARKETING):
        result = rt.get_question(QID)
        evidence_events = list(events)
        events.clear()
        rt.run_metric("net_revenue", "2026-10-01", "2026-10-07")
    assert statuses(result) == [("ok", None), ("ok", None)]
    assert all(m["data_as_of_utc"] is None for m in result["evidence"]["metrics"])  # the metadata read failed
    kinds = [e["event"] for e in evidence_events]
    assert kinds.count("query") == 2 and "table_inspect" in kinds  # the failed freshness read is stamped too
    for event in evidence_events:
        assert event["question_id"] == QID, event
        valid_telemetry(event)
    assert events and all("question_id" not in e for e in events)  # the contextvar does not leak past the call


@pytest.mark.parametrize("version", VERSIONS)
def test_get_question_fits_its_evidence_into_64_kib(tmp_path, version):
    q = _q()
    grouped = [
        {"id": f"by_country_{n}", "title": f"Net revenue by country, part {n}", "metric": "metric:commerce/net_revenue",
         "start_date": f"2026-09-{20 + n}", "end_date": "2026-10-14", "date_grain": "day", "group_by": ["country"],
         "max_rows": 100}
        for n in range(3)
    ]
    item = entry(evidence={"metrics": grouped, "facts": facts_of(CJK * 1440)})
    (question,) = q.parse_questions(doc(item))
    assert q.authored_bytes(question) > 20_000
    rows = [{"date_bucket": "2026-10-01", "country": CJK * 40 + f"{i:03d}", "metric_value": "1.5"} for i in range(100)]
    bq = FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF])
    with http_gateway(load(tmp_path, item), bq) as gw:
        reply = Wire(gw.client, version).call("get_question", {"question_id": QID})
        content = structured(reply)
    assert result_bytes(reply.message["result"]) <= MAX_RESULT_BYTES
    assert content["evidence_status"] == "ran"
    metrics = content["evidence"]["metrics"]
    kept = {len(m["rows"]) for m in metrics}
    assert len(kept) == 1 and 10 <= kept.pop() < 100  # one cap for every metric
    assert all(m["status"] == "ok" and m["truncated"] is True and m["total_rows"] == 100 for m in metrics)
    assert metrics[0]["rows"] == [{k: r[k] for k in metrics[0]["columns"]} for r in rows[:len(metrics[0]["rows"])]]
    # the authored part is never cut
    assert content["evidence"]["facts"] == item["evidence"]["facts"] and content["prompt"] == item["prompt"]
    assert content["evidence"]["content_trust"] == "untrusted_data"
    assert [m["id"] for m in metrics] == [g["id"] for g in grouped]


# --- Scoping ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("variant", ["absent", "empty"])
def test_no_question_registers_no_question_tool(tmp_path, version, variant):
    kwargs = {"absent": True} if variant == "absent" else {"text": "refdesk_questions_version: 1\nentries: []\n"}
    cfg = load(tmp_path, **kwargs)
    assert cfg.questions == ()
    with http_gateway(cfg) as gw:
        names = Wire(gw.client, version).tool_names()
        assert "list_questions" not in names and "get_question" not in names and "run_metric" in names
        reply = Wire(gw.client, version).call("get_question", {"question_id": QID})
        assert reply.message["error"]["message"] == "Unknown tool: get_question", reply.raw
        selected = Wire(gw.client, version, query="?toolsets=questions").send("tools/list")
        assert selected.status == 400 and selected.message["error"] == "invalid_selector", selected.raw  # selects nothing


@pytest.mark.parametrize("version", VERSIONS)
def test_selectors_scope_the_question_tools(version):
    acme = load_gateway_config(ACME_DIR / "gateway.yaml")
    bq = FakeBQClient(rows=[], referenced_tables=[ORDERS_REF])
    with http_gateway(acme, bq) as gw:
        read_only = Wire(gw.client, version, query="?read_only=true").tool_names()
        assert {"list_questions", "get_question"} <= set(read_only)
        assert "report_feedback" not in read_only and "answer_question" not in read_only
        tools = Wire(gw.client, version).result("tools/list")["tools"]
        hints = {t["name"]: t.get("annotations", {}).get("readOnlyHint") for t in tools}
        assert hints["list_questions"] is True and hints["get_question"] is True and hints["answer_question"] is False
        scoped = Wire(gw.client, version, query="?toolsets=questions")
        assert scoped.tool_names() == ["list_questions", "get_question", "answer_question"]
        content = structured(scoped.call("get_question", {"question_id": QID}))
        assert content["evidence_status"] == "skipped_by_selector"
        assert [m["id"] for m in content["evidence"]["metrics"]] == ["zz_daily_revenue", "total_daily_revenue"]
        assert all("status" not in m for m in content["evidence"]["metrics"])
        assert [sql for _, sql in bq.executed_sql if ANSWERS_VIEW not in sql] == []  # no metric ran
        assert [item["id"] for item in structured(scoped.call("list_questions"))["questions"]] == [QID]


# --- Views ------------------------------------------------------------------------------------------------------

def _insert(wh, n: int, event: dict[str, Any], *, question: bool) -> None:
    payload = {**event, "severity": "INFO", "logger": "refdesk", **({"question_id": QID} if question else {})}
    with wh._lock:
        sink.insert_event(wh._con, wh.project, wh._routes[event["event"]], timestamp=NOW - dt.timedelta(hours=1),
                          insert_id=f"live-q{n:04d}", payload=payload)


def _view(wh, sql: str) -> list[dict[str, Any]]:
    return [dict(row.items()) for row in wh.query(sql).result()]


def test_evidence_events_are_not_demand_in_the_views(wh):
    n = 0

    def add(event: dict[str, Any], *, plain: int, evidence: int) -> None:
        nonlocal n
        for index in range(plain + evidence):
            n += 1
            actor = event.get("actor_id") or f"actor-{n}"
            _insert(wh, n, {**event, "actor_id": actor}, question=index >= plain)

    query = {"event": "query", "client": "claude_ai", "job_id": "job"}
    add({**query, "sql_fingerprint": "fp_q_mixed"}, plain=2, evidence=3)
    add({**query, "sql_fingerprint": "fp_q_evidence_only"}, plain=0, evidence=4)
    denial = {"event": "policy_denied", "client": "claude_ai", "policy_rule": "contract.uncontracted_column",
              "error_class": "uncontracted_column"}
    add({**denial, "denied_resource": "curated_mart.orders_daily.q_mixed_col"}, plain=3, evidence=4)
    add({**denial, "denied_resource": "curated_mart.orders_daily.q_evidence_col"}, plain=0, evidence=4)
    add({"event": "table_inspect", "client": "claude_ai", "table": "curated_mart.q_mixed_table", "found": False},
        plain=2, evidence=3)
    add({"event": "metric_lookup", "client": "claude_ai", "metric_query": "q_evidence_metric", "found": False},
        plain=0, evidence=3)
    rejected = {"event": "query_rejected", "client": "claude_ai", "actor_id": "actor-friction",
                "sql_fingerprint": "fp_q_friction", "error_class": "bytes_cap"}
    add(rejected, plain=2, evidence=3)
    add({**rejected, "actor_id": "actor-evidence-friction"}, plain=0, evidence=3)

    marked = _view(wh, f"SELECT COUNT(*) AS n FROM {TELEMETRY}.v_events` WHERE question_id = '{QID}'")
    assert marked == [{"n": 27}]
    recurring = {r["sql_fingerprint"]: r for r in _view(wh, f"SELECT * FROM {TELEMETRY}.v_recurring_queries`")}
    assert (recurring["fp_q_mixed"]["runs_28d"], recurring["fp_q_mixed"]["actors_28d"]) == (2, 2)
    assert "fp_q_evidence_only" not in recurring
    clusters = {r["target"]: r for r in _view(wh, f"SELECT * FROM {TELEMETRY}.v_demand_clusters`")}
    mixed = clusters["curated_mart.orders_daily.q_mixed_col"]
    assert (mixed["denial_count_28d"], mixed["distinct_actors_28d"]) == (3, 3)
    assert "curated_mart.orders_daily.q_evidence_col" not in clusters
    assert "fp_q_evidence_only" not in clusters
    gaps = {r["requested_target"]: r for r in _view(wh, f"SELECT * FROM {TELEMETRY}.v_metric_and_table_gaps`")}
    assert (gaps["curated_mart.q_mixed_table"]["attempts"], gaps["curated_mart.q_mixed_table"]["unique_actors"]) == (2, 2)
    assert "q_evidence_metric" not in gaps
    friction = {r["actor_id"]: r for r in _view(wh, f"SELECT * FROM {TELEMETRY}.v_friction_sessions`")}
    assert friction["actor-friction"]["failure_count"] == 2
    assert "actor-evidence-friction" not in friction


def test_a_throttled_list_questions_is_neither_a_gap_nor_friction_in_the_views(tmp_path, wh, events):
    """list_questions refused by actor_requests_per_minute logs query_rejected with question_id `list_questions`
    (schema-valid), so v_metric_and_table_gaps and v_friction_sessions leave it out; an ordinary run_query refusal
    still counts in both."""
    cfg = load(tmp_path)
    cfg = dataclasses.replace(
        cfg, limits=dataclasses.replace(cfg.limits, actor_requests_per_minute=1),
        questions_config=dataclasses.replace(cfg.questions_config, read_cache_s=0),  # every call reads, and is charged
    )
    rt = GatewayRuntime(cfg, bq_client=Scripted(wh))
    reader, querier = "a_" + "1" * 32, "a_" + "2" * 32
    with as_caller(MARKETING, actor=reader):
        rt.list_questions()
        for _ in range(2):
            with pytest.raises(ToolError, match=r"^Rate limit"):
                rt.list_questions()
    with as_caller(MARKETING, actor=querier):
        rt.run_query(f"SELECT order_date FROM {ORDERS} WHERE order_date = '2026-10-01' LIMIT 1")
        for _ in range(2):
            with pytest.raises(ToolError, match=r"^Rate limit"):
                rt.run_query(f"SELECT order_date FROM {ORDERS} WHERE order_date = '2026-10-01' LIMIT 1")
    rejected = [event for event in events if event["event"] == "query_rejected"]
    assert sorted((e["actor_id"], e.get("tool"), e.get("question_id")) for e in rejected) == [
        (reader, "list_questions", "list_questions")] * 2 + [(querier, None, None)] * 2
    for n, event in enumerate(rejected, 1):
        valid_telemetry(event)
        _insert(wh, n, event, question=False)
    gaps = _view(wh, f"SELECT * FROM {TELEMETRY}.v_metric_and_table_gaps` WHERE event = 'query_rejected'")
    assert [(row["attempts"], row["unique_actors"]) for row in gaps] == [(2, 1)]  # the run_query refusals alone
    friction = _view(wh, f"SELECT * FROM {TELEMETRY}.v_friction_sessions`")
    assert [(row["actor_id"], row["failure_count"]) for row in friction] == [(querier, 2)]


# --- refdesk inspect --------------------------------------------------------------------------------------------

def test_inspect_warns_about_questions_no_caller_can_use(tmp_path, capsys):
    long_span = {**example()["evidence"]["metrics"][1], "id": "long_span", "start_date": "2026-06-01",
                 "end_date": "2026-09-28", "max_rows": 100, "date_grain": "week"}
    del long_span["missing_dates"]
    by_channel = {**example()["evidence"]["metrics"][1], "id": "by_channel",
                  "filters": [{"column": "channel", "value": "email"}]}
    aov = {"id": "aov_daily", "title": "Average order value", "metric": "aov", "start_date": "2026-10-01",
           "end_date": "2026-10-14"}
    entries = (
        entry(id="q_unknowns", tables=["curated_mart.no_such_table"], metrics=["metric:commerce/no_such_metric"],
              related_gap_ids=["no-such-gap"], evidence=None),
        entry(id="q_resolved_gap", status="resolved", resolution=RESOLUTION, related_gap_ids=["gift-wrap"],
              evidence=None),
        entry(id="q_bad_evidence", evidence={"metrics": [aov, long_span, by_channel]}),
    )
    path = estate(tmp_path, *entries, gaps=[{"id": "gift-wrap", "status": "open", "tables": ["curated_mart.orders_daily"]}])
    with pytest.raises(SystemExit) as exc:
        cli.main(["inspect", "--config", str(path)])
    assert exc.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["questions"] == 3
    warnings = [w for w in payload["warnings"] if w.startswith("questions.yaml")]
    expected = [
        "entry `q_unknowns` names table `curated_mart.no_such_table`, which is not exactly one declared table.",
        "entry `q_unknowns` names metric `metric:commerce/no_such_metric`, which is not exactly one declared metric.",
        "entry `q_unknowns` names gap `no-such-gap`, which gaps.yaml does not have.",
        "entry `q_resolved_gap` is resolved but its gap `gift-wrap` is still open in gaps.yaml",
        "entry `q_bad_evidence` evidence metric `aov_daily` names `aov`, which is not a valid executable metric.",
        "entry `q_bad_evidence` evidence metric `long_span` spans 120 days; `bigquery.limits.max_partition_span_days` "
        "is 90",
        "entry `q_bad_evidence` evidence metric `by_channel` is not a valid run_metric request",
    ]
    assert len(warnings) == len(expected), warnings
    for warning, fragment in zip(warnings, expected):
        assert fragment in warning, (fragment, warnings)
    # the shipped example inspects clean
    with pytest.raises(SystemExit):
        cli.main(["inspect", "--config", str(ACME_DIR / "gateway.yaml")])
    clean = json.loads(capsys.readouterr().out)
    assert clean["questions"] == 1 and not [w for w in clean["warnings"] if "questions.yaml" in w]


# --- DuckDB end to end ------------------------------------------------------------------------------------------

def _raw_daily(wh, country: str | None) -> list[tuple[str, Decimal]]:
    where = f"AND country = '{country}'" if country else ""
    sql = (f"SELECT order_date, SUM(net_revenue_eur) AS v FROM {ORDERS} WHERE order_date BETWEEN '2026-09-26' AND "
           f"'2026-10-14' {where} GROUP BY order_date ORDER BY order_date")
    return [(row["order_date"].isoformat(), Decimal(row["v"])) for row in wh.query(sql).result()]


def test_get_question_on_the_eval_warehouse(wh):
    rt = GatewayRuntime(load_gateway_config(ACME_DIR / "gateway.yaml"), bq_client=wh)
    expected = {"zz_daily_revenue": _raw_daily(wh, "ZZ"), "total_daily_revenue": _raw_daily(wh, None)}
    assert len(expected["zz_daily_revenue"]) == 19
    wh.attach_logging()
    try:
        with wh.sink_scope():
            for n, group in enumerate((MARKETING, ANALYTICS)):
                with as_caller(group, actor=f"evidence-reader-{n}"):
                    result = rt.get_question(QID)
                assert result["evidence_status"] == "ran"
                for metric in result["evidence"]["metrics"]:
                    assert (metric["status"], metric["truncated"], metric["total_rows"]) == ("ok", False, 19)
                    assert metric["data_as_of_utc"] == "2026-10-16T09:00:00+00:00"
                    got = [(r["date_bucket"], Decimal(r["metric_value"])) for r in metric["rows"]]
                    assert got == expected[metric["id"]]
            with as_caller(PRIVACY):
                unknown(rt)
            for n in range(2):  # the same query run directly is demand
                with as_caller(MARKETING, actor=f"direct-reader-{n}"):
                    rt.run_metric("metric:commerce/net_revenue", "2026-09-26", "2026-10-14", date_grain="day",
                                  filters=[{"column": "country", "values": ["ZZ"]}], max_rows=25)
    finally:
        wh.detach_logging()
    stamped = _view(wh, f"SELECT event, COUNT(*) AS n FROM {TELEMETRY}.v_events` WHERE question_id = '{QID}' "
                        "GROUP BY event")
    assert stamped == [{"event": "query", "n": 4}]
    recurring = _view(wh, f"SELECT runs_28d, actors_28d FROM {TELEMETRY}.v_recurring_queries` "
                          "WHERE sql_fingerprint IN (SELECT sql_fingerprint FROM "
                          f"{TELEMETRY}.v_events` WHERE question_id = '{QID}')")
    assert recurring == [{"runs_28d": 2, "actors_28d": 2}]  # the four evidence runs are not counted
    assert wh.faults == []


# --- Review fixes (v0.5 PR 1, round 1) ----------------------------------------------------------------------------

class _ViewsBeforeQuestionId:
    """BigQuery over a `v_events` older than `question_id`: a query naming the column is refused as BigQuery refuses
    it; any other query answers no rows."""

    def query(self, sql, job_config=None, **_):
        if "question_id" in sql:
            raise BadRequest("Unrecognized name: question_id at [6:15]; reason: invalidQuery, location: query")
        return SimpleNamespace(result=lambda *args, **kwargs: iter(()))


def test_telemetry_evidence_on_views_without_question_id_names_the_refresh(tmp_path):
    fb = FeedbackInput(feedback_id="fb_0123456789abcdef", kind="question", urgency="low",
                       summary="Net revenue for ZZ looks off.", stuck_metric="net_revenue")
    with pytest.raises(evidence.EvidenceUnavailable, match=r"older Refdesk version \(missing column `question_id`\)"):
        evidence.fetch_telemetry_evidence(_ViewsBeforeQuestionId(), load(tmp_path), fb, NOW)


def test_failed_evidence_runs_never_raise_a_ticket_priority(tmp_path, wh, events):
    cfg = load(tmp_path)
    rt = GatewayRuntime(cfg, bq_client=Scripted(wh, scanned=6 * GIB))  # over the 5 GiB cap: every run is refused
    for n in range(5):
        with as_caller(MARKETING, actor=f"actor-evidence-{n}"):
            assert statuses(rt.get_question(QID)) == [("unavailable", "byte_budget")] * 2
    with as_caller(MARKETING, actor="actor-plain"), pytest.raises(ToolError, match="Query rejected"):
        rt.run_metric("net_revenue", "2026-10-01", "2026-10-07")
    refused = [e for e in events if e["event"] == "query_rejected"]
    assert len(refused) == 11 and sum(e.get("question_id") == QID for e in refused) == 10
    for n, event in enumerate(refused):
        _insert(wh, 900 + n, event, question=False)  # each event as the gateway logged it
    fb = FeedbackInput(feedback_id="fb_0123456789abcdef", kind="question", urgency="low",
                       summary="Net revenue for ZZ looks off.", stuck_metric="net_revenue")
    tel = evidence.fetch_telemetry_evidence(wh, cfg, fb, NOW)
    # Only the plain run_metric counts: five refused evidence runs would otherwise make this a P1 (>= 3 actors)
    assert (tel.unique_actors, tel.related_events_30d, tel.failed_query_count) == (1, 1, 1)
    assert triage._compute_priority(fb, tel) == "P3"


@pytest.mark.parametrize("outcome,first", [
    ({"errors": [gexc.InternalServerError("Backend error reading the result.")]}, ("unavailable", "error")),
    ({}, ("ok", None)),  # answered, but no billed bytes reported
    ({"submit_errors": [gexc.ServiceUnavailable("Backend unavailable.")]}, ("unavailable", "error")),  # no job handle
], ids=["row_fetch_error", "unreported_bill", "no_job_handle"])
def test_an_indeterminate_job_keeps_its_whole_reservation(tmp_path, wh, outcome, first):
    cfg = load(tmp_path, three_metrics())
    allowance = cfg.limits.max_bytes_billed
    assert allowance == 5 * GIB
    # BigQuery may still bill such a job up to its maximum_bytes_billed (the whole allowance), so all of it stays
    # reserved, however small the 1 GiB dry run: the next two metrics have nothing left and start nothing.
    bq = Scripted(wh, scanned=GIB, billed=[UNREPORTED], cache_hit=False, **outcome)
    with as_caller(MARKETING):
        result = GatewayRuntime(cfg, bq_client=bq).get_question(QID)
    assert statuses(result) == [first, ("unavailable", "byte_budget"), ("unavailable", "byte_budget")]
    assert [job.config.maximum_bytes_billed for job in bq.jobs] == [allowance] and len(bq.dry_runs) == 1


@pytest.mark.parametrize("billed", [UNREPORTED, 0], ids=["unreported", "running_job_reports_zero"])
def test_a_timed_out_job_keeps_its_whole_reservation(tmp_path, wh, billed):
    cfg = load(tmp_path)
    allowance = cfg.limits.max_bytes_billed
    # Still RUNNING at its timeout: whatever it reports so far is not its final bill
    bq = Scripted(wh, scanned=0, delays=[30.0], billed=[billed])
    left = refdesk.server.ByteAllowance(allowance - GIB)  # a job's cap is what is left, never more
    with as_caller(MARKETING):
        with pytest.raises(ToolError, match="did not finish in the time left"):
            GatewayRuntime(cfg, bq_client=bq).run_metric(
                "net_revenue", "2026-10-01", "2026-10-07", deadline_monotonic=time.monotonic() + 0.3,
                byte_allowance=left, skip_throttle=True,
            )
    assert bq.jobs[0].config.maximum_bytes_billed == allowance - GIB and left.remaining == 0
    wait_for(lambda: bq.jobs[0].cancelled)
    # A bill BigQuery reports releases the rest of the reservation
    bq = Scripted(wh, billed=[7 * MIB])
    left = refdesk.server.ByteAllowance(allowance)
    with as_caller(MARKETING):
        GatewayRuntime(cfg, bq_client=bq).run_metric(
            "net_revenue", "2026-10-01", "2026-10-07", deadline_monotonic=time.monotonic() + 30, byte_allowance=left,
            skip_throttle=True,
        )
    assert left.remaining == allowance - 7 * MIB


@pytest.mark.parametrize("job,charged", [
    (SimpleNamespace(state="DONE", total_bytes_billed=7 * MIB, cache_hit=False), 7 * MIB),
    (SimpleNamespace(state="DONE", total_bytes_billed=None, cache_hit=True), 0),
    (SimpleNamespace(state="DONE", total_bytes_billed=None, cache_hit=False), 64 * MIB),
    (SimpleNamespace(state="RUNNING", total_bytes_billed=0, cache_hit=False), 64 * MIB),
    (SimpleNamespace(state="PENDING", total_bytes_billed=None, cache_hit=True), 64 * MIB),
    (SimpleNamespace(total_bytes_billed=0, cache_hit=True), 64 * MIB),  # no state reported
    (None, 64 * MIB),  # no job handle
], ids=["done_billed", "done_cache_hit", "done_unreported", "running_zero", "pending_cache_hit", "no_state",
        "no_handle"])
def test_only_a_finished_job_releases_its_reservation(job, charged):
    allowance = refdesk.server.ByteAllowance(100 * MIB)
    allowance.charge_job(job, 64 * MIB)
    assert allowance.remaining == 100 * MIB - charged


def test_refusals_and_cache_hits_spend_nothing(tmp_path, wh):
    cfg = load(tmp_path, three_metrics())
    allowance = cfg.limits.max_bytes_billed
    # A BigQuery cache hit that reports no billed bytes is free: each job may still bill the whole allowance.
    bq = Scripted(wh, scanned=2 * GIB, billed=[UNREPORTED] * 3, cache_hit=True)
    with as_caller(MARKETING):
        assert statuses(GatewayRuntime(cfg, bq_client=bq).get_question(QID)) == [("ok", None)] * 3
    assert [job.config.maximum_bytes_billed for job in bq.jobs] == [allowance] * 3
    # A dry run refused before any job spends nothing either: the next metric still has the whole allowance.
    bq = Scripted(wh, scanned=6 * GIB)
    with as_caller(MARKETING):
        assert statuses(GatewayRuntime(cfg, bq_client=bq).get_question(QID)) == [("unavailable", "byte_budget")] * 3
    assert bq.jobs == [] and len(bq.dry_runs) == 3


def test_a_slow_dry_run_waits_only_for_the_time_left(tmp_path, wh, monkeypatch, events):
    monkeypatch.setattr(refdesk.server, "QUESTION_EVIDENCE_DEADLINE_S", 1.0)
    bq = Scripted(wh, dry_delay=5.0)
    rt = GatewayRuntime(load(tmp_path), bq_client=bq)
    started = time.monotonic()
    with as_caller(MARKETING):
        result = rt.get_question(QID)
    assert time.monotonic() - started < 2.5  # not the 5 s the dry run would take
    assert statuses(result) == [("unavailable", "deadline")] * 2
    assert bq.jobs == [] and len(bq.dry_runs) == 1  # the second starts nothing once the deadline has passed
    (asked,) = bq.dry_kwargs
    assert 0 < asked["timeout"] <= 1.0 and 0 < asked["retry"].timeout <= 1.0
    assert asked["job_retry"] is None  # the client's own ten-minute resubmission loop is off
    (timeout,) = [e for e in events if e["event"] == "query_error"]
    assert timeout["error_class"] == "timeout" and timeout["question_id"] == QID


def test_a_slow_freshness_read_waits_only_for_the_time_left(tmp_path, wh, monkeypatch):
    monkeypatch.setattr(refdesk.server, "QUESTION_EVIDENCE_DEADLINE_S", 1.0)
    bq = Scripted(wh, metadata_delay=5.0)
    rt = GatewayRuntime(load(tmp_path), bq_client=bq)
    started = time.monotonic()
    with as_caller(MARKETING):
        result = rt.get_question(QID)
    assert time.monotonic() - started < 2.5  # not the 5 s the metadata read would take
    # The job had answered: its refresh time is unknown, the answer kept; the second metric found no time left.
    assert statuses(result) == [("ok", None), ("unavailable", "deadline")]
    first = result["evidence"]["metrics"][0]
    assert first["rows"] and first["data_as_of_utc"] is None
    assert bq.metadata_kwargs and all(
        0 < asked["timeout"] <= 1.0 and 0 < asked["retry"].timeout <= 1.0 for asked in bq.metadata_kwargs
    )
    # Without a deadline a read keeps TABLE_METADATA_TIMEOUT_S
    bq = Scripted(wh)
    with as_caller(MARKETING):
        GatewayRuntime(load(tmp_path / "plain"), bq_client=bq).run_metric("net_revenue", "2026-10-01", "2026-10-07")
    assert [asked["timeout"] for asked in bq.metadata_kwargs] == [refdesk.server.TABLE_METADATA_TIMEOUT_S]


def test_strict_profile_hides_questions_on_tables_without_a_column_contract(tmp_path, wh):
    sessions = entry(id="q_sessions", tables=["curated_mart.web_sessions_daily"], metrics=None, evidence=None)
    cfg = load(tmp_path, entry(), sessions)
    uncontracted = tuple(
        dataclasses.replace(t, columns=()) if t.table == "web_sessions_daily" else t for t in cfg.tables
    )
    assert uncontracted != cfg.tables
    loose = dataclasses.replace(cfg, tables=uncontracted)
    strict = dataclasses.replace(
        loose, strict_flat_schema=True, limits=dataclasses.replace(cfg.limits, result_cache_s=0),
    )
    rt = GatewayRuntime(loose, bq_client=Scripted(wh))
    with as_caller(MARKETING):
        assert [s["id"] for s in rt.list_questions()] == [QID, "q_sessions"]
        assert rt.get_question("q_sessions")["evidence_status"] == "none_declared"
    rt = GatewayRuntime(strict, bq_client=Scripted(wh))
    with as_caller(MARKETING):
        assert [s["id"] for s in rt.list_questions()] == [QID]  # the strict profile never serves that table
        unknown(rt, "q_sessions")
        assert rt.get_question(QID, run_evidence=False)["id"] == QID  # a contracted table's question stays


@pytest.mark.parametrize("version", VERSIONS)
def test_wide_scalar_evidence_becomes_unavailable_until_the_result_fits(tmp_path, version):
    scalars = [
        {"id": f"total_{n}", "title": f"Net revenue, part {n}", "metric": "metric:commerce/net_revenue",
         "start_date": f"2026-10-0{1 + n}", "end_date": "2026-10-14"}
        for n in range(3)
    ]
    item = entry()
    item["evidence"]["metrics"] = scalars
    wide = [{"metric_value": "x" * 15_000, "_refdesk_matched_rows": 3}]
    bq = FakeBQClient(rows=wide, referenced_tables=[ORDERS_REF])
    with http_gateway(load(tmp_path, item), bq) as gw:
        reply = Wire(gw.client, version).call("get_question", {"question_id": QID})
        content = structured(reply)
    assert result_bytes(reply.message["result"]) <= MAX_RESULT_BYTES
    metrics = content["evidence"]["metrics"]
    assert [m["id"] for m in metrics] == [s["id"] for s in scalars]  # authored content is never dropped
    assert content["prompt"] == item["prompt"] and content["evidence"]["facts"] == item["evidence"]["facts"]
    answered = [m for m in metrics if m["status"] == "ok"]
    capped = [m for m in metrics if m["status"] == "unavailable"]
    assert answered and capped and all(m["value"] == "x" * 15_000 for m in answered)
    for m, authored in zip(metrics, scalars):
        assert {k: m[k] for k in authored} == authored and m["run_at_utc"]
        if m["status"] == "unavailable":
            assert m["reason"] == "response_size_cap" and "value" not in m and "data_as_of_utc" not in m


@pytest.mark.parametrize("field,value", [
    ("audience_groups", ["group:default/marketing", "ghp_" + "a" * 36]),
    ("owner", "Bearer " + "a" * 24),
])
def test_group_names_are_screened_for_secrets(field, value):
    with pytest.raises(ValueError, match=rf"invalid at entries/0/{field}.*appears to contain a secret or token"):
        _q().parse_questions(doc(entry(**{field: value})))


def test_group_names_may_be_group_addresses():
    address = "marketing-team@acme.example"
    (question,) = _q().parse_questions(doc(entry(owner=address, audience_groups=[address, MARKETING])))
    assert question.owner == address and question.audience_groups == (address, MARKETING)
    with pytest.raises(ValueError, match=r"invalid at entries/0/who_can_answer: it appears to contain an email"):
        _q().parse_questions(doc(entry(who_can_answer=address)))


@pytest.mark.parametrize("hidden", [
    "jan\u200b@acme.example",   # a zero-width space before the @
    "jan\u00ad@acme.example",   # a soft hyphen
    "jan\uff20acme.example",    # a fullwidth @
    "\uff4a\uff41\uff4e@acme.example",  # fullwidth letters
    "jan\ufe0f@acme.example",   # a variation selector
    "jan\ufe00@acme.example",   # another
    "jan\u034f@acme.example",   # a combining grapheme joiner
    "jan\u3164@acme.example",   # a Hangul filler (NFKC folds it to U+1160)
    "jan\uffa0@acme.example",   # the halfwidth Hangul filler
    "jan\U000e0100@acme.example",  # a supplementary variation selector
    "jan\U000e01ef@acme.example",  # the last of them
    "jan\u17b4@acme.example",   # a Khmer inherent vowel
    "jan\u180b@acme.example",   # a Mongolian free variation selector
    "jan\u206a@acme.example",   # a deprecated format control
    "jan\u2065@acme.example",   # unassigned, but default-ignorable
    "jan\ufff9@acme.example",   # an interlinear annotation anchor
])
def test_an_email_cannot_hide_behind_invisible_or_fullwidth_characters(hidden):
    with pytest.raises(ValueError, match=r"invalid at entries/0/who_can_answer: it appears to contain an email"):
        _q().parse_questions(doc(entry(who_can_answer=f"Ask {hidden}")))


@pytest.mark.parametrize("invisible", ["\U000e0100", "\U000e01ef", "\u17b4", "\u180b", "\u206a", "\ufff9"])
def test_invisible_characters_never_hide_an_email_or_a_secret(invisible):
    assert _q()._screened(f"jan{invisible}@acme.example") == "jan@acme.example"
    token = "ghp_" + "a" * 18 + invisible + "a" * 18
    with pytest.raises(ValueError, match=r"invalid at entries/0/who_can_answer: it appears to contain a secret"):
        _q().parse_questions(doc(entry(who_can_answer=f"Use {token}")))


def test_every_format_character_is_invisible_to_the_screens():
    from refdesk.wire import INVISIBLE_CHARACTERS

    stripped = {chr(c) for c in range(0x110000) if INVISIBLE_CHARACTERS.fullmatch(chr(c))}
    format_characters = {chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf"}
    assert not format_characters - stripped
    # Beyond them only marks that render as nothing, the Hangul fillers and unassigned code points: no visible text
    fillers = {"\u115f", "\u1160", "\u3164", "\uffa0"}
    assert {unicodedata.category(ch) for ch in stripped - format_characters - fillers} <= {"Mn", "Cn"}
    visible = "jan\u00e9 \U0001f4c8 \u0915\u094d\u0937"  # accented Latin, an emoji, a Devanagari conjunct
    assert INVISIBLE_CHARACTERS.sub("", visible) == visible


def test_evidence_carries_run_metrics_note_and_stale(tmp_path, wh):
    no_match = {"id": "qq_total", "title": "Net revenue for country QQ", "metric": "metric:commerce/net_revenue",
                "start_date": "2026-10-01", "end_date": "2026-10-14", "filters": [{"column": "country", "value": "QQ"}]}
    item = entry(evidence={"metrics": [example()["evidence"]["metrics"][1], no_match]})
    cfg = load(tmp_path, item)
    # an hourly SLA on orders_daily, so run_metric decides `stale` (the eval warehouse reports its refresh time)
    hourly = tuple(dataclasses.replace(t, freshness="1h") if t.table == "orders_daily" else t for t in cfg.tables)
    assert hourly != cfg.tables
    rt = GatewayRuntime(dataclasses.replace(cfg, tables=hourly), bq_client=Scripted(wh))
    with as_caller(MARKETING):
        result = rt.get_question(QID)
        plain = rt.run_metric("metric:commerce/net_revenue", "2026-10-01", "2026-10-14",
                              filters=[{"column": "country", "value": "QQ"}])
    assert statuses(result) == [("ok", None), ("ok", None)]
    shown = result["evidence"]["metrics"][1]
    assert shown["note"] == plain["note"] == refdesk.server.METRIC_NO_MATCH_NOTE and shown["value"] is None
    for key in ("note", "stale"):
        assert (key in shown) == (key in plain) and shown.get(key) == plain.get(key)
    assert isinstance(plain["stale"], bool)  # decided, and passed on with the evidence


def test_inspect_warns_about_a_dated_series_cut_by_max_rows(tmp_path, capsys):
    def series(metric_id, grain, start, end, max_rows, **extra):
        return {"id": metric_id, "title": f"Net revenue by {grain}", "metric": "metric:commerce/net_revenue",
                "start_date": start, "end_date": end, "date_grain": grain, "max_rows": max_rows, **extra}

    cut = [
        series("daily_75", "day", "2026-08-01", "2026-10-14", 50),          # 75 days
        series("weekly_10", "week", "2026-08-05", "2026-10-11", 9),         # Wed Aug 5 .. Sun Oct 11: 10 ISO weeks
        series("monthly_3", "month", "2026-08-31", "2026-10-01", 2),        # Aug, Sep, Oct
    ]
    whole = [
        series("weekly_fits", "week", "2026-08-03", "2026-10-11", 10),      # Mon Aug 3 .. Sun Oct 11: 10 weeks
        series("grouped", "day", "2026-08-01", "2026-10-14", 5, group_by=["country"]),  # groups: not a series count
        series("daily_fits", "day", "2026-10-01", "2026-10-14", 14),
    ]
    path = estate(tmp_path, entry(evidence={"metrics": cut}), entry(id="q_whole", evidence={"metrics": whole}))
    with pytest.raises(SystemExit):
        cli.main(["inspect", "--config", str(path)])
    warnings = [w for w in json.loads(capsys.readouterr().out)["warnings"] if w.startswith("questions.yaml")]
    assert warnings == [
        f"questions.yaml entry `{QID}` evidence metric `{metric_id}` covers {buckets} {grain} buckets but returns at "
        f"most {cap} rows, so its series is cut (`truncated`) whenever more of them hold data; raise `max_rows` (and "
        "`bigquery.limits.max_rows`) or shorten the range."
        for metric_id, buckets, grain, cap in (("daily_75", 75, "day", 50), ("weekly_10", 10, "week", 9),
                                               ("monthly_3", 3, "month", 2))
    ]


@pytest.mark.parametrize("written,shown", [
    ("10:30", "`10:30` is the number 630"),
    ("12:30:45", "`12:30:45` is the number 45045"),
    ("010", "`010` is the number 8"),
    ("0x1F", "`0x1F` is the number 31"),
    ("0b101", "`0b101` is the number 5"),
    ("1_000", "`1_000` is the number 1000"),
    ("1_0.5", "`1_0.5` is the number 10.5"),
    ("007.50", "`007.50` is the number 7.5"),
    ("00.5", "`00.5` is the number 0.5"),
])
def test_yaml_11_number_forms_must_be_quoted(tmp_path, written, shown):
    item = entry()
    item["evidence"]["tables"][0]["rows"][0][1] = "PLACEHOLDER_CELL"
    text = yaml.safe_dump(json.loads(json.dumps(doc(item))), allow_unicode=True, sort_keys=False)
    assert text.count("PLACEHOLDER_CELL") == 1
    with pytest.raises(ValueError, match=rf"^questions\.yaml: line \d+, column \d+: {re.escape(shown)} in YAML 1\.1, "
                                         r"not the text written; quote this value, or write the number in plain "
                                         r"decimal\.$"):
        load(tmp_path / "cell", text=text.replace("PLACEHOLDER_CELL", written))
    # quoted, it is the text written
    (question,) = load(tmp_path / "quoted", text=text.replace("PLACEHOLDER_CELL", f'"{written}"')).questions
    assert question.evidence_tables[0]["rows"][0][1] == written


def test_an_octal_issue_number_is_refused(tmp_path):
    text = yaml.safe_dump(json.loads(json.dumps(doc(entry()))), allow_unicode=True, sort_keys=False)
    assert text.count("issue: 112\n") == 1
    with pytest.raises(ValueError, match=r"`0112` is the number 74 in YAML 1\.1.*quote this value"):
        load(tmp_path / "octal", text=text.replace("issue: 112\n", "issue: 0112\n"))
    assert load(tmp_path / "decimal", text=text).questions[0].issue == 112  # plain decimal and floats still load


def test_a_changed_questions_yaml_is_a_config_change_for_spec_check(tmp_path):
    base = load(tmp_path)
    assert spec_mod._semantic_diff({}, base, dataclasses.replace(base, questions=()), None) == ["changed:questions"]
    window = dataclasses.replace(base.questions_config, resolved_window_days=7)
    head = dataclasses.replace(base, questions_config=window)
    assert spec_mod._semantic_diff({}, base, head, None) == ["changed:questions_config"]


def test_project_map_cannot_take_a_question_past_the_budget(tmp_path, monkeypatch):
    q = _q()
    mapped = {"bigquery": {"project_map": {"acme-analytics": "acme-analytics-staging-eu1"}}}  # 12 characters longer

    def budget_entry(text: str) -> dict[str, Any]:
        return entry(tables=["acme-analytics.curated_mart.orders_daily"], prompt=CJK * 300,
                     evidence={"facts": facts_of(text)})

    def size(item: dict[str, Any]) -> int:
        with monkeypatch.context() as patch:
            patch.setattr(q, "MAX_AUTHORED_BYTES", 10**9)
            (question,) = q.parse_questions(doc(item), issue_repo=ISSUE_REPO)
        return q.authored_bytes(question, ISSUE_REPO)

    low, high = 0, 1920  # the most CJK that fits, then ASCII up to the last byte
    while high - low > 1:
        middle = (low + high) // 2
        low, high = (middle, high) if size(budget_entry(CJK * middle)) <= AUTHORED_LIMIT else (low, middle)
    fitting = CJK * low + "a" * ((AUTHORED_LIMIT - size(budget_entry(CJK * low))) // 2)
    assert AUTHORED_LIMIT - 2 < size(budget_entry(fitting)) <= AUTHORED_LIMIT  # it loads as written
    assert load(tmp_path / "plain", budget_entry(fitting)).questions
    with pytest.raises(ValueError, match=r"question `q_orders_zz_country_spike` takes \d+ bytes .* 24 bytes per "
                                         r"character"):
        load(tmp_path / "mapped", budget_entry(fitting), gateway=mapped)


def test_a_decision_dated_tomorrow_in_utc_is_listed(tmp_path, frozen):
    tomorrow = (NOW.date() + dt.timedelta(days=1)).isoformat()
    item = entry(status="resolved", resolution={**RESOLUTION, "decided_at": tomorrow})
    rt = GatewayRuntime(load(tmp_path, item), bq_client=FakeBQClient(rows=[]))
    with as_caller(MARKETING):
        assert [s["id"] for s in rt.list_questions("resolved")] == [QID]
        assert [s["id"] for s in rt.list_questions("all")] == [QID]
    q = _q()
    (question,) = rt.config.questions
    assert q.within_resolved_window(question, NOW.date(), 30)
    assert not q.within_resolved_window(question, NOW.date() + dt.timedelta(days=31), 30)


def test_a_slow_result_page_waits_only_for_the_time_left(tmp_path, wh, monkeypatch):
    monkeypatch.setattr(refdesk.server, "QUESTION_EVIDENCE_DEADLINE_S", 1.0)
    bq = Scripted(wh, page_delay=0.3)  # each row after the first comes 0.3 s later, as page by page
    rt = GatewayRuntime(load(tmp_path), bq_client=bq)
    started = time.monotonic()
    with as_caller(MARKETING):
        result = rt.get_question(QID)
    assert time.monotonic() - started < 2.0  # not the 5 s its 19 rows would take
    assert statuses(result) == [("unavailable", "deadline"), ("unavailable", "deadline")]
    assert bq.jobs[0].result_kwargs["page_size"] == 25  # its max_rows, asked for in one page
    wait_for(lambda: bq.jobs[0].cancelled)


def test_a_slow_cancel_never_holds_the_caller(tmp_path, wh, monkeypatch):
    monkeypatch.setattr(refdesk.server, "QUESTION_EVIDENCE_DEADLINE_S", 1.0)
    bq = Scripted(wh, delays=[30.0], cancel_delay=2.0)
    rt = GatewayRuntime(load(tmp_path), bq_client=bq)
    started = time.monotonic()
    with as_caller(MARKETING):
        result = rt.get_question(QID)
    assert time.monotonic() - started < 2.0  # not the deadline plus the 2 s cancel
    assert statuses(result) == [("unavailable", "deadline"), ("unavailable", "deadline")]
    wait_for(lambda: bq.jobs[0].cancelled)  # still requested, once, in the background
    assert bq.jobs[0].cancel_kwargs == {"timeout": 1.0, "retry": None}


def test_a_stalled_next_result_page_never_holds_the_caller(tmp_path, wh, monkeypatch):
    # A finished job whose first page holds 1 of its 19 rows and a page token, as BigQuery may answer however large
    # the page size asked for; the real RowIterator fetches the next page with an HTTP timeout of at least 120 s.
    monkeypatch.setattr(refdesk.server, "QUESTION_EVIDENCE_DEADLINE_S", 0.5)
    http = _HeldPages(hold_s=3.0)
    bq = _ShortFirstPage(wh, http)
    rt = GatewayRuntime(load(tmp_path), bq_client=bq)
    try:
        started = time.monotonic()
        with as_caller(MARKETING):
            result = rt.get_question(QID)
        elapsed = time.monotonic() - started
    finally:
        http.released.set()
    assert elapsed < 1.5, f"waited {elapsed:.2f}s on the stalled page"  # not the 3 s it was held
    assert statuses(result) == [("unavailable", "deadline"), ("unavailable", "deadline")]
    assert http.timeouts and all(timeout >= 120 for timeout in http.timeouts)
    wait_for(lambda: bq.jobs[0].cancelled)


class _ByShape(FakeBQClient):
    """FakeBQClient answering a grouped metric query (GROUP BY) with `grouped` rows and any other with `scalar`."""

    def __init__(self, grouped: list[dict[str, Any]], scalar: list[dict[str, Any]], **kwargs: Any):
        super().__init__(rows=scalar, **kwargs)
        self._grouped, self._scalar = grouped, scalar

    def query(self, sql: str, job_config=None, **kwargs):
        self._rows = self._grouped if "GROUP BY" in sql else self._scalar
        return super().query(sql, job_config=job_config, **kwargs)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_long_series_survives_beside_a_wide_value(tmp_path, version):
    series = {"id": "by_country", "title": "Net revenue by country", "metric": "metric:commerce/net_revenue",
              "start_date": "2026-10-01", "end_date": "2026-10-14", "date_grain": "day", "group_by": ["country"],
              "max_rows": 20}
    scalars = [
        {"id": f"total_{n}", "title": f"Net revenue, part {n}", "metric": "metric:commerce/net_revenue",
         "start_date": f"2026-10-0{1 + n}", "end_date": "2026-10-14"}
        for n in range(2)
    ]
    item = entry()
    item["evidence"]["metrics"] = [series, *scalars]
    grouped = [
        {"date_bucket": "2026-10-01", "country": "c" * 1_200 + f"{i:02d}", "metric_value": 1.5} for i in range(20)
    ]
    wide = [{"metric_value": "x" * 18_500, "_refdesk_matched_rows": 3}]
    bq = _ByShape(grouped, wide, referenced_tables=[ORDERS_REF])
    with http_gateway(load(tmp_path, item), bq) as gw:
        reply = Wire(gw.client, version).call("get_question", {"question_id": QID})
        content = structured(reply)
    assert result_bytes(reply.message["result"]) <= MAX_RESULT_BYTES
    kept, first, second = content["evidence"]["metrics"]
    # The two wide values cannot both fit even without rows: one goes, and the series keeps the rows that fit.
    assert kept["status"] == "ok" and kept["truncated"] is True and 0 < len(kept["rows"]) < 20
    assert [first["status"], second["status"]] == ["ok", "unavailable"] and first["value"] == "x" * 18_500
    assert second["reason"] == "response_size_cap" and second["id"] == "total_1"
