"""get_question's evidence and answers deadlines with the real google-cloud-bigquery client, over a local stub of the BigQuery REST
API. The fakes elsewhere replace `Client.query`, so they never run the library's own resubmission loop (`job_retry`,
ten minutes by default) that a failing dry run would otherwise sit in, long past the deadline, nor its own HTTP
timeouts: a `getQueryResults` poll waits at least 120 s, and the lookup after a duplicate-job conflict uses its own
retry and timeout, whatever the caller passed."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from google.api_core.client_options import ClientOptions
from google.auth.credentials import AnonymousCredentials
from google.cloud import bigquery
from test_questions import MARKETING, QID, as_caller, load, statuses

import refdesk.server
from refdesk.server import GatewayRuntime

UNAVAILABLE = {"error": {"code": 503, "message": "Backend error.", "errors": [{"reason": "backendError"}]}}


class _Handler(BaseHTTPRequestHandler):
    """Every `jobs.insert` (only dry runs get that far) fails: 503 `backendError`, or no answer until the test ends."""

    protocol_version = "HTTP/1.1"
    server: _Stub

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with self.server.lock:
            self.server.inserts += 1
        if self.server.mode == "stall":
            self.server.released.wait(30)
            return
        body = json.dumps(UNAVAILABLE).encode()
        try:
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:  # the client gave up first
            pass


class _Stub(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, mode: str):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.mode, self.inserts, self.lock, self.released = mode, 0, threading.Lock(), threading.Event()


@pytest.fixture
def stub(request):
    server = _Stub(request.param)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.released.set()
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("stub", ["unavailable", "stall"], indirect=True)
def test_a_failing_dry_run_stops_at_the_deadline_with_the_real_client(tmp_path, stub, monkeypatch):
    monkeypatch.setattr(refdesk.server, "QUESTION_EVIDENCE_DEADLINE_S", 1.0)
    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 1.0)  # the answers read fails here first, as fast
    client = bigquery.Client(
        project="acme-analytics-mcp", credentials=AnonymousCredentials(), location="EU",
        client_options=ClientOptions(api_endpoint=f"http://127.0.0.1:{stub.server_port}"),
    )
    rt = GatewayRuntime(load(tmp_path), bq_client=client)
    outcome: dict[str, Any] = {}

    def ask() -> None:
        with as_caller(MARKETING):
            outcome["result"] = rt.get_question(QID)

    started = time.monotonic()
    caller = threading.Thread(target=ask, daemon=True)  # a daemon: without the bound it resubmits for ten minutes
    caller.start()
    caller.join(10)
    assert not caller.is_alive(), f"still resubmitting the dry run after 10 s ({stub.inserts} sent)"
    assert time.monotonic() - started < 4.0
    assert statuses(outcome["result"]) == [("unavailable", "deadline"), ("unavailable", "deadline")]
    assert outcome["result"]["runtime_state"] == "answers_unavailable"  # never resubmitted past its own deadline
    assert stub.inserts >= 1


class _JobsHandler(BaseHTTPRequestHandler):
    """A BigQuery that accepts every job and then never answers its poll (`poll`), or reports every new job as a
    duplicate and never answers the lookup (`conflict`). Cancels are answered and counted."""

    protocol_version = "HTTP/1.1"
    server: _JobsStub

    def log_message(self, *args: Any) -> None:
        pass

    def _reply(self, code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:  # the client gave up first
            pass

    def do_POST(self) -> None:
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path.split("?")[0].endswith("/cancel"):
            self.server.cancels.set()
            self._reply(200, {"job": {"jobReference": {"projectId": "acme-analytics-mcp", "jobId": "x"},
                                      "status": {"state": "DONE"}}})
            return
        with self.server.lock:
            self.server.inserts += 1
        if self.server.mode == "conflict":
            self._reply(409, {"error": {"code": 409, "message": "Already Exists: Job",
                                        "errors": [{"reason": "duplicate"}]}})
            return
        self._reply(200, {**request, "status": {"state": "RUNNING"}})

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        with self.server.lock:
            self.server.gets.append(path)
        if self.server.mode == "poll" and "/queries/" not in path:  # a job reload: still running
            self._reply(200, {"jobReference": {"projectId": "acme-analytics-mcp", "jobId": path.rsplit("/", 1)[-1],
                                               "location": "EU"},
                              "configuration": {"query": {"query": "SELECT 1"}}, "status": {"state": "RUNNING"}})
            return
        self.server.released.wait(30)  # the poll (or the conflict's job lookup) never answers in time


class _JobsStub(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, mode: str):
        super().__init__(("127.0.0.1", 0), _JobsHandler)
        self.mode, self.inserts, self.gets, self.lock = mode, 0, [], threading.Lock()
        self.released, self.cancels = threading.Event(), threading.Event()


@pytest.fixture
def jobs_stub(request):
    server = _JobsStub(request.param)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.released.set()
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("jobs_stub", ["poll", "conflict"], indirect=True)
def test_a_stalled_answers_read_returns_by_the_wall_clock_deadline(tmp_path, jobs_stub, monkeypatch):
    """The library's own waits (a 120 s poll, the conflict lookup's retry) cannot hold an answers read past its
    deadline: the caller is answered within it, answers unavailable, and a job whose handle exists is cancelled."""
    monkeypatch.setattr(refdesk.server, "ANSWERS_READ_TIMEOUT_S", 1.0)
    client = bigquery.Client(
        project="acme-analytics-mcp", credentials=AnonymousCredentials(), location="EU",
        client_options=ClientOptions(api_endpoint=f"http://127.0.0.1:{jobs_stub.server_port}"),
    )
    rt = GatewayRuntime(load(tmp_path), bq_client=client)
    outcome: dict[str, Any] = {}

    def ask() -> None:
        with as_caller(MARKETING):
            outcome["items"] = rt.list_questions()

    started = time.monotonic()
    caller = threading.Thread(target=ask, daemon=True)  # a daemon: without the bound it waits on the stub
    caller.start()
    caller.join(10)
    elapsed = time.monotonic() - started
    assert not caller.is_alive(), f"still waiting on the stub after 10 s ({jobs_stub.gets})"
    assert elapsed < 2.5, elapsed
    assert outcome["items"][0]["answers_status"] == "unavailable"
    assert jobs_stub.inserts >= 1
    expected = "/queries/" if jobs_stub.mode == "poll" else "/jobs/"
    assert any(expected in path for path in jobs_stub.gets), jobs_stub.gets  # it really was stuck there
    if jobs_stub.mode == "poll":
        assert jobs_stub.cancels.wait(3)  # the running job is cancelled in the background
