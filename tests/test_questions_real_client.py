"""get_question's evidence and answers deadlines with the real google-cloud-bigquery client, over a local stub of the BigQuery REST
API. The fakes elsewhere replace `Client.query`, so they never run the library's own resubmission loop (`job_retry`,
ten minutes by default) that a failing dry run would otherwise sit in, long past the deadline."""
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
