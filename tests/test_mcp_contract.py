"""The MCP contract of both Refdesk servers, checked on the wire.

The gateway runs through `build_asgi_app` with raw JSON-RPC over both HTTP protocol eras. Triage runs as a real
`refdesk triage-mcp` stdio subprocess (tests/triage_stdio_launcher.py) with a recording BigQuery client and a fake
`gh` on PATH, in both stdio eras. Every profile must advertise a small, fully described, closed tool surface, and
must reject bad input before any tool, cache or backend runs, with a bounded error that echoes nothing the caller
sent. Every result must declare a closed object output schema, carry the same JSON as text and structuredContent, fit
64 KiB on the wire and page longer listings with a signed cursor bound to its caller, tool and arguments.
"""
import base64
import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any, Literal, get_args, get_origin

import jsonschema
import pydantic_core
import pytest
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import SERVER_INFO_META_KEY, CallToolResult, TextContent
from pydantic import Field
from starlette.testclient import TestClient
from test_server_and_triage import ROOT, FakeBQClient

import refdesk.server as server_module
from refdesk import evidence, issues
from refdesk.config import ColumnSpec, GatewayConfig, TableSpec, load_gateway_config
from refdesk.gaps import GapEntry
from refdesk.mcp_common import (
    MAX_ERROR_BYTES,
    StrictArgModelBase,
    apply_contract,
    clip_error_result,
    harden_tool_input_schema,
    result_bytes,
)
from refdesk.server import GatewayRuntime, build_asgi_app, create_mcp_server
from refdesk.telemetry import current_actor_groups, current_actor_id, current_client
from refdesk.triage_mcp import create_triage_mcp_server

LEGACY, MODERN = "2025-06-18", "2026-07-28"
VERSIONS = (LEGACY, MODERN)
SENTINEL = "SECRET-ECHO-7f3a"
MAX_TOOLS = 25
# Raised from 24_000 for the closed output schemas of the questions surface (list_questions, get_question).
MAX_TOOLS_LIST_BYTES = 30_000
MAX_DESCRIPTION_CHARS = 250
HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")

ACME_CONFIG = ROOT / "examples" / "acme-commerce" / "gateway.yaml"
ACME = load_gateway_config(ACME_CONFIG)
GATEWAY_PROFILES = {
    "default": replace(ACME, shipped=()),
    "feedback_off": replace(ACME, shipped=(), feedback=replace(ACME.feedback, enabled=False)),
    "email_identity": replace(ACME, shipped=(), feedback=replace(ACME.feedback, requester_identity="email")),
    "shipped": ACME,
    # gaps.yaml with shipped.yaml: list_tables carries `known_gaps` beside `whats_new`.
    "gaps": replace(ACME, gaps=(
        GapEntry(id="weekly-net-revenue", status="partly_shipped", tables=("curated_mart.orders_daily",),
                 entity="net_revenue", issue=8, remaining="Weekly grain by marketing channel is still missing."),
    )),
    # No run_query; net_revenue runs through run_metric.
    "metrics_only": replace(
        ACME, shipped=(), disable_run_query=True,
        metrics=tuple(
            replace(m, executable=True, date_field="order_date") if m.name == "net_revenue" else m for m in ACME.metrics
        ),
    ),
}
GATEWAY_TOOLS = (
    "list_tables", "describe_table", "gateway_context", "list_metrics", "get_metric", "get_concept", "run_query",
    "run_metric", "list_questions", "get_question", "answer_question", "report_feedback",
)
# Tools a profile registers only when its configuration asks for them.
OPTIONAL_GATEWAY_TOOLS = (
    "run_query", "run_metric", "list_questions", "get_question", "answer_question", "report_feedback",
)
TRIAGE_TOOLS = (
    "list_feedback_inbox", "get_gap_summary", "synthesize_ticket", "list_dashboard_candidates", "list_demand_clusters",
    "draft_cluster_spec", "draft_question", "preview_spec_issue", "create_spec_issue",
)
TRIAGE_TOOLSETS = {
    "triage": TRIAGE_TOOLS[:7],
    "issues.preview": ("preview_spec_issue",),
    "issues.publish": ("create_spec_issue",),
}
CLUSTER_KEY = "dc_9debc099bbbb0ce2"  # the cluster tests/triage_stdio_launcher.py serves
VALID_ARGS = {
    "list_tables": {},
    "describe_table": {"table": "orders_daily"},
    "gateway_context": {},
    "list_metrics": {},
    "get_metric": {"query": "net_revenue"},
    "get_concept": {"query": "net_revenue"},
    "run_query": {"sql": "SELECT order_date FROM orders_daily WHERE order_date >= DATE '2026-12-01'", "max_rows": 5},
    "run_metric": {"metric_id": "net_revenue", "start_date": "2026-11-01", "end_date": "2026-11-30"},
    "list_questions": {"status": "open"},
    "get_question": {"question_id": "q_orders_zz_country_spike", "run_evidence": False},
    "answer_question": {
        "question_id": "q_orders_zz_country_spike", "revision": "rev_d66839ca9818", "choice_id": "geoip_bug_backfill",
        "explanation": "Edge ops rolled back a truncated GeoIP table on Oct 13.", "respondent_name": "Web Ops",
    },
    "report_feedback": {"kind": "data_gap", "summary": "Weekly net revenue by marketing channel is missing."},
    "list_feedback_inbox": {"days": 7, "limit": 5},
    "get_gap_summary": {"days": 7, "limit": 5},
    "synthesize_ticket": {"live_bq": False},
    "list_dashboard_candidates": {"limit": 5, "include_sql": False},
    "list_demand_clusters": {"limit": 5, "demand_type": "query"},
    "draft_cluster_spec": {"cluster_key": CLUSTER_KEY, "live_bq": False},
    "draft_question": {
        "question_id": "q_contract_probe", "owner": "group:default/analytics",
        "audience_groups": ["group:default/marketing"], "tables": ["curated_mart.orders_daily"],
        "prompt": "Which team owns the country backfill decision?",
        "choices": [
            {"id": "marketing", "label": "Marketing", "what_it_changes": "Marketing owns the backfill."},
            {"id": "analytics", "label": "Analytics", "what_it_changes": "Analytics owns the backfill."},
        ],
    },
    "preview_spec_issue": {"cluster_key": CLUSTER_KEY, "live_bq": False},
    "create_spec_issue": {
        "cluster_key": CLUSTER_KEY, "live_bq": False, "confirm": True, "preview_digest": "sha256:" + "0" * 64,
    },
}
GATEWAY_KEY = "test-key-acme-contract-0123456789"
GATEWAY_KEYS_JSON = json.dumps({"acme": {"key": GATEWAY_KEY, "groups": ["group:default/marketing"]}})
# Each gateway tool's GatewayRuntime entry point; `list_tables` pages the lazily read catalog.
RUNTIME_ENTRYPOINTS = {
    "list_tables": "table_catalog", **{
        name: name for name in (
            "describe_table", "gateway_context", "list_metrics", "get_metric", "get_concept", "run_query",
            "run_metric", "list_questions", "get_question", "answer_question", "report_feedback",
        )
    },
}
LAUNCHER = Path(__file__).with_name("triage_stdio_launcher.py")
MODERN_META = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}


@dataclass
class Reply:
    status: int | None  # the HTTP status; None on stdio
    raw: bytes  # the JSON-RPC response exactly as the transport wrote it
    message: dict[str, Any]


class HttpWire:
    """Raw JSON-RPC to the gateway's /mcp endpoint at one protocol version."""

    def __init__(self, client: TestClient, version: str, *, key: str = GATEWAY_KEY, headers: dict[str, str] | None = None):
        self.client, self.version, self.next_id = client, version, 0
        self.key, self.extra_headers = key, dict(headers or {})

    def send(self, method: str, params: dict[str, Any], *, request_id: Any = None) -> Reply:
        self.next_id += 1
        headers = {
            "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
            "Authorization": f"Bearer {self.key}", "MCP-Protocol-Version": self.version, **self.extra_headers,
        }
        if self.version == MODERN:
            headers["Mcp-Method"] = method
            if method == "tools/call" and isinstance(params.get("name"), str):
                headers["Mcp-Name"] = params["name"]
            params = {**params, "_meta": MODERN_META}
        body = {"jsonrpc": "2.0", "id": self.next_id if request_id is None else request_id, "method": method, "params": params}
        response = self.client.post("/mcp", headers=headers, content=json.dumps(body))
        return Reply(response.status_code, response.content, json.loads(response.content))


class StdioWire:
    """Raw JSON-RPC lines to a `refdesk triage-mcp` subprocess, opened in one protocol era."""

    def __init__(self, proc: subprocess.Popen, version: str):
        self.proc, self.version, self.next_id = proc, version, 0
        self.lines: queue.Queue[bytes | None] = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        if version == LEGACY:
            self.send("initialize", {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
            self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _read(self) -> None:
        for line in self.proc.stdout:
            self.lines.put(line.rstrip(b"\n"))
        self.lines.put(None)

    def close(self) -> None:
        self.proc.stdin.close()  # EOF ends the server
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.reader.join(timeout=10)
        self.proc.stdout.close()

    def _write(self, message: dict[str, Any]) -> None:
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def send(self, method: str, params: dict[str, Any]) -> Reply:
        self.next_id += 1
        if self.version == MODERN:
            params = {**params, "_meta": MODERN_META}
        self._write({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        while True:
            raw = self.lines.get(timeout=30)
            assert raw is not None, f"Triage exited before answering {method}"
            message = json.loads(raw)
            if message.get("id") == self.next_id:
                return Reply(None, raw, message)


@dataclass
class Surface:
    """One server profile reached over one transport at one protocol version."""

    wire: HttpWire | StdioWire
    tools: tuple[str, ...]  # the exact inventory, in advertised order
    hidden: tuple[str, ...]  # tools another profile of the same server advertises
    spy: Callable[[], list[dict[str, Any]]]  # every tool dispatch and backend call so far, in order

    def backend_calls(self) -> int:
        return len(self.spy())

    @property
    def version(self) -> str:
        return self.wire.version

    def list_tools(self) -> Reply:
        return self.wire.send("tools/list", {})

    def call(self, name: Any, arguments: Any = None, *, omit_arguments: bool = False) -> Reply:
        params = {"name": name} if omit_arguments else {"name": name, "arguments": arguments}
        return self.wire.send("tools/call", params)


TRIAGE_PROFILES = {
    "default": ((), TRIAGE_TOOLS[:7]),
    "preview": (("--enable-github-preview",), TRIAGE_TOOLS[:8]),
    "issue_writes": (("--enable-issue-writes",), TRIAGE_TOOLS),
    "read_only": (("--enable-github-preview", "--read-only"), TRIAGE_TOOLS[:8]),
    "triage_only": (("--enable-issue-writes", "--toolsets", "triage"), TRIAGE_TOOLS[:7]),
    "preview_only": (
        ("--enable-github-preview", "--read-only", "--toolsets", "issues.preview"), ("preview_spec_issue",),
    ),
    "issues_only": (("--enable-issue-writes", "--toolsets", "issues.preview,issues.publish"), TRIAGE_TOOLS[7:]),
}

# Extend the existing stdio launcher with a mutable warehouse row. A separate CLI invocation uses the same
# recording client, so the oversized-preview fallback can run through the actual spec command.
TRIAGE_LAUNCH = """
import os, runpy, sys
from pathlib import Path

fake = runpy.run_path(sys.argv.pop(1))
mode = sys.argv.pop(1)
spy = Path(os.environ["REFDESK_TEST_SPY"])
runs = spy.with_suffix(".runs")
query = fake["RecordingClient"].query

def query_with_current_counts(self, *args, **kwargs):
    if runs.exists():
        fake["CLUSTER_ROW"]["runs_28d"] = int(runs.read_text())
    return query(self, *args, **kwargs)

fake["RecordingClient"].query = query_with_current_counts
if mode == "triage-mcp":
    fake["main"]()
else:
    fake["bigquery"].Client = fake["RecordingClient"]
    from refdesk.cli import main
    main([mode, *sys.argv[1:]])
"""
SURFACES = [
    *(f"gateway-{profile}-{version}" for profile in GATEWAY_PROFILES for version in VERSIONS),
    *(f"triage-{profile}-{version}" for profile in TRIAGE_PROFILES for version in VERSIONS),
]


@pytest.fixture(scope="module")
def triage_command(tmp_path_factory):
    bin_dir = tmp_path_factory.mktemp("bin")
    fake_gh = bin_dir / "gh"
    fake_gh.write_text(
        f"#!{sys.executable}\n"
        """import json, os, sys
from pathlib import Path

spy = Path(os.environ["REFDESK_TEST_SPY"])
db = spy.with_suffix(".issue")
operation = sys.argv[1:3]
with spy.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"backend": "gh", "argv": operation}) + "\\n")
if operation == ["issue", "list"]:
    print("[" + db.read_text() + "]" if db.exists() else "[]")
elif operation == ["issue", "create"] and not db.exists():
    url = "https://github.com/acme/commerce-estate/issues/12"
    db.write_text(json.dumps({"number": 12, "url": url, "state": "OPEN", "body": sys.stdin.read()}))
    print(url)
else:
    sys.exit("Unexpected gh operation")
"""
    )
    fake_gh.chmod(0o755)

    def invocation(mode: str, spy: Path, args: tuple[str, ...]):
        spy.touch()
        env = dict(os.environ, REFDESK_TEST_SPY=str(spy), PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
        return [sys.executable, "-c", TRIAGE_LAUNCH, str(LAUNCHER), mode, "--config", str(ACME_CONFIG), *args], env

    return invocation


@pytest.fixture(scope="module")
def triage_processes(tmp_path_factory, triage_command):
    """Lazily start real stdio processes, each with a separate warehouse override and GitHub state."""
    started: dict[tuple[str, str, bool], tuple[StdioWire, Path]] = {}

    def start(profile: str, version: str, *, isolated: bool = False) -> tuple[StdioWire, Path]:
        key = profile, version, isolated
        if key not in started:
            work = tmp_path_factory.mktemp(f"triage-{profile}")
            spy = work / "spy.jsonl"
            cmd, env = triage_command("triage-mcp", spy, TRIAGE_PROFILES[profile][0])
            with (work / "stderr.log").open("wb") as stderr:
                proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, env=env)
            started[key] = (StdioWire(proc, version), spy)
        return started[key]

    yield start
    for wire, _ in started.values():
        wire.close()


def _spy_entries(spy: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in spy.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def surface(request, monkeypatch, triage_processes) -> Surface:
    server, profile, version = request.param.split("-", 2)
    if server == "triage":
        wire, spy = triage_processes(profile, version)
        tools = TRIAGE_PROFILES[profile][1]
        hidden = tuple(name for name in TRIAGE_TOOLS if name not in tools)
        return Surface(wire, tools, hidden, lambda: _spy_entries(spy))

    recorded: list[dict[str, Any]] = []
    for name, method in RUNTIME_ENTRYPOINTS.items():
        def recording(self, *args, _name=name, _original=getattr(GatewayRuntime, method), **kwargs):
            recorded.append({"dispatch": _name})
            return _original(self, *args, **kwargs)

        monkeypatch.setattr(GatewayRuntime, method, recording)
    bq = FakeBQClient()
    for op in ("query", "get_table"):  # the only BigQuery calls GatewayRuntime makes
        def recording_op(*args, _op=op, _original=getattr(bq, op), **kwargs):
            recorded.append({"backend": "bigquery", "op": _op})
            return _original(*args, **kwargs)

        setattr(bq, op, recording_op)
    config = GATEWAY_PROFILES[profile]
    app, _ = build_asgi_app(config, bq_client=bq, keys_json=GATEWAY_KEYS_JSON)
    client = TestClient(app)
    client.__enter__()  # runs the MCP session manager lifespan
    request.addfinalizer(lambda: client.__exit__(None, None, None))
    registered = {
        "run_query": not config.disable_run_query,
        "run_metric": any(metric.executable for metric in config.metrics),
        "list_questions": bool(config.questions),
        "get_question": bool(config.questions),
        "answer_question": bool(config.questions),
        "report_feedback": config.feedback.enabled,
    }
    tools = tuple(name for name in GATEWAY_TOOLS if registered.get(name, True))
    hidden = tuple(name for name in OPTIONAL_GATEWAY_TOOLS if name not in tools)
    return Surface(HttpWire(client, version), tools, hidden, lambda: list(recorded))


all_surfaces = pytest.mark.parametrize("surface", SURFACES, indirect=True)


def _listed(surface: Surface) -> list[dict[str, Any]]:
    reply = surface.list_tools()
    assert reply.status in (None, 200), reply.raw
    return reply.message["result"]["tools"]


def _stamp(surface: Surface) -> Any:
    return surface.list_tools().message["result"]["_meta"][SERVER_INFO_META_KEY]


def _wrapper_bytes(reply: Reply) -> int:
    """Bytes the JSON-RPC wrapper adds around `result`, the caller's request id included, under ASCII escapes."""
    return len(json.dumps({"jsonrpc": "2.0", "id": reply.message["id"], "result": {}}, separators=(",", ":"))) - 2


def _rejected(surface: Surface, reply: Reply, stamp: Any = None) -> str:
    """The text of a bounded, non-echoing tool error result in `surface`'s per-version envelope."""
    assert reply.status in (None, 200), reply.raw
    assert "error" not in reply.message, reply.message
    result = reply.message["result"]
    assert result["isError"] is True
    assert "structuredContent" not in result
    assert result_bytes(result) <= MAX_ERROR_BYTES
    assert len(reply.raw) <= MAX_ERROR_BYTES + _wrapper_bytes(reply)
    assert SENTINEL.encode() not in reply.raw
    if surface.version == MODERN:
        assert result["resultType"] == "complete"
        assert result["_meta"][SERVER_INFO_META_KEY] == stamp
    else:
        assert set(result) == {"content", "isError"}
    (block,) = result["content"]
    assert block["type"] == "text"
    return block["text"]


def _walk_schema(node: Any, *, property_map: bool = False):
    """Every schema object under `node`; a `properties` map's own keys are property names, not schema keywords."""
    if isinstance(node, dict):
        if not property_map:
            yield node
        for key, value in node.items():
            yield from _walk_schema(value, property_map=key == "properties" and not property_map)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_schema(item)


@all_surfaces
def test_inventory_is_exact_small_and_deterministic(surface, request):
    first, second = surface.list_tools(), surface.list_tools()
    names = tuple(tool["name"] for tool in first.message["result"]["tools"])
    assert names == surface.tools
    assert set(names) <= set(VALID_ARGS)
    assert len(names) < MAX_TOOLS
    assert len(first.raw) < MAX_TOOLS_LIST_BYTES
    assert first.message["result"] == second.message["result"]  # same tools, same order
    if isinstance(surface.wire, StdioWire):
        print(f"{request.node.callspec.params['surface']}: {len(names)} tools, {len(first.raw)} JSON-RPC bytes")


@all_surfaces
def test_every_tool_is_titled_annotated_described_and_closed(surface):
    for tool in _listed(surface):
        name, schema = tool["name"], tool["inputSchema"]
        assert isinstance(tool.get("title"), str) and tool["title"].strip(), name
        assert all(isinstance(tool["annotations"].get(hint), bool) for hint in HINTS), name
        description = tool["description"]
        assert "\n" not in description and description == description.strip(), name
        assert len(description) < MAX_DESCRIPTION_CHARS, (name, len(description))
        if isinstance(surface.wire, StdioWire):
            toolset = next(names for names in TRIAGE_TOOLSETS.values() if name in names)
            assert not (set(re.findall(r"\b\w+\b", description)) & (set(TRIAGE_TOOLS) - set(toolset)))
            expected = {
                "preview_spec_issue": (True, False, True, True),
                "create_spec_issue": (False, False, False, True),
            }.get(name, (True, False, True, False))
            assert tuple(tool["annotations"][hint] for hint in HINTS) == expected
        assert schema["type"] == "object" and schema["additionalProperties"] is False, name
        assert "anyOf" not in schema and "oneOf" not in schema, name
        assert not any("title" in node for node in _walk_schema(schema)), name
        for prop, spec in schema.get("properties", {}).items():
            assert spec.get("description", "").strip(), (name, prop)
            kind = spec.get("type")
            assert kind in ("string", "integer", "array", "boolean"), (name, prop, spec)
            if kind == "array":
                # A list of strings, or of closed objects with required fields (run_metric's filters, draft_question's
                # lists), bounded at every depth.
                items = spec["items"]
                assert items.get("type") == "string" or (items.get("type") == "object" and items["required"]), (name, prop)
            if (name, prop) in (("run_metric", "group_by"), ("report_feedback", "related_tables")):
                # Client lists capped in number but not yet per item: dimension names run_metric matches against the
                # metric, and an anchored table reference that white space may pad on either side.
                assert "maxItems" in spec and spec["items"]["type"] == "string", (name, prop)
                continue
            _assert_bounded(spec, (name, prop))


def _finite_pattern(pattern: str) -> bool:
    """A pattern that alone caps a string's length: anchored at both ends (`^...$`, or `^...(?![\\s\\S])` as
    questions.v1 writes it), with no top-level `|` (in `^a|b$` each branch has only one anchor) and repeating nothing
    without an upper bound (`*`, `+`, `{n,}`)."""
    return (
        pattern.startswith("^") and pattern.endswith(("$", r"(?![\s\S])"))
        and not _top_level_alternation(pattern)
        and re.search(r"(?<!\\)[*+]|\{[0-9]*,\}", pattern) is None
    )


def _top_level_alternation(pattern: str) -> bool:
    """Whether `pattern` has a `|` outside every group and character class."""
    depth, in_class, escaped = 0, False, False
    for char in pattern:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char in "()":
            depth += 1 if char == "(" else -1
        elif char == "|" and depth == 0:
            return True
    return False


def _assert_bounded(node: dict, where: tuple) -> None:
    """Every string under `node` bounded by maxLength, a finite enum or a `_finite_pattern`; every integer ranged;
    every array capped; every object closed. At any depth."""
    if "enum" in node:
        assert isinstance(node["enum"], list) and 0 < len(node["enum"]) <= 64, where
        return
    kinds = node["type"] if isinstance(node.get("type"), list) else [node.get("type")]
    assert set(kinds) <= {"string", "integer", "number", "boolean", "null", "array", "object"}, (where, node)
    if "string" in kinds:
        assert "maxLength" in node or _finite_pattern(node.get("pattern", "")), (where, node)
    if kinds in (["integer"], ["number"]):  # a filter value's string | integer | boolean is bounded by its maxLength
        assert "minimum" in node and "maximum" in node, (where, node)
    if "array" in kinds:
        assert "maxItems" in node, (where, node)
        _assert_bounded(node["items"], (*where, "items"))
    if "object" in kinds:
        assert node.get("additionalProperties") is False, (where, node)
        for prop, sub in node.get("properties", {}).items():
            _assert_bounded(sub, (*where, prop))


def test_only_a_finite_anchored_pattern_bounds_a_string():
    assert _finite_pattern(r"^[a-z0-9][a-z0-9_-]{1,63}(?![\s\S])")  # a questions.v1 slug
    assert _finite_pattern(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
    assert _finite_pattern(r"^(?:a|b)[|]\|$")  # alternation in a group; a `|` in a class or escaped is literal
    for unbounded in (r"[a-z]{1,8}", r"^[a-z]{1,8}", r"^[a-z]+$", r"^[a-z]*$", r"^[a-z]{2,}$", r"^a(?![\s\S])b+",
                      r"^a|b$", r"^(a)|b$"):
        assert not _finite_pattern(unbounded), unbounded


def _valid_call(surface: Surface, name: str) -> Reply:
    arguments = VALID_ARGS[name]
    if name == "create_spec_issue":
        preview = _success(surface.call("preview_spec_issue", VALID_ARGS["preview_spec_issue"]))
        arguments = {**arguments, "preview_digest": preview["preview_digest"]}
    return surface.call(name, arguments)


@all_surfaces
def test_valid_arguments_reach_the_tool(surface):
    stamp = _stamp(surface) if surface.version == MODERN else None
    for name in surface.tools:
        before = surface.backend_calls()
        reply = _valid_call(surface, name)
        assert reply.status in (None, 200), reply.raw
        result = reply.message["result"]
        text = "\n".join(block.get("text", "") for block in result["content"])
        assert not text.startswith("Invalid arguments"), (name, text)
        assert {"dispatch": name} in surface.spy()[before:], name
        if surface.version == MODERN:
            assert result["resultType"] == "complete" and result["_meta"][SERVER_INFO_META_KEY] == stamp
    backends = {entry.get("backend") for entry in surface.spy()}
    assert "bigquery" in backends
    if "preview_spec_issue" in surface.tools:
        assert "gh" in backends
    elif isinstance(surface.wire, StdioWire):
        assert "gh" not in backends


@all_surfaces
def test_unknown_argument_is_rejected_by_count_before_dispatch(surface):
    stamp = _stamp(surface) if surface.version == MODERN else None
    for tool in _listed(surface):
        name = tool["name"]
        allowed = list(tool["inputSchema"].get("properties", {}))
        before = surface.backend_calls()
        text = _rejected(surface, surface.call(name, {**VALID_ARGS[name], "extra_probe": SENTINEL}), stamp)
        detail = f"1 unknown argument. Allowed: {', '.join(allowed)}" if allowed else "No arguments are accepted"
        assert text == f"Invalid arguments for {name}: {detail}."
        assert "extra_probe" not in text
        assert surface.backend_calls() == before, name


def _type_probes(spec: dict[str, Any]) -> list[Any]:
    """Values of the wrong JSON type for a property, or of the right type outside its bounds."""
    kind = spec["type"]
    if kind == "integer":
        return [True, 1.0, 1.5]
    if kind == "boolean":
        return [1]
    if kind == "array":
        return [json.dumps([SENTINEL])]
    if "maxLength" in spec:
        return [SENTINEL * math.ceil((spec["maxLength"] + 1) / len(SENTINEL))]
    return [f"{SENTINEL} !"]  # fails every pattern and enum the servers use


@all_surfaces
def test_wrong_raw_types_and_bounds_are_rejected_without_echo(surface):
    stamp = _stamp(surface) if surface.version == MODERN else None
    probed: set[tuple[str, str]] = set()
    for tool in _listed(surface):
        name = tool["name"]
        for prop, spec in tool["inputSchema"].get("properties", {}).items():
            for value in _type_probes(spec):
                before = surface.backend_calls()
                text = _rejected(surface, surface.call(name, {**VALID_ARGS[name], prop: value}), stamp)
                if prop == "cursor":  # a bad cursor gets the restart instruction, not a schema message
                    assert text == CURSOR_ERROR, (name, value, text)
                else:
                    assert text.startswith(f"Invalid arguments for {name}: {prop}: "), (name, prop, value, text)
                assert ";" not in text, text
                assert surface.backend_calls() == before, (name, prop, value)
                probed.add((name, prop))
    expected = {"run_query": "sql", "list_feedback_inbox": "days", "synthesize_ticket": "live_bq"}
    assert {(name, prop) for name, prop in expected.items() if name in surface.tools} <= probed


@all_surfaces
@pytest.mark.parametrize("arguments", [None, [], "x"], ids=["null", "array", "string"])
def test_non_object_arguments_are_rejected_before_dispatch(surface, arguments):
    stamp = _stamp(surface) if surface.version == MODERN else None
    for name in surface.tools:
        before = surface.backend_calls()
        text = _rejected(surface, surface.call(name, arguments), stamp)
        assert text == f"Invalid arguments for {name}: arguments must be a JSON object."
        assert surface.backend_calls() == before, name


@all_surfaces
def test_absent_arguments_mean_none(surface):
    stamp = _stamp(surface) if surface.version == MODERN else None
    for tool in _listed(surface):
        name, required = tool["name"], tool["inputSchema"].get("required", [])
        reply = surface.call(name, omit_arguments=True)
        if required:
            text = _rejected(surface, reply, stamp)
            assert text == f"Invalid arguments for {name}: " + "; ".join(f"{prop}: Field required" for prop in required) + "."
        else:
            texts = [block.get("text", "") for block in reply.message["result"]["content"]]
            assert not any(text.startswith("Invalid arguments") for text in texts), name


@all_surfaces
def test_unknown_and_hidden_tools_get_one_uniform_protocol_error(surface):
    names = ["nope", *surface.hidden, "bad name!", "x" * 129]
    if not (isinstance(surface.wire, HttpWire) and surface.version == MODERN):
        names.append(7)  # modern HTTP refuses a non-string name in the transport: no Mcp-Name header can match it
    for name in names:
        for arguments in ({"extra_probe": SENTINEL}, None):
            before = surface.backend_calls()
            reply = surface.call(name, arguments)
            shown = isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
            expected_message = f"Unknown tool: {name}" if shown else "Unknown tool"
            assert reply.message == {
                "jsonrpc": "2.0", "id": surface.wire.next_id,
                "error": {"code": -32602, "message": expected_message},
            }, (name, reply.raw)
            assert SENTINEL.encode() not in reply.raw
            if isinstance(surface.wire, HttpWire):
                assert reply.status == 200  # a JSON-RPC error, not a transport failure, on both versions
            assert surface.backend_calls() == before, name


# The worst case for every serializer: 6 escaped bytes per CJK character and U+2028, 12 per astral character, 2 per
# quote, backslash and newline, 6 per NUL.
WORST_CASE_TEXT = ("中文\"\\\n😀\u2028\x00e" * 2_000)


def _clipping_app(name: str = "Clip"):
    server = MCPServer(name=name, subscriptions=False)

    @server.tool(title="Fail", description="Always fails with a long message.")
    def fail() -> str:
        raise ToolError(WORST_CASE_TEXT)

    @server.tool(title="Fail with length", description="Fails with `length` ASCII characters of error text.")
    def fail_with_length(length: Annotated[int, Field(ge=0, le=4_096, description="Characters of error text.")]) -> str:
        raise ToolError("x" * length)

    @server.tool(title="Fail with metadata", description="Fails with a short message and oversized result metadata.")
    def fail_with_meta() -> CallToolResult:
        return CallToolResult(
            content=[TextContent(type="text", text="Bad input.")], is_error=True, meta={"padding": "p" * 5_000},
        )

    apply_contract(server)
    return server.streamable_http_app(
        stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


@pytest.mark.parametrize("version", VERSIONS)
def test_long_error_results_are_clipped_on_the_wire_for_worst_case_text(version):
    with TestClient(_clipping_app()) as client:
        wire = HttpWire(client, version)
        stamp = wire.send("tools/list", {}).message["result"].get("_meta", {}).get(SERVER_INFO_META_KEY)
        reply = wire.send("tools/call", {"name": "fail", "arguments": {}})
    assert reply.status == 200
    result = reply.message["result"]
    assert MAX_ERROR_BYTES - 12 < result_bytes(result) <= MAX_ERROR_BYTES  # tight: at most one astral character short
    assert len(reply.raw) <= MAX_ERROR_BYTES + _wrapper_bytes(reply)
    assert result["isError"] is True and "structuredContent" not in result
    if version == MODERN:
        assert result["resultType"] == "complete" and result["_meta"] == {SERVER_INFO_META_KEY: stamp}
    else:
        assert set(result) == {"content", "isError"}
    (block,) = result["content"]
    body = block["text"].removesuffix(" [truncated]")
    assert block["text"].endswith(" [truncated]") and WORST_CASE_TEXT.startswith(body[body.index("中文"):])


@pytest.mark.parametrize("version", VERSIONS)
def test_a_huge_request_id_neither_empties_nor_unbounds_the_error_result(version):
    request_id = "i" * MAX_ERROR_BYTES
    with TestClient(_clipping_app()) as client:
        reply = HttpWire(client, version).send("tools/call", {"name": "fail", "arguments": {}}, request_id=request_id)
    assert reply.status == 200 and reply.message["id"] == request_id
    result = reply.message["result"]
    assert MAX_ERROR_BYTES - 12 < result_bytes(result) <= MAX_ERROR_BYTES  # the caller's id takes no budget
    body = result["content"][0]["text"].removesuffix(" [truncated]")
    assert "中文" in body and WORST_CASE_TEXT.startswith(body[body.index("中文"):])


@pytest.mark.parametrize("version", VERSIONS)
def test_the_error_budget_boundary_is_exact(version):
    with TestClient(_clipping_app()) as client:
        wire = HttpWire(client, version)

        def fail(length: int) -> dict[str, Any]:
            return wire.send("tools/call", {"name": "fail_with_length", "arguments": {"length": length}}).message["result"]

        room = MAX_ERROR_BYTES - result_bytes(fail(0))
        at_limit, over_limit = fail(room), fail(room + 1)
    assert result_bytes(at_limit) == MAX_ERROR_BYTES
    assert at_limit["content"][0]["text"].endswith("x" * room)  # whole, unmarked
    assert result_bytes(over_limit) <= MAX_ERROR_BYTES
    assert over_limit["content"][0]["text"].endswith("x [truncated]")
    assert over_limit.get("_meta") == at_limit.get("_meta")  # the serverInfo stamp, on 2026-07-28, stays


@pytest.mark.parametrize("version", VERSIONS)
def test_oversized_result_meta_is_dropped_before_any_error_text(version):
    with TestClient(_clipping_app()) as client:
        wire = HttpWire(client, version)
        stamp = wire.send("tools/list", {}).message["result"].get("_meta", {}).get(SERVER_INFO_META_KEY)
        result = wire.send("tools/call", {"name": "fail_with_meta", "arguments": {}}).message["result"]
    assert result_bytes(result) <= MAX_ERROR_BYTES and result["isError"] is True
    assert result["content"] == [{"type": "text", "text": "Bad input."}]
    assert result.get("_meta") == ({SERVER_INFO_META_KEY: stamp} if version == MODERN else None)


def _stamped_text_room(stamp: dict[str, Any]) -> int:
    """Escaped text bytes a 2026-07-28 error result carrying `stamp` has left within the budget."""
    empty = {"resultType": "complete", "_meta": {SERVER_INFO_META_KEY: stamp}, "content": [{"type": "text", "text": ""}]}
    return MAX_ERROR_BYTES - result_bytes({**empty, "isError": True})


def _stamp_leaving(room: int) -> dict[str, str]:
    """A serverInfo stamp that leaves exactly `room` bytes for error text (negative: the stamp alone is over budget)."""
    return {"name": "n" * (_stamped_text_room({"name": "", "version": "0"}) - room), "version": "0"}


@pytest.mark.parametrize(
    ("room", "text", "keeps_stamp", "expected"),
    [
        (20, "x" * 5_000, True, "x" * 8 + " [truncated]"),  # 8 ASCII characters and the 12-byte mark fill the room
        (20, "", True, " [truncated]"),
        (5, "Bad", True, "Bad"),  # whole text needs no mark
        (13, "x" * 100, True, "x [truncated]"),
        (12, "x" * 100, False, "x" * 100),  # the mark fits but no character does
        (13, "中" * 10, False, "中" * 10),  # one CJK character escapes to 6 bytes
        (-500, "x" * 5_000, False, None),  # the stamp alone is over budget
    ],
)
def test_the_server_info_stamp_stays_while_one_character_and_the_mark_fit(room, text, keeps_stamp, expected):
    stamp = _stamp_leaving(room)
    result = {
        "resultType": "complete", "_meta": {SERVER_INFO_META_KEY: stamp, "padding": "p" * 3_000},
        "content": [{"type": "text", "text": text}], "isError": True,
    }
    clipped = clip_error_result(result)
    assert result_bytes(clipped) <= MAX_ERROR_BYTES
    assert clipped.get("_meta") == ({SERVER_INFO_META_KEY: stamp} if keeps_stamp else None)
    (block,) = clipped["content"]
    if expected is None:
        assert block["text"].endswith("x [truncated]")
    else:
        assert block["text"] == expected
    if text and keeps_stamp and expected.endswith(" [truncated]"):
        assert result_bytes(clipped) == MAX_ERROR_BYTES  # the room is used, not given up


def test_apply_contract_refuses_a_stamp_that_leaves_no_room_for_a_marked_error():
    # The room a zero-length name would leave (an empty name falls back to "mcp-server", so measure "n" and add it).
    room = _stamped_text_room(MCPServer(name="n", subscriptions=False)._lowlevel_server.server_info_stamp) + 1
    longest = "n" * (room - len(" [truncated]") - 12)  # still fits the mark and one character at its widest
    apply_contract(MCPServer(name=longest, subscriptions=False))
    for name in (longest + "n", "n" * 3 * MAX_ERROR_BYTES):
        with pytest.raises(ValueError, match="serverInfo stamp"):
            apply_contract(MCPServer(name=name, subscriptions=False))


def test_clipping_fits_every_serializer_and_cuts_on_character_boundaries():
    stamp = {"name": "Refdesk", "version": "0"}
    for envelope in ({}, {"resultType": "complete", "_meta": {SERVER_INFO_META_KEY: stamp}}):
        result = {**envelope, "content": [{"type": "text", "text": WORST_CASE_TEXT}], "isError": True}
        clipped = clip_error_result(result)
        assert MAX_ERROR_BYTES - 12 < result_bytes(clipped) <= MAX_ERROR_BYTES
        assert len(pydantic_core.to_json(clipped)) <= MAX_ERROR_BYTES  # legacy HTTP and stdio
        text = clipped["content"][0]["text"]
        text.encode("utf-8")  # no lone surrogate
        assert text.endswith(" [truncated]") and WORST_CASE_TEXT.startswith(text.removesuffix(" [truncated]"))
        assert {key: clipped[key] for key in envelope} == envelope
    short = {"content": [{"type": "text", "text": "short"}], "isError": True}
    assert clip_error_result(short) is short
    textless = {"content": [{"type": "image", "data": "A" * 4_000, "mimeType": "image/png"}], "isError": True}
    assert clip_error_result(textless) == {"content": [{"type": "text", "text": " [truncated]"}], "isError": True}


def _strict_type(annotation: Any) -> bool:
    """str, int, bool, a Literal of strings, a list of strings or a list of JSON objects (run_metric's `filters`, which
    the tool checks itself), optionally Annotated: the types strict mode keeps exact on the wire."""
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    if annotation in (str, int, bool):
        return True
    if get_origin(annotation) is Literal:
        return bool(get_args(annotation)) and all(type(value) is str for value in get_args(annotation))
    if get_origin(annotation) is list:
        item = get_args(annotation)[0]
        if get_origin(item) is dict:
            return get_args(item) == (str, Any)
        return _strict_type(item) and item not in (int, bool)
    return False


def _tools_in_process() -> list[tuple[str, Any]]:
    servers = [create_mcp_server(config, bq_client=FakeBQClient())[0] for config in GATEWAY_PROFILES.values()]
    servers.append(create_triage_mcp_server(ACME, bq_client=FakeBQClient(), enable_issue_writes=True))
    return [(tool.name, tool.fn_metadata.arg_model) for server in servers for tool in server._tool_manager.list_tools()]


def test_every_argument_model_is_strict_closed_and_typed():
    seen = set()
    for name, model in _tools_in_process():
        seen.add(name)
        assert issubclass(model, StrictArgModelBase), name
        config = model.model_config
        assert config["extra"] == "forbid" and config["strict"] is True and config["hide_input_in_errors"] is True
        for field, info in model.model_fields.items():
            assert _strict_type(info.annotation), (name, field, info.annotation)
    assert seen == set(GATEWAY_TOOLS) | set(TRIAGE_TOOLS)


def test_profiles_mean_what_they_say():
    assert ACME.shipped and ACME.feedback.enabled and ACME.feedback.requester_identity == "hashed"
    assert ACME.demand.issue_repo


def test_harden_refuses_undescribed_and_loose_arguments():
    server = MCPServer(name="Loose", subscriptions=False)

    @server.tool(description="Undescribed argument.")
    def undescribed(limit: int = 1) -> str:
        return ""

    @server.tool(description="Optional argument.")
    def optional(value: Annotated[str | None, Field(description="May be null.")] = None) -> str:
        return ""

    tools = {tool.name: tool for tool in server._tool_manager.list_tools()}
    with pytest.raises(ValueError, match="needs a description"):
        harden_tool_input_schema(tools["undescribed"])
    with pytest.raises(ValueError, match="must be str, int, bool"):
        harden_tool_input_schema(tools["optional"])


def test_feedback_without_a_known_kind_refuses_to_start():
    config = replace(ACME, feedback=replace(ACME.feedback, allowed_kinds=("bogus",)))
    with pytest.raises(ValueError, match="allowed_kinds names no known kind"):
        create_mcp_server(config, bq_client=FakeBQClient())


# --- Stage 2: closed, mirrored, bounded and paged results ----------------------------------------------------------

MAX_RESULT_BYTES = 65_536  # the promised result budget, stated here rather than read from the code under test
CURSOR_ERROR = "Invalid or expired cursor. Call again without cursor."
OVERSIZE = "Response exceeds the 64 KiB limit."
ORDERS_REF = SimpleNamespace(project="acme-analytics", dataset_id="curated_mart", table_id="orders_daily")
BOUNDED_SQL = "SELECT order_date FROM orders_daily WHERE order_date BETWEEN DATE '2026-12-01' AND DATE '2026-12-07'"
NO_HOST_CHECK = TransportSecuritySettings(enable_dns_rebinding_protection=False)
MARKETING = "group:default/marketing"


def _success(reply: Reply) -> dict[str, Any]:
    """The structuredContent of a successful result, once the result fits 64 KiB and its one text block parses to
    exactly that object."""
    assert reply.status in (None, 200), reply.raw
    result = reply.message["result"]
    assert result.get("isError", False) is False, result
    assert result_bytes(result) <= MAX_RESULT_BYTES
    assert len(reply.raw) <= MAX_RESULT_BYTES + _wrapper_bytes(reply)
    structured = result["structuredContent"]
    (block,) = result["content"]
    assert block["type"] == "text" and json.loads(block["text"]) == structured
    assert isinstance(structured, dict) and "result" not in structured
    return structured


def _tool_error(reply: Reply) -> str:
    """The text of a bounded error result."""
    assert reply.status in (None, 200), reply.raw
    result = reply.message["result"]
    assert result["isError"] is True and "structuredContent" not in result
    assert result_bytes(result) <= MAX_ERROR_BYTES
    (block,) = result["content"]
    return block["text"]


def _cursor_rejected(reply: Reply, tool: str) -> None:
    """Every cursor failure, from input validation or from decoding, reads the same and echoes nothing."""
    assert _tool_error(reply) == CURSOR_ERROR, tool


def _call(wire: HttpWire, name: str, arguments: dict[str, Any]) -> Reply:
    return wire.send("tools/call", {"name": name, "arguments": arguments})


def _listed_tools(wire: HttpWire) -> list[dict[str, Any]]:
    reply = wire.send("tools/list", {})
    assert reply.status == 200, reply.raw
    return reply.message["result"]["tools"]


def _pages(wire: HttpWire, name: str, arguments: dict[str, Any], root: str) -> list[dict[str, Any]]:
    """Every page of a listing, following next_cursor; each must fit, and only an empty listing's one page is empty."""
    pages: list[dict[str, Any]] = []
    cursor = None
    while True:
        structured = _success(_call(wire, name, {**arguments, **({"cursor": cursor} if cursor else {})}))
        assert structured[root] or (not pages and "next_cursor" not in structured), (name, len(pages))
        pages.append(structured)
        cursor = structured.get("next_cursor")
        if cursor is None:
            return pages
        assert 0 < len(cursor) <= 512 and re.fullmatch(r"[A-Za-z0-9_.-]+", cursor), cursor
        assert len(pages) < 200


def _gateway(config: GatewayConfig, bq: Any = None, keys_json: str = GATEWAY_KEYS_JSON):
    return build_asgi_app(config, bq_client=bq or FakeBQClient(referenced_tables=[ORDERS_REF]), keys_json=keys_json)[0]


@contextmanager
def _wire(app, version: str = MODERN, **kwargs):
    with TestClient(app) as client:
        yield HttpWire(client, version, **kwargs)


def _triage_app(**kwargs):
    server = create_triage_mcp_server(ACME, bq_client=FakeBQClient(), **kwargs)
    return server.streamable_http_app(stateless_http=True, json_response=True, transport_security=NO_HOST_CHECK)


def _identity_app(config: GatewayConfig):
    """The gateway's MCP app behind a test front door that sets client, actor and groups from X-Client, X-Actor and
    X-Groups, as AuthMiddleware does from a key or a token."""
    mcp, _ = create_mcp_server(config, bq_client=FakeBQClient(referenced_tables=[ORDERS_REF]))
    inner = mcp.streamable_http_app(stateless_http=True, json_response=True, transport_security=NO_HOST_CHECK)

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return await inner(scope, receive, send)
        headers = {key.decode(): value.decode() for key, value in scope["headers"]}
        tokens = (
            (current_client, current_client.set(headers.get("x-client", "acme"))),
            (current_actor_id, current_actor_id.set(headers.get("x-actor", ""))),
            (current_actor_groups, current_actor_groups.set(tuple(headers.get("x-groups", MARKETING).split(",")))),
        )
        try:
            return await inner(scope, receive, send)
        finally:
            for var, token in reversed(tokens):
                var.reset(token)

    return app


def _metric(index: int, **changes: Any):
    defaults = {
        "metric_id": f"metric:acme/m{index:04d}", "name": f"m{index:04d}", "display_name": f"Metric {index}",
        "description": "d" * 300, "synonyms": (), "concept_id": "",
    }
    return replace(ACME.metrics[0], **{**defaults, **changes})


MANY_METRICS = replace(ACME, shipped=(), metrics=ACME.metrics + tuple(_metric(i) for i in range(400)))
WORST_CASE_DESCRIPTION = "中\"\\\n😀 \x00e" * 20


def _wide_orders(columns: int = 400) -> GatewayConfig:
    orders = next(table for table in ACME.tables if table.table == "orders_daily")
    wide = replace(orders, columns=orders.columns + tuple(
        ColumnSpec(f"c{i:04d}", description=WORST_CASE_DESCRIPTION, personal_data="none") for i in range(columns)
    ))
    return replace(ACME, shipped=(), tables=tuple(wide if table is orders else table for table in ACME.tables))


@all_surfaces
def test_every_tool_declares_a_closed_object_output_schema(surface):
    for tool in _listed(surface):
        schema = tool.get("outputSchema")
        assert isinstance(schema, dict), tool["name"]
        assert schema["type"] == "object" and schema["additionalProperties"] is False, tool["name"]
        assert set(schema["required"]) <= set(schema["properties"]), tool["name"]
        assert not any("title" in node for node in _walk_schema(schema)), tool["name"]


@all_surfaces
def test_every_result_fits_64_kib_and_its_text_is_its_structured_content(surface):
    successes = 0
    for name in surface.tools:
        reply = _valid_call(surface, name)
        result = reply.message["result"]
        assert result_bytes(result) <= MAX_RESULT_BYTES, name
        if not result.get("isError"):
            _success(reply)
            successes += 1
    # One tool may be refused; on the gateway, the fake warehouse's dry run names a table outside the approved
    # datasets, so both query tools are.
    refused = max(1, len({"run_query", "run_metric"} & set(surface.tools)))
    assert successes >= len(surface.tools) - refused


@pytest.mark.parametrize("version", VERSIONS)
def test_list_metrics_pages_every_visible_metric_once_in_order(version):
    # A caller who sees run_metric gets the executable metric marked runnable.
    expected = GatewayRuntime(MANY_METRICS, bq_client=FakeBQClient()).semantic.list_metrics(
        actor_groups=(MARKETING,), mark_runnable=True,
    )
    with _wire(_gateway(MANY_METRICS), version) as wire:
        pages = _pages(wire, "list_metrics", {}, "metrics")
    assert len(pages) >= 3 and len(expected) == 403
    assert [metric for page in pages for metric in page["metrics"]] == expected
    assert all(set(page) == {"metrics", "next_cursor"} for page in pages[:-1]) and set(pages[-1]) == {"metrics"}


class ListingBQ(FakeBQClient):
    """A standalone estate's BigQuery: `list_tables` lists `table_ids`, or fails."""

    def __init__(self, table_ids=(), *, fail=False, **kwargs):
        super().__init__(**kwargs)
        self.table_ids, self.fail = tuple(table_ids), fail

    def list_tables(self, dataset):
        if self.fail:
            raise RuntimeError("listing denied")
        return [SimpleNamespace(table_id=table_id) for table_id in self.table_ids]


STANDALONE = GatewayConfig(
    "Standalone", "billing-proj", "data-proj", "EU", "ds", allowed_datasets=(("data-proj", "ds"),),
    default_allow_dataset=True,
)


def test_list_tables_pages_a_large_discovered_estate_once_in_order():
    names = [f"table_{i:04d}" for i in range(900)]
    with _wire(_gateway(STANDALONE, bq=ListingBQ(names))) as wire:
        pages = _pages(wire, "list_tables", {}, "tables")
    assert len(pages) >= 3
    assert [table["table"] for page in pages for table in page["tables"]] == [f"ds.{name}" for name in names]
    assert all(page["estate_notes"] == pages[0]["estate_notes"] for page in pages)


class WideMetadataBQ(ListingBQ):
    """Every table's live description fills its catalog entry's 400 characters, so a page holds a few dozen tables."""

    def get_table(self, fq_name, retry=None, timeout=None):
        return SimpleNamespace(**{**vars(super().get_table(fq_name, retry=retry, timeout=timeout)), "description": "d" * 400})


CATALOG_250 = [f"t{i:03d}" for i in range(250)]
DECLARED_250 = replace(STANDALONE, tables=tuple(
    # A declared table serves only its reviewed description, so it is the one that fills the entry here.
    TableSpec(dataset_id=f"ds.{name}", project="data-proj", dataset="ds", table=name, description="d" * 400,
              instructions="i" * 400)
    for name in CATALOG_250
))


@pytest.mark.parametrize("config", [DECLARED_250, STANDALONE], ids=["declared", "discovered"])
def test_list_tables_reads_live_metadata_only_for_the_tables_a_page_measures(config):
    """A 250-table catalog's first page calls `tables.get` only for its own tables and the boundary items `page`
    measures (the one that did not fit and the one given back for the cursor), the next page only for the tables
    after those, and warm repeats for none: never once per catalog table on a cold call."""
    bq = WideMetadataBQ(CATALOG_250)
    catalog = [f"data-proj.ds.{name}" for name in CATALOG_250]

    def names(page):
        return [table["fq_name"] for table in page["tables"]]

    def reads():
        made = [call["table"] for call in bq.get_table_calls]
        bq.get_table_calls.clear()
        return made

    with _wire(_gateway(config, bq=bq)) as wire:
        reads()
        first = _success(_call(wire, "list_tables", {}))
        first_reads = reads()
        assert 0 < len(first["tables"]) <= 80 and first["next_cursor"]
        assert names(first) == catalog[: len(first["tables"])]
        # 1 boundary read when the last fitting item stays with the cursor; 2 when one item is given back for it.
        assert len(first["tables"]) + 1 <= len(first_reads) <= len(first["tables"]) + 2
        assert first_reads == catalog[: len(first_reads)]  # not 250

        second = _success(_call(wire, "list_tables", {"cursor": first["next_cursor"]}))
        second_reads = reads()
        end = len(first["tables"]) + len(second["tables"])
        assert names(second) == catalog[len(first["tables"]) : end]  # resumes right after page 1
        assert end + 1 <= len(first_reads) + len(second_reads) <= end + 2
        assert second_reads == catalog[len(first_reads) : len(first_reads) + len(second_reads)]  # only unread tables

        assert _success(_call(wire, "list_tables", {})) == first
        assert _success(_call(wire, "list_tables", {"cursor": first["next_cursor"]})) == second
        assert reads() == []  # warm repeats stay inside the metadata cache


NO_GRANT_KEYS =json.dumps({"acme": {"key": GATEWAY_KEY, "groups": ["group:default/nobody"]}})
NO_GRANT = "No tables are granted to this caller."


@pytest.mark.parametrize(
    ("config", "bq", "keys_json", "hint"),
    [
        (STANDALONE, ListingBQ(fail=True), GATEWAY_KEYS_JSON,
         "Table discovery failed; check the gateway configuration and BigQuery permissions."),
        (STANDALONE, ListingBQ(), GATEWAY_KEYS_JSON,
         "No tables were discovered in the approved datasets. This does not show that access is missing; check the "
         "gateway configuration."),
        (GATEWAY_PROFILES["default"], None, NO_GRANT_KEYS,
         NO_GRANT + " If the user needs access, you may optionally offer `report_feedback(kind='access_request')` "
         "after confirming with them."),
        (GATEWAY_PROFILES["feedback_off"], None, NO_GRANT_KEYS, NO_GRANT),
    ],
    ids=["discovery_failed", "nothing_discovered", "no_grant", "no_grant_feedback_off"],
)
def test_an_empty_catalog_is_one_empty_page_that_says_why(config, bq, keys_json, hint):
    with _wire(_gateway(config, bq=bq, keys_json=keys_json)) as wire:
        structured = _success(_call(wire, "list_tables", {}))
    assert structured["tables"] == [] and "next_cursor" not in structured
    assert structured["hint"] == hint


@pytest.mark.parametrize("version", VERSIONS)
def test_describe_table_pages_a_wide_worst_case_schema(version):
    with _wire(_gateway(_wide_orders()), version) as wire:
        pages = _pages(wire, "describe_table", {"table": "orders_daily"}, "columns")
    token = current_actor_groups.set((MARKETING,))
    try:
        expected = GatewayRuntime(_wide_orders(), bq_client=FakeBQClient()).describe_table("orders_daily")["columns"]
    finally:
        current_actor_groups.reset(token)
    assert len(pages) >= 3
    columns = [column for page in pages for column in page["columns"]]
    assert columns == expected
    assert [column["name"] for column in columns[-400:]] == [f"c{i:04d}" for i in range(400)]
    assert all(column["description"] == WORST_CASE_DESCRIPTION for column in columns[-400:])
    headers = [{key: value for key, value in page.items() if key not in ("columns", "next_cursor")} for page in pages]
    assert all(header == headers[0] for header in headers)  # every page repeats the table's header


RESTRICTED_NOTE = (
    "2 more column(s) are restricted for your access groups by policy (for example personal data). They cannot be "
    "selected, filtered or aggregated, COUNT(DISTINCT) included. Before saying a field is missing, check any remaining "
    "pages (next_cursor); a field still not listed may be restricted by policy rather than missing. Only a confirmed "
    "policy restriction, such as a query refused by policy, is an access request; a missing or uncontracted field is a "
    "data gap."
)


@pytest.mark.parametrize("version", VERSIONS)
def test_describe_table_explains_restricted_columns_by_count_without_naming_them(version):
    keys = json.dumps({
        "analytics": {"key": GATEWAY_KEY, "groups": ["group:default/analytics"]},
        "privacy": {"key": "test-key-acme-contract-privacy-01", "groups": ["group:default/privacy"]},
    })
    with _wire(_gateway(GATEWAY_PROFILES["default"], keys_json=keys), version) as analytics:
        privacy = HttpWire(analytics.client, version, key="test-key-acme-contract-privacy-01")
        schema = next(t for t in _listed_tools(analytics) if t["name"] == "describe_table")["outputSchema"]
        restricted_reply = _call(analytics, "describe_table", {"table": "staging.customer_events"})
        restricted = _success(restricted_reply)
        clean = _success(_call(analytics, "describe_table", {"table": "orders_daily"}))
        unrestricted = _success(_call(privacy, "describe_table", {"table": "staging.customer_events"}))
    assert schema["properties"]["restricted_columns_note"] == schema["properties"]["uncontracted_columns_note"]
    assert "restricted_columns_note" not in schema["required"]
    # analytics may not read the two personal-data columns: a count and an explanation, never their names.
    assert (restricted["restricted_column_count"], restricted["restricted_columns_note"]) == (2, RESTRICTED_NOTE)
    assert [c["name"] for c in restricted["columns"]] == ["event_date", "event_name", "channel", "discount_code"]
    assert b"customer_email" not in restricted_reply.raw and b"customer_id" not in restricted_reply.raw
    # A table with nothing restricted stays compact: no note, as for uncontracted columns.
    for described in (clean, unrestricted):
        assert described["restricted_column_count"] == 0 and "restricted_columns_note" not in described
    assert {"customer_email", "customer_id"} <= {c["name"] for c in unrestricted["columns"]}


@pytest.mark.parametrize("version", VERSIONS)
def test_the_restricted_note_on_a_paged_table_with_uncontracted_columns_classifies_no_omission(version):
    """customer_events with 400 more contract columns (so it pages) and one live column outside the contract: every
    page repeats the restricted note, which must neither call the uncontracted column, nor a column on a later page,
    an access request."""
    events = next(table for table in ACME.tables if table.table == "customer_events")
    wide = replace(events, columns=events.columns + tuple(
        ColumnSpec(f"c{i:04d}", description=WORST_CASE_DESCRIPTION, personal_data="none") for i in range(400)
    ))
    config = replace(ACME, shipped=(), tables=tuple(wide if table is events else table for table in ACME.tables))
    bq = FakeBQClient(referenced_tables=[ORDERS_REF], live_columns=("event_date", "legacy_session_ref"))
    keys = json.dumps({"analytics": {"key": GATEWAY_KEY, "groups": ["group:default/analytics"]}})
    raws: list[bytes] = []
    with _wire(_gateway(config, bq=bq, keys_json=keys), version) as wire:
        original = wire.send

        def recording_send(*args, **kwargs) -> Reply:  # keeps every page's raw bytes for the name check below
            reply = original(*args, **kwargs)
            raws.append(reply.raw)
            return reply

        wire.send = recording_send
        pages = _pages(wire, "describe_table", {"table": "staging.customer_events"}, "columns")
    assert len(pages) >= 2
    headers = [{key: value for key, value in page.items() if key not in ("columns", "next_cursor")} for page in pages]
    assert all(header == headers[0] for header in headers)  # the same note on every page
    header = headers[0]
    assert (header["restricted_column_count"], header["uncontracted_column_count"]) == (2, 1)
    note = header["restricted_columns_note"]
    assert note == RESTRICTED_NOTE
    # It still explains the policy restriction, sends the caller to the remaining pages before calling anything
    # missing, and keeps the uncontracted column a data gap, as the uncontracted note itself says.
    assert "COUNT(DISTINCT) included" in note and "check any remaining pages" in note
    assert "not a data gap" not in note and "a missing or uncontracted field is a data gap" in note
    assert "report_feedback(kind='data_gap')" in header["uncontracted_columns_note"]
    listed = [column["name"] for page in pages for column in page["columns"]]
    assert listed[:4] == ["event_date", "event_name", "channel", "discount_code"] and len(listed) == 404
    assert not any(name in raw for raw in raws for name in (b"customer_email", b"customer_id"))


RELATED_TABLES_DESCRIPTION = (
    "Only the table(s) the request is about: where a missing column belongs, or the source tables a missing metric "
    "would be computed from. Not every table you inspected. As dataset.table, optionally in one pair of backticks."
)


@pytest.mark.parametrize("version", VERSIONS)
def test_report_feedback_says_which_tables_belong_in_related_tables(version):
    with _wire(_gateway(GATEWAY_PROFILES["default"]), version) as wire:
        tools = {tool["name"]: tool for tool in _listed_tools(wire)}
    related = tools["report_feedback"]["inputSchema"]["properties"]["related_tables"]
    assert related["description"] == RELATED_TABLES_DESCRIPTION
    assert related["maxItems"] == 10


RELATED_TABLES_ACCEPTED = {  # sent: stored
    "curated_mart.orders_daily": "curated_mart.orders_daily",
    " \t`curated_mart.customers`　\x85": "curated_mart.customers",
}
# Blank, a stray backtick, and characters BigQuery TRIM keeps (U+001F) or that ECMA-262 `\s` would strip (U+FEFF).
RELATED_TABLES_REJECTED = (
    "", "   ", "`curated_mart.orders_daily", "curated_mart.orders_daily`", "``curated_mart.orders_daily``",
    "\x1fcurated_mart.orders_daily", "﻿curated_mart.orders_daily",
)
FEEDBACK_EVENT_SCHEMA = jsonschema.Draft202012Validator(
    json.loads((ROOT / "schemas" / "feedback.v1.schema.json").read_text(encoding="utf-8"))
)


@pytest.mark.parametrize("version", VERSIONS)
def test_related_tables_reach_the_feedback_normalizer_through_tools_call(monkeypatch, version):
    built = []
    original = server_module.build_feedback_event
    monkeypatch.setattr(server_module, "build_feedback_event", lambda **kwargs: built.append(original(**kwargs)) or built[-1])
    arguments = VALID_ARGS["report_feedback"]
    with _wire(_gateway(GATEWAY_PROFILES["default"]), version) as wire:
        _success(_call(wire, "report_feedback", {**arguments, "related_tables": list(RELATED_TABLES_ACCEPTED)}))
        for sent in RELATED_TABLES_REJECTED:
            reply = _call(wire, "report_feedback", {**arguments, "related_tables": ["curated_mart.orders_daily", sent]})
            assert _tool_error(reply).startswith("Invalid arguments for report_feedback: related_tables.1 must be a table name"), repr(sent)
        tools = {tool["name"]: tool for tool in _listed_tools(wire)}
    # A client that checks the advertised schema before calling agrees with the server on every case.
    item = jsonschema.Draft202012Validator(tools["report_feedback"]["inputSchema"]["properties"]["related_tables"]["items"])
    assert all(item.is_valid(sent) for sent in RELATED_TABLES_ACCEPTED)
    assert not any(item.is_valid(sent) for sent in RELATED_TABLES_REJECTED)
    (payload,) = built  # rejected calls never reach the event builder
    assert payload.cloudevent["data"]["related_tables"] == list(RELATED_TABLES_ACCEPTED.values())
    FEEDBACK_EVENT_SCHEMA.validate(payload.cloudevent)
    # The stored event still requires the unquoted reference.
    quoted = {**payload.cloudevent, "data": {**payload.cloudevent["data"], "related_tables": ["`curated_mart.customers`"]}}
    assert not FEEDBACK_EVENT_SCHEMA.is_valid(quoted)


@pytest.mark.parametrize("version", VERSIONS)
def test_dashboard_candidates_with_long_worst_case_sql_page_cleanly(monkeypatch, version):
    sql = WORST_CASE_TEXT[:4_000]
    rows = [{"sql_fingerprint": f"{i:016x}", "runs_28d": i, "sample_sql": sql} for i in range(100)]
    monkeypatch.setattr(evidence, "list_dashboard_candidates", lambda *args, **kwargs: [dict(row) for row in rows])
    with _wire(_triage_app(), version) as wire:
        pages = _pages(wire, "list_dashboard_candidates", {"limit": 100, "include_sql": True}, "candidates")
    assert len(pages) > 5
    # Sample SQL is untrusted free text, so its NULs are stripped before paging; everything else comes back whole.
    assert [row for page in pages for row in page["candidates"]] == [
        {**row, "sample_sql": sql.replace("\x00", "")} for row in rows
    ]


def test_an_empty_triage_listing_is_an_empty_list_without_a_cursor(monkeypatch):
    monkeypatch.setattr(evidence, "list_demand_clusters", lambda *args, **kwargs: [])
    with _wire(_triage_app()) as wire:
        assert _success(_call(wire, "list_demand_clusters", {})) == {"clusters": []}


def test_run_query_keeps_the_longest_prefix_that_fits_beside_wide_columns(monkeypatch):
    fits: list[int] = []
    original = server_module._fit_query_rows
    monkeypatch.setattr(
        server_module, "_fit_query_rows",
        lambda response, stamp_reserve, *args, **kwargs: fits.append(len(response["rows"]))
        or original(response, stamp_reserve, *args, **kwargs),
    )
    columns = [f"column_with_a_long_name_{i:03d}" for i in range(240)]
    rows = [{column: "v" for column in columns} for _ in range(30)]
    with _wire(_gateway(ACME, bq=FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF]))) as wire:
        reply = _call(wire, "run_query", {"sql": BOUNDED_SQL, "max_rows": 30})
    structured = _success(reply)
    kept = len(structured["rows"])
    assert fits and 0 < kept < fits[0]  # fitted inside the runtime, from every row BigQuery returned
    assert structured["rows"] == rows[:kept]
    assert (structured["truncated"], structured["truncated_reason"], structured["total_rows"]) == (
        True, "response_size_cap", 30,
    )
    assert structured["hint"].startswith(f"Result truncated at the 64 KiB response limit after {kept} of 30 rows.")
    more = {**structured, "rows": rows[:kept + 1], "hint": structured["hint"].replace(f"after {kept} ", f"after {kept + 1} ")}
    text = json.dumps(more, separators=(",", ":"), ensure_ascii=False)
    bigger = {**reply.message["result"], "structuredContent": more, "content": [{"type": "text", "text": text}]}
    assert result_bytes(bigger) > MAX_RESULT_BYTES  # one more row would not have fit


@pytest.mark.parametrize("version", VERSIONS)
def test_run_query_with_columns_too_wide_for_any_row_gets_the_bounded_oversize_error(version):
    columns = [f"column_with_a_long_name_{i:04d}" for i in range(2_500)]
    bq = FakeBQClient(rows=[{column: 1 for column in columns}], referenced_tables=[ORDERS_REF])
    with _wire(_gateway(ACME, bq=bq), version) as wire:
        for _ in range(2):  # never cached: a repeat fails the same way
            text = _tool_error(_call(wire, "run_query", {"sql": BOUNDED_SQL, "max_rows": 1}))
            assert text == f"{OVERSIZE} Select fewer or narrower columns, or aggregate in SQL."


@pytest.mark.parametrize("tool", ["get_metric", "get_concept"])
def test_an_oversized_definition_gets_a_bounded_recovery_error(tool):
    huge = "中" * 12_000  # 72,000 escaped bytes in each copy
    concept = next(c for c in ACME.concepts if c.concept_id == ACME.metrics[0].concept_id)
    config = replace(
        ACME, shipped=(),
        metrics=(replace(ACME.metrics[0], description=huge), *ACME.metrics[1:]),
        concepts=tuple(replace(c, body_markdown=huge) if c is concept else c for c in ACME.concepts),
    )
    with _wire(_gateway(config)) as wire:
        text = _tool_error(_call(wire, tool, VALID_ARGS[tool]))
    assert text == f"{OVERSIZE} Definition exceeds the 64 KiB limit; ask the data team."


@pytest.mark.parametrize("version", VERSIONS)
def test_issue_publish_requires_the_approved_content_and_probe_mode(triage_processes, version):
    wire, spy = triage_processes("issue_writes", version, isolated=True)
    def gh_calls():
        return [entry["argv"] for entry in _spy_entries(spy) if entry.get("backend") == "gh"]

    args = VALID_ARGS["preview_spec_issue"]
    preview = _success(_call(wire, "preview_spec_issue", args))
    assert set(preview) == {"preview", "preview_digest"}
    assert gh_calls() == [["issue", "list"]]
    digest = preview["preview_digest"]
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest)

    approved = {**args, "preview_digest": digest, "confirm": True}
    invalid = [{key: value for key, value in approved.items() if key != field}
               for field in ("confirm", "preview_digest")]
    invalid += [{**approved, "confirm": value} for value in (False, 1, "true")]
    invalid += [{**approved, "preview_digest": "sha256:bad"}]
    for arguments in invalid:
        before = spy.read_bytes()
        text = _tool_error(_call(wire, "create_spec_issue", arguments))
        if arguments.get("confirm") is False:
            assert text == "confirm must be true after explicit user approval of the previewed issue."
            assert gh_calls() == [["issue", "list"]]
        else:
            assert text.startswith("Invalid arguments for create_spec_issue:")
            assert spy.read_bytes() == before

    mismatch = "The spec or probe mode changed since the preview. Re-run preview and obtain fresh approval."
    assert _tool_error(_call(wire, "create_spec_issue", {**approved, "live_bq": True})) == mismatch
    assert gh_calls() == [["issue", "list"]]
    changed = spy.with_suffix(".runs")
    changed.write_text("41")
    assert _tool_error(_call(wire, "create_spec_issue", approved)) == mismatch
    assert gh_calls() == [["issue", "list"]]

    changed.write_text("40")
    created = _success(_call(wire, "create_spec_issue", approved))
    assert set(created) == {"created", "number", "url", "labels"}
    assert created["created"] is True and created["number"] == 12
    assert created["labels"] == preview["preview"]["labels"]
    assert json.loads(spy.with_suffix(".issue").read_text())["body"] == preview["preview"]["body"]
    existing = {"number": 12, "url": created["url"], "state": "OPEN"}
    assert _success(_call(wire, "create_spec_issue", approved)) == {"created": False, "existing": existing}
    assert _success(_call(wire, "preview_spec_issue", args)) == {**preview, "existing": existing}
    assert gh_calls() == [["issue", "list"]] * 2 + [["issue", "create"]] + [["issue", "list"]] * 3


def test_an_oversized_issue_preview_names_only_the_dry_run_command(monkeypatch, triage_command, tmp_path):
    monkeypatch.setattr(evidence, "synthesize_spec", lambda *args, **kwargs: SimpleNamespace(spec={"key": CLUSTER_KEY}))
    monkeypatch.setattr(
        issues, "preview_issue",
        lambda *args, **kwargs: {"repo": "acme/commerce-estate", "title": "t", "labels": [], "body": "x" * 70_000},
    )
    monkeypatch.setattr(issues, "find_existing_issue", lambda *args, **kwargs: None)
    with _wire(_triage_app(enable_github_preview=True)) as wire:
        text = _tool_error(_call(wire, "preview_spec_issue", VALID_ARGS["preview_spec_issue"]))
    recovery = text.removeprefix(f"{OVERSIZE} Use refdesk spec ")
    command, _, mode = recovery.partition(" (")
    assert command == "--config <gateway.yaml> --cluster-key <key> --create-issue --dry-run"
    assert mode == "add --live-bq unless live_bq was false)."

    spy = tmp_path / "spy.jsonl"
    for probe in ((), ("--live-bq",)):
        args = command.split()[2:]
        args[1] = CLUSTER_KEY
        cmd, env = triage_command("spec", spy, (*args, *probe))
        result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30, check=True)
        assert json.loads(result.stdout)["dry_run"] is True
    assert [entry["argv"] for entry in _spy_entries(spy) if entry.get("backend") == "gh"] == [["issue", "list"]] * 2


def _first_cursor(wire: HttpWire, tool: str, arguments: dict[str, Any]) -> str:
    return _success(_call(wire, tool, arguments))["next_cursor"]


def _forged(cursor: str, **position: Any) -> str:
    """`cursor` with its signed payload's position changed and the original MAC kept."""
    body, mac = cursor.split(".")
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    payload["p"] = {**payload["p"], **position}
    encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode()
    return f"{encoded}.{mac}"


def test_a_cursor_resumes_only_untampered_for_its_own_tool_and_arguments():
    config = replace(_wide_orders(), metrics=MANY_METRICS.metrics)
    with _wire(_gateway(config)) as wire:
        metrics = _first_cursor(wire, "list_metrics", {})
        columns = _first_cursor(wire, "describe_table", {"table": "orders_daily"})
        body, mac = metrics.split(".")
        flipped = ("B" if mac[0] == "A" else "A") + mac[1:]
        for bad in (f"{body}.{flipped}", _forged(metrics, o=1), metrics[:-4], f"{body}.", "not-a-cursor"):
            _cursor_rejected(_call(wire, "list_metrics", {"cursor": bad}), "list_metrics")
        _cursor_rejected(_call(wire, "list_tables", {"cursor": metrics}), "list_tables")  # another tool
        for table in ("curated_mart.orders_daily", "web_sessions_daily"):  # other arguments
            _cursor_rejected(_call(wire, "describe_table", {"table": table, "cursor": columns}), "describe_table")
        assert _success(_call(wire, "list_metrics", {"cursor": metrics}))["metrics"]  # the control resumes
        assert _success(_call(wire, "describe_table", {"table": "orders_daily", "cursor": columns}))["columns"]


def test_a_cursor_resumes_on_another_instance_only_under_the_same_keys_and_policy():
    with _wire(_gateway(MANY_METRICS)) as wire:
        cursor = _first_cursor(wire, "list_metrics", {})
    with _wire(_gateway(MANY_METRICS)) as wire:  # another instance of the same deployment
        assert _success(_call(wire, "list_metrics", {"cursor": cursor}))["metrics"]
    rotated = json.dumps({"acme": {"key": GATEWAY_KEY + "-rotated", "groups": [MARKETING]}})
    with _wire(_gateway(MANY_METRICS, keys_json=rotated), key=GATEWAY_KEY + "-rotated") as wire:
        _cursor_rejected(_call(wire, "list_metrics", {"cursor": cursor}), "list_metrics")
    policy = replace(MANY_METRICS, limits=replace(MANY_METRICS.limits, max_rows=MANY_METRICS.limits.max_rows - 1))
    assert policy.config_digest != MANY_METRICS.config_digest
    with _wire(_gateway(policy)) as wire:
        _cursor_rejected(_call(wire, "list_metrics", {"cursor": cursor}), "list_metrics")


def test_a_metric_change_alone_ends_open_list_metrics_cursors():
    changed = replace(MANY_METRICS, metrics=(*MANY_METRICS.metrics[:-1], _metric(399, caveats="Restated.")))
    assert changed.config_digest == MANY_METRICS.config_digest  # metric definitions are outside the policy digest
    with _wire(_gateway(MANY_METRICS)) as wire:
        cursor = _first_cursor(wire, "list_metrics", {})
    with _wire(_gateway(changed)) as wire:
        _cursor_rejected(_call(wire, "list_metrics", {"cursor": cursor}), "list_metrics")


def test_a_cursor_resumes_only_for_the_client_actor_and_groups_it_was_issued_to():
    two_clients = json.dumps({
        "acme": {"key": GATEWAY_KEY, "groups": [MARKETING]},
        "beta": {"key": GATEWAY_KEY + "-beta", "groups": [MARKETING]},
    })
    with TestClient(_gateway(MANY_METRICS, keys_json=two_clients)) as client:
        cursor = _first_cursor(HttpWire(client, MODERN), "list_metrics", {})
        beta = HttpWire(client, MODERN, key=GATEWAY_KEY + "-beta")  # same grant, another key
        _cursor_rejected(_call(beta, "list_metrics", {"cursor": cursor}), "list_metrics")

    with TestClient(_identity_app(MANY_METRICS)) as client:
        issued = HttpWire(client, MODERN, headers={"X-Client": "oauth", "X-Actor": "actor-1"})
        cursor = _first_cursor(issued, "list_metrics", {})
        assert _success(_call(issued, "list_metrics", {"cursor": cursor}))["metrics"]
        for headers in (
            {"X-Client": "oauth", "X-Actor": "actor-2"},  # same OAuth client, another person
            {"X-Client": "other", "X-Actor": "actor-1"},
            {"X-Client": "oauth", "X-Actor": "actor-1", "X-Groups": f"{MARKETING},group:default/analytics"},
        ):
            other = HttpWire(client, MODERN, headers=headers)
            _cursor_rejected(_call(other, "list_metrics", {"cursor": cursor}), "list_metrics")


def test_a_triage_cursor_is_bound_to_its_arguments_and_its_process(monkeypatch):
    rows = [{"sql_fingerprint": f"{i:016x}", "sample_sql": "x" * 3_000} for i in range(100)]
    monkeypatch.setattr(evidence, "list_dashboard_candidates", lambda *args, **kwargs: [dict(row) for row in rows])
    arguments = {"limit": 100, "include_sql": True}
    with _wire(_triage_app()) as wire:
        cursor = _first_cursor(wire, "list_dashboard_candidates", arguments)
        for changed in ({"limit": 99}, {"include_sql": False}):
            reply = _call(wire, "list_dashboard_candidates", {**arguments, **changed, "cursor": cursor})
            _cursor_rejected(reply, "list_dashboard_candidates")
        _cursor_rejected(_call(wire, "list_demand_clusters", {"cursor": cursor}), "list_demand_clusters")
        assert _success(_call(wire, "list_dashboard_candidates", {**arguments, "cursor": cursor}))["candidates"]
    with _wire(_triage_app()) as wire:  # another process: its own key and snapshots
        _cursor_rejected(_call(wire, "list_dashboard_candidates", {**arguments, "cursor": cursor}), "list_dashboard_candidates")


def test_a_metric_tie_asks_to_clarify_and_an_unlinked_metric_has_no_concept():
    tied = [_metric(i, synonyms=("gross takings",)) for i in (1, 2)]
    unlinked = _metric(3, name="basket_depth", display_name="Basket depth")
    config = replace(ACME, shipped=(), metrics=(*ACME.metrics, *tied, unlinked))
    with _wire(_gateway(config)) as wire:
        tie = _success(_call(wire, "get_metric", {"query": "gross takings"}))
        alone = _success(_call(wire, "get_metric", {"query": "basket_depth"}))
    assert tie["ambiguous"] is True and isinstance(tie["clarification"], str) and tie["clarification"]
    assert {tie["metric_id"], *tie["other_matches"]} >= {metric.metric_id for metric in tied}
    assert alone["metric_id"] == unlinked.metric_id and alone["concept"] is None
    assert alone["ambiguous"] is False and "clarification" not in alone
