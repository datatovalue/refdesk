"""Per-request scoping of the gateway, over real ASGI HTTP in both protocol eras (2025-06-18 and 2026-07-28).

Selectors (`?read_only=`, `?toolsets=`, `X-MCP-Readonly`, `X-MCP-Toolsets`) narrow what one request may see. These
tests pin the selector grammar and its static HTTP 400; check that no channel a caller can read (instructions, tools,
prompts, resources, every tool's text) names a tool its selectors hide or a dataset it holds no grant on; that a hidden
tool never reaches validation, the cache, feedback or BigQuery; and that neither concurrent requests, shared query
results nor cursors carry one caller's visibility over to another.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from google.api_core import exceptions as gexc
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.testclient import TestClient
from test_server_and_triage import ROOT, FakeBQClient

import refdesk.mcp_common
from refdesk import auth, telemetry
from refdesk.config import ColumnSpec, GatewayConfig, PolicyRule, load_gateway_config
from refdesk.mcp_common import CURSOR_ERROR
from refdesk.server import build_asgi_app

LEGACY, MODERN = "2025-06-18", "2026-07-28"
VERSIONS = (LEGACY, MODERN)
ACME = load_gateway_config(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
MARKETING, ANALYTICS = "group:default/marketing", "group:default/analytics"
KEYS = {
    "marketing": "test-key-scoping-marketing-0123",
    "analytics": "test-key-scoping-analytics-0123",
    "nogrant": "test-key-scoping-nogrant-012345",
}
KEYS_JSON = json.dumps({
    "marketing": {"key": KEYS["marketing"], "groups": [MARKETING]},
    "analytics": {"key": KEYS["analytics"], "groups": [ANALYTICS]},
    "nogrant": {"key": KEYS["nogrant"], "groups": ["group:default/nobody"]},
})
# The specification, spelled out here rather than read back from the code under test.
TOOLSETS = {
    "catalog": ("list_tables", "describe_table", "gateway_context"),
    "metrics": ("list_metrics", "get_metric"),
    "concepts": ("get_concept",),
    "query": ("run_query",),
    "metric_query": ("run_metric",),
    "feedback": ("report_feedback",),
    "questions": ("list_questions", "get_question", "answer_question"),
}
ALL_TOOLS = (
    "list_tables", "describe_table", "gateway_context", "list_metrics", "get_metric", "get_concept", "run_query",
    "run_metric", "list_questions", "get_question", "answer_question", "report_feedback",
)
READ_ONLY_TOOLS = tuple(tool for tool in ALL_TOOLS if tool not in ("answer_question", "report_feedback"))
INVALID_SELECTOR = {
    "error": "invalid_selector",
    "allowed": {"read_only": ["true", "false"], "toolsets": ["catalog", "metrics", "concepts", "query", "metric_query", "feedback", "questions"]},
}
MODERN_META = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
ORDERS_REF = SimpleNamespace(project="acme-analytics", dataset_id="curated_mart", table_id="orders_daily")
DATE_RANGE = "order_date >= DATE '2026-12-01' AND order_date < DATE '2026-12-08'"
ORDERS_SQL = f"SELECT order_date FROM orders_daily WHERE {DATE_RANGE}"
NEUTRAL_EMPTY_HINT = "Query succeeded with 0 rows. Verify filter values or date range."
ALLOWLIST_IDS = ("acme-analytics.curated_mart", "acme-analytics.staging", "curated_mart", "staging", "dataset:")
VALID_ARGS = {
    "list_tables": {},
    "describe_table": {"table": "web_sessions_daily"},
    "list_metrics": {},
    "get_metric": {"query": "net_revenue"},
    "get_concept": {"query": "net_revenue"},
    "run_query": {"sql": ORDERS_SQL, "max_rows": 5},
    "run_metric": {"metric_id": "net_revenue", "start_date": "2026-12-01", "end_date": "2026-12-07"},
    "list_questions": {},
    "get_question": {"question_id": "q_orders_zz_country_spike", "run_evidence": False},
    "report_feedback": {"kind": "data_gap", "summary": "Weekly net revenue by marketing channel is missing."},
}

# Profiles of the leak sweep: what each selector must leave visible.
PROFILES = {
    **{f"?toolsets={name}": tools for name, tools in TOOLSETS.items()},
    "?toolsets=metrics,query": TOOLSETS["metrics"] + TOOLSETS["query"],
    "?read_only=true": READ_ONLY_TOOLS,
}


@dataclass
class Reply:
    status: int
    raw: bytes
    message: dict[str, Any]


class Wire:
    """Raw JSON-RPC to /mcp at one protocol version, as one key, with one query string and extra headers."""

    def __init__(self, client: TestClient, version: str, *, key: str = "marketing", query: str = "", headers=None):
        self.client, self.version, self.key, self.query = client, version, key, query
        self.headers = dict(headers or {})
        self.next_id = 0

    def send(self, method: str, params: dict[str, Any] | None = None) -> Reply:
        self.next_id += 1
        params = dict(params or {})
        headers = {
            "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
            "Authorization": f"Bearer {KEYS[self.key]}", "MCP-Protocol-Version": self.version, **self.headers,
        }
        if self.version == MODERN:
            headers["Mcp-Method"] = method
            name = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}.get(method)
            if name and isinstance(params.get(name), str):
                headers["Mcp-Name"] = params[name]
            params["_meta"] = MODERN_META
        body = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        response = self.client.post("/mcp" + self.query, headers=headers, content=json.dumps(body))
        return Reply(response.status_code, response.content, json.loads(response.content))

    def result(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        reply = self.send(method, params)
        assert reply.status == 200 and "error" not in reply.message, reply.raw
        return reply.message["result"]

    def call(self, name: str, arguments: dict[str, Any] | None = None) -> Reply:
        return self.send("tools/call", {"name": name, "arguments": arguments or {}})

    def handshake(self) -> Reply:
        """`initialize` on 2025-06-18; `server/discover` on 2026-07-28, which has no `initialize`."""
        if self.version == LEGACY:
            return self.send("initialize", {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
        return self.send("server/discover")

    def instructions(self) -> str:
        reply = self.handshake()
        assert reply.status == 200 and "error" not in reply.message, reply.raw
        return reply.message["result"]["instructions"]

    def tool_names(self) -> list[str]:
        return [tool["name"] for tool in self.result("tools/list")["tools"]]


def raw_post(client: TestClient, version: str, query: str = "", headers=(), key: str | None = "marketing"):
    """POST tools/list with `headers` as raw pairs, so a repeated header reaches the app twice."""
    pairs = [("Accept", "application/json, text/event-stream"), ("Content-Type", "application/json"),
             ("MCP-Protocol-Version", version), *headers]
    params: dict[str, Any] = {}
    if version == MODERN:
        pairs.append(("Mcp-Method", "tools/list"))
        params["_meta"] = MODERN_META
    if key:
        pairs.append(("Authorization", f"Bearer {KEYS[key]}"))
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params}
    return client.post("/mcp" + query, headers=pairs, content=json.dumps(body))


@contextmanager
def gateway(config: GatewayConfig = ACME, bq: FakeBQClient | None = None) -> Iterator[SimpleNamespace]:
    bq = bq if bq is not None else FakeBQClient(rows=[], referenced_tables=[ORDERS_REF])
    app, rt = build_asgi_app(config, bq_client=bq, keys_json=KEYS_JSON)
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, rt=rt, bq=bq)


@pytest.fixture
def events():
    """Telemetry events captured on the `refdesk` logger."""
    captured: list[dict] = []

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


def _text(result: dict[str, Any]) -> str:
    return "\n".join(item["text"] for item in result["content"] if item.get("type") == "text")


def _structured(reply: Reply) -> dict[str, Any]:
    assert reply.status == 200 and "error" not in reply.message, reply.raw
    result = reply.message["result"]
    assert not result.get("isError"), reply.raw
    return result["structuredContent"]


# --- Selector grammar ----------------------------------------------------------------------------------------------

VALID_SELECTORS = [
    ("", {}, ALL_TOOLS),
    *((f"?toolsets={name}", {}, tools) for name, tools in TOOLSETS.items()),
    ("?toolsets=metrics,query", {}, ("list_metrics", "get_metric", "run_query")),
    ("?toolsets=query,metrics", {}, ("list_metrics", "get_metric", "run_query")),  # order is not significant
    ("?toolsets=metrics%2Cquery", {}, ("list_metrics", "get_metric", "run_query")),  # percent-encoded comma
    ("?toolsets=catalog,metrics,concepts,query,metric_query,feedback,questions", {}, ALL_TOOLS),
    ("?read_only=true", {}, READ_ONLY_TOOLS),
    ("?read_only=false", {}, ALL_TOOLS),
    ("?read_only=true&toolsets=catalog,feedback", {}, TOOLSETS["catalog"]),
    ("?toolsets=feedback&read_only=false", {}, TOOLSETS["feedback"]),
    ("", {"X-MCP-Readonly": "true"}, READ_ONLY_TOOLS),
    ("", {"x-mcp-toolsets": "catalog,feedback"}, TOOLSETS["catalog"] + TOOLSETS["feedback"]),
    ("", {"X-Mcp-ToolSets": "concepts"}, TOOLSETS["concepts"]),  # header names are case-insensitive
    ("", {"X-MCP-Toolsets": "feedback,query", "X-MCP-Readonly": "true"}, TOOLSETS["query"]),
    ("?read_only=true", {"X-MCP-Readonly": "true"}, READ_ONLY_TOOLS),  # the same selector twice, agreeing
    ("?toolsets=metrics,query", {"X-MCP-Toolsets": "query,metrics"}, ("list_metrics", "get_metric", "run_query")),
    ("?toolsets=query", {"X-MCP-Readonly": "true"}, TOOLSETS["query"]),  # one selector per channel
]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("query", "headers", "expected"), VALID_SELECTORS)
def test_valid_selectors_narrow_tools_list_in_registration_order(version, query, headers, expected):
    with gateway() as gw:
        assert Wire(gw.client, version, query=query, headers=headers).tool_names() == list(expected)


INVALID_QUERIES = [
    "?toolsets=catalog,nope", "?toolsets=Catalog", "?toolsets=", "?toolsets=catalog,", "?toolsets=,catalog",
    "?toolsets=catalog,,query", "?toolsets=catalog,catalog", "?toolsets=catalog,%20query", "?toolsets=catalog+",
    "?toolsets=caf%C3%A9", "?read_only=TRUE", "?read_only=1", "?read_only=", "?read_only=yes", "?read_only",
    "?read_only=true,true", "?read_only=true&read_only=true", "?toolsets=catalog&toolsets=catalog",
    "?toolsets=catalog&", "?&toolsets=catalog", "?toolsets=catalog;read_only=true", "?exclude_tools=run_query",
    "?foo=bar", "?read_only=true&toolsets=catalog&x=1", "?toolsets=feedback&read_only=true",
]
INVALID_HEADERS = [
    {"X-MCP-Readonly": "yes"}, {"X-MCP-Readonly": "true, true"}, {"X-MCP-Toolsets": "nope"},
    {"X-MCP-Toolsets": "catalog, query"}, {"X-MCP-Toolsets": "catalog,catalog"}, {"X-MCP-Toolsets": ""},
    {"X-MCP-Exclude-Tools": "run_query"}, {"X-MCP-Read-Only": "true"}, {"x-mcp-anything": "1"},
    {"X-MCP-Toolsets": "feedback", "X-MCP-Readonly": "true"},  # nothing left to show
]
MISMATCHES = [
    ("?read_only=true", {"X-MCP-Readonly": "false"}),
    ("?toolsets=catalog", {"X-MCP-Toolsets": "metrics"}),
    ("?toolsets=catalog", {"X-MCP-Toolsets": "catalog,metrics"}),
    ("?toolsets=catalog", {"X-MCP-Toolsets": "nope"}),  # one side invalid
    ("?read_only=false", {"X-MCP-Toolsets": "feedback", "X-MCP-Readonly": "true"}),
]


def _assert_invalid(response) -> None:
    assert response.status_code == 400, response.content
    assert response.json() == INVALID_SELECTOR
    assert response.headers["content-type"].startswith("application/json")


@pytest.mark.parametrize("version", VERSIONS)
def test_invalid_selectors_get_one_static_400(version):
    with gateway() as gw:
        for query in INVALID_QUERIES:
            _assert_invalid(raw_post(gw.client, version, query))
        for headers in INVALID_HEADERS:
            _assert_invalid(raw_post(gw.client, version, headers=list(headers.items())))
        for query, headers in MISMATCHES:
            _assert_invalid(raw_post(gw.client, version, query, headers=list(headers.items())))
        assert raw_post(gw.client, version).status_code == 200  # the control


def test_the_oauth_worker_gives_the_same_selector_guidance_as_the_gateway():
    """The example OAuth Worker answers a malformed selector header itself; its allowed values must be the gateway's."""
    source = (ROOT / "examples" / "cloudflare-oauth-worker" / "src" / "index.ts").read_text(encoding="utf-8")
    block = source.split("const INVALID_SELECTOR = {", 1)[1].split("\n};", 1)[0]
    worker = {name: json.loads(values) for name, values in re.findall(r"(read_only|toolsets): (\[[^\]]*\])", block)}
    assert worker == INVALID_SELECTOR["allowed"] == refdesk.mcp_common.invalid_selector_body()["allowed"]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("pairs", [
    [("X-MCP-Readonly", "true"), ("X-MCP-Readonly", "true")],
    [("X-MCP-Readonly", "true"), ("x-mcp-readonly", "false")],
    [("X-MCP-Toolsets", "catalog"), ("x-mcp-toolsets", "catalog")],
    [("X-MCP-Toolsets", "catalog"), ("X-MCP-Toolsets", "query")],
])
def test_repeated_raw_selector_headers_are_refused_not_folded(version, pairs):
    with gateway() as gw:
        _assert_invalid(raw_post(gw.client, version, headers=pairs))


@pytest.mark.parametrize("version", VERSIONS)
def test_authentication_is_judged_before_selectors(version):
    with gateway() as gw:
        for key in (None, "nope"):
            headers = [("X-MCP-Exclude-Tools", "x")] + ([("Authorization", "Bearer wrong-key")] if key else [])
            response = raw_post(gw.client, version, "?toolsets=nope", headers=headers, key=None)
            assert response.status_code == 401 and response.json() == {"error": "unauthorized"}
        assert gw.client.get("/health?toolsets=nope").text == "ok"  # selectors are an /mcp concern only


def test_unmapped_oauth_callers_get_403_before_selectors_and_selectors_reach_the_request(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())), "kid": "k"}
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: {"keys": [public]})
    monkeypatch.setenv("REFDESK_ACTOR_HASH_SALT", "scoping-salt")
    seen: list[Any] = []

    async def echo(scope, receive, send):
        await Request(scope, receive).body()
        seen.append(telemetry.current_visible_tools.get())
        await JSONResponse({"ok": True})(scope, receive, send)

    oauth = auth.OAuthConfig(issuer="https://idp.example.com", audience="refdesk", jwks_uri="https://idp.example.com/jwks",
                             group_map={"analyst": ANALYTICS})
    tools = dict.fromkeys(READ_ONLY_TOOLS, True) | {"report_feedback": False}
    app = auth.AuthMiddleware(echo, ACME, keys_json="{}", oauth=oauth, tools=tools)

    def bearer(groups: list[str]) -> dict[str, str]:
        claims = {"iss": "https://idp.example.com", "aud": "refdesk", "sub": "p@example.com",
                  "exp": int(time.time()) + 600, "groups": groups}
        return {"Authorization": "Bearer " + jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k"})}

    client = TestClient(app)  # no lifespan: `echo` is a bare ASGI app
    unmapped = client.post("/mcp?toolsets=nope", headers={**bearer(["other"]), "X-MCP-Typo": "1"})
    assert unmapped.status_code == 403 and unmapped.json() == {"error": "forbidden"}
    _assert_invalid(client.post("/mcp?toolsets=nope", headers=bearer(["analyst"])))
    assert seen == []  # neither refusal reached the app
    assert client.post("/mcp?toolsets=query", headers={**bearer(["analyst"]), "X-MCP-Readonly": "true"}).status_code == 200
    assert client.post("/mcp", headers=bearer(["analyst"])).status_code == 200
    assert seen == [frozenset({"run_query"}), None]
    assert telemetry.current_visible_tools.get() is None  # reset after each request


def test_a_selector_that_leaves_only_an_unregistered_tool_is_refused():
    disabled = replace(ACME, feedback=replace(ACME.feedback, enabled=False))
    with gateway(disabled) as gw:
        for version in VERSIONS:
            _assert_invalid(raw_post(gw.client, version, "?toolsets=feedback"))
            assert Wire(gw.client, version, query="?toolsets=feedback,query").tool_names() == ["run_query"]
            assert Wire(gw.client, version, query="?read_only=true").tool_names() == list(READ_ONLY_TOOLS)


# --- Cross-channel leak sweep ----------------------------------------------------------------------------------------

def _sweep(gw: SimpleNamespace, version: str, query: str, visible: tuple[str, ...]) -> list[tuple[str, bytes]]:
    """Every response a marketing or no-grant caller under `query` can read, apart from its own hidden-tool calls
    (which echo the name it sent)."""
    marketing = Wire(gw.client, version, query=query)
    nogrant = Wire(gw.client, version, key="nogrant", query=query)
    replies: list[tuple[str, Reply]] = [
        ("handshake", marketing.handshake()),
        ("tools/list", marketing.send("tools/list")),
        ("prompts/list", marketing.send("prompts/list")),
        ("prompts/get", marketing.send("prompts/get", {"name": "analyze_metric", "arguments": {"metric_name": "net_revenue"}})),
        ("resources/list", marketing.send("resources/list")),
        ("resources/templates/list", marketing.send("resources/templates/list")),
        *((f"resources/read {uri}", marketing.send("resources/read", {"uri": uri}))
          for uri in ("guide://agent-skill", "metric://net_revenue", "concept://net_revenue")),
        ("nogrant handshake", nogrant.handshake()),
    ]
    calls: list[tuple[str, Wire, str, dict[str, Any]]] = [
        ("list_tables", marketing, "list_tables", {}),  # carries a view's metadata note
        ("list_tables empty catalog", nogrant, "list_tables", {}),
        ("describe_table view", marketing, "describe_table", {"table": "web_sessions_daily"}),
        ("describe_table denied", marketing, "describe_table", {"table": "customer_events"}),
        ("list_metrics", marketing, "list_metrics", {}),
        ("get_metric", marketing, "get_metric", {"query": "net_revenue"}),
        ("get_metric missing", marketing, "get_metric", {"query": "qqqxyz"}),
        ("get_concept", marketing, "get_concept", {"query": "net_revenue"}),
        ("run_query 0 rows", marketing, "run_query", {"sql": ORDERS_SQL}),
        ("run_query uncontracted", marketing, "run_query", {"sql": f"SELECT secret_col FROM orders_daily WHERE {DATE_RANGE}"}),
        ("run_query outside", marketing, "run_query", {"sql": "SELECT a FROM `acme-analytics.other_ds.t`"}),
        ("run_query denied", marketing, "run_query", {"sql": "SELECT a FROM customer_events"}),
        ("run_query no grant", nogrant, "run_query", {"sql": ORDERS_SQL}),
        ("report_feedback", marketing, "report_feedback", VALID_ARGS["report_feedback"]),
    ]
    replies += [(label, wire.call(tool, arguments)) for label, wire, tool, arguments in calls if tool in visible]
    for label, reply in replies:
        assert reply.status in (200, 400), (label, reply.raw)
    return [(label, reply.raw) for label, reply in replies]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", list(PROFILES))
def test_no_channel_names_a_hidden_tool_or_an_ungranted_dataset(version, query):
    visible = PROFILES[query]
    hidden = [tool for tool in ALL_TOOLS if tool not in visible]
    with gateway() as gw:
        swept = _sweep(gw, version, query, visible)
    leaks = [(label, tool) for label, raw in swept for tool in hidden if tool.encode() in raw]
    assert leaks == []
    assert [label for label, raw in swept if b"staging" in raw] == []


@pytest.mark.parametrize("version", VERSIONS)
def test_the_sweep_sees_every_tool_and_feedback_offer_when_nothing_is_hidden(version):
    with gateway() as gw:
        swept = dict(_sweep(gw, version, "", ALL_TOOLS))
    assert [tool for tool in ALL_TOOLS if not any(tool.encode() in raw for raw in swept.values())] == []
    for label in ("handshake", "prompts/get", "list_tables empty catalog", "describe_table denied", "get_metric missing",
                  "run_query 0 rows", "run_query uncontracted", "run_query denied", "run_query no grant"):
        assert b"report_feedback" in swept[label], label  # each place the sweep checks does offer it when visible
    assert b"staging" not in b"".join(swept.values())  # marketing holds no staging grant, whatever it sees
    # Every access-request offer, wherever it comes from, is optional and follows the user's consent.
    offers = [label for label, raw in swept.items() if b"kind='access_request'" in raw]
    assert {"list_tables empty catalog", "describe_table denied", "run_query denied", "run_query no grant"} <= set(offers)
    assert [label for label in offers if b"after confirming with them" not in swept[label]] == []


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", ["", *PROFILES])
def test_instructions_are_one_text_per_selector_for_every_grant_and_name_no_dataset(version, query):
    with gateway() as gw:
        texts = {key: Wire(gw.client, version, key=key, query=query).instructions() for key in KEYS}
        other_era = Wire(gw.client, LEGACY if version == MODERN else MODERN, query=query).instructions()
    assert len(set(texts.values())) == 1 and other_era == texts["marketing"]
    text = texts["marketing"]
    assert [term for term in ALLOWLIST_IDS if term in text] == []
    visible = PROFILES.get(query, ALL_TOOLS)
    step_one = ("Before computing any KPI, call `get_metric(query)` and use its `canonical_sql` exactly. Use "
                "`list_metrics()` only to find a metric's name.")
    assert (step_one in text) == ("get_metric" in visible)
    steps = [line for line in text.splitlines() if line[:1].isdigit()]
    assert [line.split(".", 1)[0] for line in steps] == [str(n) for n in range(1, len(steps) + 1)]


@pytest.mark.parametrize("version", VERSIONS)
def test_hidden_prompts_and_resources_answer_exactly_as_absent_ones(version):
    def swapped(reply: Reply, fake: str, real: str) -> dict[str, Any]:
        """The absent probe's answer with the caller's own name in place of the absent one, under the hidden one's id."""
        return {**json.loads(reply.raw.decode().replace(fake, real)), "id": reply.message["id"] - 1}

    with gateway() as gw:
        catalog = Wire(gw.client, version, query="?toolsets=catalog")
        for arguments in ({"metric_name": "net_revenue"}, {}, {"bogus": 1}):
            hidden = catalog.send("prompts/get", {"name": "analyze_metric", "arguments": arguments})
            absent = catalog.send("prompts/get", {"name": "zz_absent_prompt", "arguments": arguments})
            assert "error" in hidden.message and hidden.status == absent.status
            assert hidden.message == swapped(absent, "zz_absent_prompt", "analyze_metric")
        for uri in ("metric://net_revenue", "concept://net_revenue", "guide://agent-skill"):
            hidden = catalog.send("resources/read", {"uri": uri})
            absent = catalog.send("resources/read", {"uri": "zzabsent://x"})
            assert "error" in hidden.message and hidden.status == absent.status
            assert hidden.message == swapped(absent, "zzabsent://x", uri)
        concepts = Wire(gw.client, version, query="?toolsets=concepts")
        assert concepts.result("resources/read", {"uri": "concept://net_revenue"})["contents"]
        assert [t["uriTemplate"] for t in concepts.result("resources/templates/list")["resourceTemplates"]] == ["concept://{name}"]
        # The guide needs every tool; the skill is scoped to the tools this caller sees.
        assert [r["uri"] for r in concepts.result("resources/list")["resources"]] == [
            "skill://acme-commerce/SKILL.md", "skill://acme-commerce/references/concepts.md",
        ]
        assert concepts.result("prompts/list")["prompts"] == []


@pytest.mark.parametrize("version", VERSIONS)
def test_analyze_metric_follows_the_tools_it_names(version):
    def prompt(query: str) -> str:
        result = Wire(gw.client, version, query=query).result(
            "prompts/get", {"name": "analyze_metric", "arguments": {"metric_name": "net_revenue"}}
        )
        return result["messages"][0]["content"]["text"]

    with gateway() as gw:
        full, narrowed, read_only = prompt(""), prompt("?toolsets=metrics,query"), prompt("?read_only=true")
        listed = [p["name"] for p in Wire(gw.client, version, query="?toolsets=metrics,query").result("prompts/list")["prompts"]]
    assert full == (
        "Calculate `net_revenue` for last 30 days.\n"
        "1. Call `get_metric` first to load the exact canonical SQL and caveats.\n"
        "2. Call `describe_table` on every source table.\n"
        "3. Run one aggregated `run_query` filtered by the partition column.\n"
        "4. Report the number first, followed by source table, timezone, and any caveats. If data or the metric "
        "definition is missing, offer to call `report_feedback`."
    )
    assert narrowed == (
        "Calculate `net_revenue` for last 30 days.\n"
        "1. Call `get_metric` first to load the exact canonical SQL and caveats.\n"
        "2. Run one aggregated `run_query` filtered by the partition column.\n"
        "3. Report the number first, followed by source table, timezone, and any caveats."
    )
    assert read_only == full.removesuffix(" If data or the metric definition is missing, offer to call `report_feedback`.")
    assert listed == ["analyze_metric"]


@pytest.mark.parametrize("version", VERSIONS)
def test_a_wide_contract_points_at_describe_table_only_where_it_is_visible(version):
    orders = next(table for table in ACME.tables if table.table == "orders_daily")
    wide = replace(orders, columns=orders.columns + tuple(ColumnSpec(f"c{i:04d}", personal_data="none") for i in range(150)))
    config = replace(ACME, tables=tuple(wide if table is orders else table for table in ACME.tables))
    sql = f"SELECT secret_col FROM orders_daily WHERE {DATE_RANGE}"
    with gateway(config) as gw:
        full = _text(Wire(gw.client, version).call("run_query", {"sql": sql}).message["result"])
        narrowed = _text(Wire(gw.client, version, query="?toolsets=query").call("run_query", {"sql": sql}).message["result"])
    assert "more; see describe_table]" in full and "report_feedback" in full
    assert narrowed == full.replace("; see describe_table", "").split(" If the user")[0]


@pytest.mark.parametrize("version", VERSIONS)
def test_guard_refusals_never_list_the_dataset_allowlist(version):
    bq = FakeBQClient(rows=[])
    bq._ref_tables = []  # a dry run that reads no table (the constructor treats an empty list as "use the default")
    with gateway(bq=bq) as gw:
        wire = Wire(gw.client, version)
        outside = _text(wire.call("run_query", {"sql": "SELECT a FROM `acme-analytics.other_ds.t`"}).message["result"])
        tableless = _text(wire.call("run_query", {"sql": "SELECT 1"}).message["result"])
    assert outside.endswith("Table `acme-analytics.other_ds.t` is outside the approved datasets for this gateway.")
    assert tableless.endswith("Query must reference at least one approved table.")
    assert [term for term in ALLOWLIST_IDS if term in outside + tableless] == []


def _renamed(unknown: Reply, hidden: Reply, name: bytes = b"customer_events") -> dict[str, Any]:
    """The unknown bare name's answer with the hidden name in its place, under the hidden request's id."""
    renamed = json.loads(unknown.raw.replace(b"zz_unknown_table", name))
    return {**renamed, "id": hidden.message["id"]}


TOOL_ERROR = "Error executing tool describe_table: "
ACCESS_REQUEST_OFFER = (
    " If the user needs it, you may optionally offer `report_feedback(kind='access_request', ...)` after confirming "
    "with them."
)


def _bare_name_denial(name: str, query: str) -> str:
    """What a caller is told for a bare table name it may not query; the offer only where report_feedback is visible."""
    sentence = (
        f"`{name}` is not a table your access groups may query: it does not exist in the approved datasets, or your "
        "groups have no grant."
    )
    return sentence + ("" if query else ACCESS_REQUEST_OFFER)


def _emitted(events: list[dict], start: int) -> list[tuple[Any, ...]]:
    """Every telemetry event since `start`, in order: its name, and beyond the request lifecycle what demand views read."""
    return [
        (e["event"],) if e["event"] in ("request_received", "request")
        else (e["event"], e.get("table"), e.get("denied_resource"), e.get("policy_rule"), e.get("found"))
        for e in events[start:]
    ]


class MissingTablesBQ(FakeBQClient):
    """A fake whose `get_table` answers NotFound for `missing`, as BigQuery does for a table that does not exist."""

    def __init__(self, missing: list[str], **kwargs):
        super().__init__(rows=[], referenced_tables=[ORDERS_REF], **kwargs)
        self.missing = frozenset(missing)

    def get_table(self, fq_name: str, retry=None, timeout=None):
        if fq_name in self.missing:
            raise gexc.NotFound(f"Not found: Table {fq_name}")
        return super().get_table(fq_name, retry=retry, timeout=timeout)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", ["", "?read_only=true"])
def test_a_bare_name_for_an_ungranted_table_reads_as_unknown_but_logs_the_real_table(version, query, events):
    with gateway() as gw:
        wire = Wire(gw.client, version, query=query)  # marketing: no grant on staging.customer_events
        start = len(events)
        hidden = wire.call("describe_table", {"table": "customer_events"})
        hidden_events = _emitted(events, start)
        start = len(events)
        unknown = wire.call("describe_table", {"table": "zz_unknown_table"})
        unknown_events = _emitted(events, start)
    assert b"staging" not in hidden.raw
    assert hidden.status == unknown.status and hidden.message["result"]["isError"] is True
    # The response is the unknown name's own, word for word, with only the name the caller sent changed.
    assert hidden.message == _renamed(unknown, hidden)
    # It names no dataset, not even the default one the bare name was resolved against, so it never claims that a
    # `curated_mart.customer_events` exists; it offers an access request, after consent, only where it may.
    assert _text(hidden.message["result"]) == TOOL_ERROR + _bare_name_denial("customer_events", query)
    assert b"curated_mart" not in hidden.raw
    # One demand record per call, the hidden one under the real table and contract ID.
    assert hidden_events == [
        ("request_received",),
        ("policy_denied", "staging.customer_events", "dataset:staging/customer_events", "policy.default_deny", None),
        ("request",),
    ]
    assert unknown_events == [
        ("request_received",),
        ("policy_denied", "curated_mart.zz_unknown_table", "curated_mart.zz_unknown_table", "policy.default_deny", None),
        ("request",),
    ]
    reason = next(e["reason"] for e in events if e.get("denied_resource") == "dataset:staging/customer_events")
    assert "`staging.customer_events`" in reason  # the real decision, kept in telemetry only


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", ["", "?read_only=true"])
def test_a_bare_name_for_an_ungranted_default_dataset_table_reads_as_unknown(version, query):
    with gateway() as gw:
        wire = Wire(gw.client, version, key="nogrant", query=query)  # no grant on curated_mart.orders_daily
        real = wire.call("describe_table", {"table": "orders_daily"})
        unknown = wire.call("describe_table", {"table": "zz_unknown_table"})
        qualified = wire.call("describe_table", {"table": "curated_mart.orders_daily"})
    assert real.message == _renamed(unknown, real, b"orders_daily")
    assert _text(real.message["result"]) == TOOL_ERROR + _bare_name_denial("orders_daily", query)
    assert b"curated_mart" not in real.raw
    # A caller who names the dataset is told about exactly that table, with the same consent-first offer.
    offer = (
        " If the user needs access, you may optionally offer `report_feedback(kind='access_request', ...)` after "
        "confirming with them."
    )
    assert _text(qualified.message["result"]) == TOOL_ERROR + (
        "Groups ['group:default/nobody'] are not permitted to query `curated_mart.orders_daily`." + ("" if query else offer)
    )


@pytest.mark.parametrize("version", VERSIONS)
def test_the_restricted_columns_note_is_one_text_in_every_scope_and_names_no_tool(version):
    with gateway() as gw:
        notes = {
            query: _structured(Wire(gw.client, version, key="analytics", query=query).call(
                "describe_table", {"table": "staging.customer_events"}
            ))["restricted_columns_note"]
            for query in ("", "?read_only=true", "?toolsets=catalog")
        }
    assert len(set(notes.values())) == 1
    note = notes[""]
    assert note.startswith("2 more column(s) are restricted for your access groups by policy")
    assert [tool for tool in ALL_TOOLS if tool in note] == []
    assert "customer_email" not in note and "customer_id" not in note


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", ["", "?read_only=true", "?toolsets=metrics"])
def test_a_missing_metric_hint_asks_for_its_source_tables_only_where_report_feedback_is_visible(version, query):
    with gateway() as gw:
        missing = Wire(gw.client, version, query=query).call("get_metric", {"query": "qqqxyz"})
    assert missing.message["result"]["isError"] is True
    offer = (
        "; if the user wants this KPI standardized, you may optionally offer `report_feedback(kind='missing_metric', "
        "stuck_metric=..., related_tables=[its source tables])` after confirming with them."
    )
    assert _text(missing.message["result"]) == "Error executing tool get_metric: " + (
        "No canonical metric found matching `qqqxyz`. Call `list_metrics` to see defined KPIs" + ("." if query else offer)
    )


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("lookup", ["not_found", "forbidden"])
def test_a_bare_name_for_a_forbidden_table_reads_as_not_found_but_logs_the_real_denial(version, lookup, events):
    rules = (  # marketing may read any table but this one, so the unknown bare name ends in "not found"
        PolicyRule("test.marketing_reads_any", "permit", "dataset", principal_groups=(MARKETING,)),
        PolicyRule("test.no_events", "forbid", "dataset", "dataset:staging/customer_events", (MARKETING,)),
    )
    config = replace(ACME, policies=(*ACME.policies, *rules))
    missing = [f"acme-analytics.curated_mart.{name}" for name in ("customer_events", "zz_unknown_table")]
    # The default-dataset lookup either finds no table or may not read its metadata.
    if lookup == "not_found":
        bq = MissingTablesBQ(missing)
    else:
        bq = FakeBQClient(rows=[], referenced_tables=[ORDERS_REF], forbidden=missing)
    with gateway(config, bq) as gw:
        wire = Wire(gw.client, version)
        start = len(events)
        hidden = wire.call("describe_table", {"table": "customer_events"})
        hidden_events = _emitted(events, start)
        start = len(events)
        unknown = wire.call("describe_table", {"table": "zz_unknown_table"})
        unknown_events = _emitted(events, start)
    assert b"staging" not in hidden.raw and b"was not found in approved datasets" in hidden.raw
    assert hidden.message == _renamed(unknown, hidden)
    # Only the denial under the real table: no table_inspect miss or metadata failure for the fallback beside it,
    # which demand views would count as a second record of the same call.
    assert hidden_events == [
        ("request_received",),
        ("policy_denied", "staging.customer_events", "dataset:staging/customer_events", "test.no_events", None),
        ("request",),
    ]
    metadata_failure = [("table_inspect", missing[1], None, None, False)] if lookup == "forbidden" else []
    assert unknown_events == [
        ("request_received",),
        *metadata_failure,
        ("table_inspect", "zz_unknown_table", None, None, False),
        ("request",),
    ]


# --- Hidden tools never run ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("query", "headers", "tool"), [
    ("?toolsets=catalog", {}, "run_query"),
    ("", {"X-MCP-Toolsets": "metrics"}, "run_query"),
    ("?read_only=true", {}, "report_feedback"),
    ("", {"X-MCP-Readonly": "true"}, "report_feedback"),
    ("?toolsets=query", {}, "describe_table"),
])
def test_a_hidden_tool_call_is_unknown_before_validation_cache_feedback_or_bigquery(version, query, headers, tool, events):
    bq = FakeBQClient(rows=[], referenced_tables=[ORDERS_REF])
    with gateway(bq=bq) as gw:
        wire = Wire(gw.client, version, query=query, headers=headers)
        for arguments in (VALID_ARGS[tool], {"extra_probe": "SECRET-7f3a"}, {}):
            before = len(events)
            reply = wire.call(tool, arguments)
            assert reply.message == {"jsonrpc": "2.0", "id": wire.next_id, "error": {"code": -32602, "message": f"Unknown tool: {tool}"}}
            assert reply.status == 200  # a JSON-RPC error, not a transport failure, on both versions
            assert [e["event"] for e in events[before:] if e["event"] not in ("request_received", "request")] == []
        assert (bq.executed_sql, bq.get_table_calls) == ([], [])
        assert (dict(gw.rt._result_cache), gw.rt._inflight) == ({}, {})
        full = Wire(gw.client, version)  # the control: the same call without selectors does run
        assert "error" not in full.call(tool, VALID_ARGS[tool]).message
    assert bq.executed_sql or bq.get_table_calls or any(e["event"] == "feedback" for e in events)


# --- Shared results and concurrency ----------------------------------------------------------------------------------

def _hint(reply: Reply) -> str:
    return _structured(reply)["hint"]


class GatedBQ(FakeBQClient):
    """A fake whose job results wait for `release`, after setting `started`; `barrier` (if set) makes every job's
    result wait until that many are running at once."""

    def __init__(self, barrier: threading.Barrier | None = None, **kwargs):
        super().__init__(rows=[], referenced_tables=[ORDERS_REF], **kwargs)
        self.started, self.release, self.barrier = threading.Event(), threading.Event(), barrier

    def query(self, sql: str, job_config=None):
        job = super().query(sql, job_config=job_config)
        if getattr(job_config, "dry_run", False):
            return job
        inner = job.result

        def result(timeout=None, max_results=None):
            self.started.set()
            if self.barrier is not None:
                self.barrier.wait(timeout=10)
            else:
                assert self.release.wait(timeout=10)
            return inner(timeout=timeout, max_results=max_results)

        job.result = result
        return job


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("first_scoped", [True, False], ids=["read_only_first", "full_first"])
def test_a_cached_result_carries_no_other_callers_feedback_offer(version, first_scoped):
    with gateway() as gw:
        scoped, full = Wire(gw.client, version, query="?read_only=true"), Wire(gw.client, version)
        order = (scoped, full) if first_scoped else (full, scoped)
        replies = {id(wire): wire.call("run_query", {"sql": ORDERS_SQL}) for wire in order}
        assert len(gw.bq.job_configs) == 1
    served = [_structured(replies[id(wire)])["served_from"] for wire in order]
    assert served == ["bigquery", "refdesk_cache"]
    assert _hint(replies[id(scoped)]) == NEUTRAL_EMPTY_HINT
    assert _hint(replies[id(full)]).startswith("Query succeeded with 0 rows.") and "report_feedback" in _hint(replies[id(full)])


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("leader_scoped", [True, False], ids=["read_only_leads", "full_leads"])
def test_an_in_flight_result_carries_no_other_callers_feedback_offer(version, leader_scoped):
    bq = GatedBQ()
    with gateway(bq=bq) as gw, ThreadPoolExecutor(2) as pool:
        scoped, full = Wire(gw.client, version, query="?toolsets=query"), Wire(gw.client, version)
        leader, follower = (scoped, full) if leader_scoped else (full, scoped)
        led = pool.submit(leader.call, "run_query", {"sql": ORDERS_SQL})
        assert bq.started.wait(timeout=10)
        (future,) = gw.rt._inflight.values()
        joined, wait = threading.Event(), future.result

        def result(*args, **kwargs):  # the follower is now waiting on the leader's job
            joined.set()
            return wait(*args, **kwargs)

        future.result = result
        followed = pool.submit(follower.call, "run_query", {"sql": ORDERS_SQL})
        assert joined.wait(timeout=10)
        bq.release.set()
        replies = {id(leader): led.result(timeout=10), id(follower): followed.result(timeout=10)}
    assert len(bq.job_configs) == 1
    assert [_structured(replies[id(w)])["served_from"] for w in (leader, follower)] == ["bigquery", "refdesk_cache"]
    assert _hint(replies[id(scoped)]) == NEUTRAL_EMPTY_HINT
    assert "report_feedback" in _hint(replies[id(full)])


@pytest.mark.parametrize("version", VERSIONS)
def test_concurrent_requests_with_other_selectors_never_share_visibility(version):
    selectors = ["", "?read_only=true", "?toolsets=query", "?toolsets=query,feedback", "?toolsets=catalog,query"]
    offers = [True, False, False, True, False]
    bq = GatedBQ(barrier=threading.Barrier(len(selectors)))
    with gateway(bq=bq) as gw, ThreadPoolExecutor(len(selectors) * 2) as pool:
        wires = [Wire(gw.client, version, query=query) for query in selectors]
        # Distinct SQL, so every request runs its own job and all of them are inside BigQuery at once.
        queries = [pool.submit(wire.call, "run_query", {"sql": ORDERS_SQL.replace("12-01", f"12-0{n + 1}")})
                   for n, wire in enumerate(wires)]
        listings = [pool.submit(Wire(gw.client, version, query=query).tool_names) for query in selectors]
        hints = [_hint(future.result(timeout=20)) for future in queries]
        names = [future.result(timeout=20) for future in listings]
    assert len(bq.job_configs) == len(selectors)
    assert [("report_feedback" in hint) for hint in hints] == offers
    assert names == [
        list(ALL_TOOLS), list(READ_ONLY_TOOLS), ["run_query"], ["run_query", "report_feedback"],
        [*TOOLSETS["catalog"], "run_query"],
    ]


# --- Cursors -----------------------------------------------------------------------------------------------------------

def _many_metrics() -> GatewayConfig:
    template = ACME.metrics[0]
    extra = tuple(
        replace(template, metric_id=f"metric:acme/m{i:04d}", name=f"m{i:04d}", display_name=f"Metric {i}",
                description="d" * 300, synonyms=(), concept_id="")
        for i in range(400)
    )
    return replace(ACME, shipped=(), metrics=ACME.metrics + extra)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_cursor_resumes_only_under_the_selectors_it_was_issued_under(version):
    def cursor_rejected(reply: Reply) -> None:
        result = reply.message["result"]
        assert result["isError"] is True and _text(result) == CURSOR_ERROR, reply.raw

    with gateway(_many_metrics()) as gw:
        wires = {query: Wire(gw.client, version, query=query) for query in ("", "?toolsets=metrics", "?read_only=true")}
        cursors = {query: _structured(wire.call("list_metrics"))["next_cursor"] for query, wire in wires.items()}
        for issued, cursor in cursors.items():
            for query, wire in wires.items():
                reply = wire.call("list_metrics", {"cursor": cursor})
                if query == issued:
                    assert _structured(reply)["metrics"]  # the control resumes
                else:
                    cursor_rejected(reply)
        header = Wire(gw.client, version, headers={"X-MCP-Toolsets": "metrics"})  # the same selector by header
        assert _structured(header.call("list_metrics", {"cursor": cursors["?toolsets=metrics"]}))["metrics"]
