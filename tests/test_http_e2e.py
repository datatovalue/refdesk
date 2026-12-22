"""HTTP end-to-end tests: `build_asgi_app` (auth -> request log -> MCP Streamable HTTP) over a real ASGI client,
with an in-memory BigQuery. Covers HTTP hygiene, per-key group binding, policy-filtered discovery and the
hardened run_query paths, plus `scripts/smoke_test.py` run unmodified against a live uvicorn server."""
from __future__ import annotations

import importlib.util
import json
import logging
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
import uvicorn
from starlette.testclient import TestClient
from test_server_and_triage import ROOT, OBS_CONFIG, FakeBQClient

from refdesk import telemetry
from refdesk.config import GatewayConfig, PolicyRule, load_gateway_config
from refdesk.mcp_common import (
    CURSOR_ERROR,
    MAX_RESULT_BYTES,
    CursorSigner,
    encode_cursor,
    estimate_tool_result_bytes,
    result_bytes,
    stamp_reserve,
)
from refdesk.server import GatewayRuntime, build_asgi_app, create_mcp_server
from refdesk.shipped import ShippedEntry

EDITORIAL_KEY = "test-key-editorial-0123456789"
ANALYTICS_KEY = "test-key-analytics-0123456789"
KEYS_JSON = json.dumps(
    {
        "claude_editorial": {"key": EDITORIAL_KEY, "groups": ["group:default/editorial"]},
        "claude_analytics": {"key": ANALYTICS_KEY, "groups": ["group:default/analytics"]},
    }
)
GROUPS_BY_CLIENT = {"claude_editorial": ["group:default/editorial"], "claude_analytics": ["group:default/analytics"]}
EXPECTED_TOOLS = {
    "list_tables": True,
    "describe_table": True,
    "gateway_context": True,
    "list_metrics": True,
    "get_metric": True,
    "get_concept": True,
    "run_query": True,
    "report_feedback": False,
}
REQUEST_ACTIVITY_COLUMNS = [
    "observation_date", "path", "claimed_crawler_family", "provider_category", "status", "request_count",
    "cache_hit_count",
]
ALLOWED_SQL = "SELECT path, provider_category FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


@pytest.fixture
def events():
    """Telemetry events captured on the `refdesk` logger itself (configure_logging() replaces root handlers)."""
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


class Gateway:
    def __init__(self, client: TestClient):
        self.client = client
        self.next_id = 0
        self.path = "/mcp"  # may carry selectors, e.g. "/mcp?read_only=true"

    def post(self, payload, key: str | None = ANALYTICS_KEY):
        headers = dict(MCP_HEADERS, **({"Authorization": f"Bearer {key}"} if key else {}))
        headers["MCP-Protocol-Version"] = "2025-06-18"
        return self.client.post(self.path, headers=headers, json=payload)

    def rpc(self, method: str, params: dict | None = None, key: str = ANALYTICS_KEY) -> dict:
        self.next_id += 1
        response = self.post({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}, key=key)
        assert response.status_code == 200, response.text
        envelope = response.json()
        assert "error" not in envelope, envelope
        return envelope["result"]

    def call(self, name: str, arguments: dict | None = None, key: str = ANALYTICS_KEY) -> dict:
        return self.rpc("tools/call", {"name": name, "arguments": arguments or {}}, key=key)


def _text(result: dict) -> str:
    return "\n".join(item["text"] for item in result["content"] if item.get("type") == "text")


@pytest.fixture
def make_gateway():
    clients: list[TestClient] = []

    def make(bq: FakeBQClient | None = None, config=None) -> Gateway:
        app, _ = build_asgi_app(config or load_gateway_config(OBS_CONFIG), bq_client=bq or FakeBQClient(), keys_json=KEYS_JSON)
        client = TestClient(app)
        client.__enter__()  # runs the MCP session manager lifespan
        clients.append(client)
        return Gateway(client)

    yield make
    for client in clients:
        client.__exit__(None, None, None)


def test_health_is_public(make_gateway):
    response = make_gateway().client.get("/health")
    assert response.status_code == 200
    assert response.text == "ok"


@pytest.mark.parametrize("authorization", [None, "Bearer wrong-key", f"Basic {ANALYTICS_KEY}", f"Bearer {ANALYTICS_KEY}x"])
def test_unauthenticated_post_gets_401_without_oauth_challenge(make_gateway, authorization):
    headers = dict(MCP_HEADERS, **({"Authorization": authorization} if authorization else {}))
    response = make_gateway().client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert response.status_code == 401
    assert response.json() == {"error": "unauthorized"}
    assert "www-authenticate" not in response.headers


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT"])
@pytest.mark.parametrize("key", [None, "wrong-key", ANALYTICS_KEY])
def test_non_post_on_mcp_gets_405_before_auth(make_gateway, method, key):
    headers = dict(MCP_HEADERS, **({"Authorization": f"Bearer {key}"} if key else {}))
    response = make_gateway().client.request(method, "/mcp", headers=headers)
    assert response.status_code == 405
    assert response.headers["allow"] == "POST"
    assert response.json() == {"error": "method_not_allowed"}
    assert "www-authenticate" not in response.headers


@pytest.mark.parametrize(
    "path", ["/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp"]
)
@pytest.mark.parametrize("key", [None, ANALYTICS_KEY])
def test_well_known_discovery_gets_plain_404(make_gateway, path, key):
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    response = make_gateway().client.get(path, headers=headers)
    assert response.status_code == 404
    assert response.json() == {"error": "not_found"}
    assert "www-authenticate" not in response.headers


def test_allowed_hosts_guard_the_whole_stack_in_public_order(make_gateway):
    """Lifespan already ran in make_gateway; health passes any Host; then Host (421) before 405, 401 and MCP."""
    gateway = make_gateway(config=replace(load_gateway_config(OBS_CONFIG), allowed_hosts=("refdesk.example.com",)))
    client, payload = gateway.client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    signed = dict(MCP_HEADERS, Authorization=f"Bearer {ANALYTICS_KEY}")
    assert client.get("/health", headers={"Host": "10.0.0.7:8080"}).status_code == 200
    for host in ("refdesk.example.com", "Refdesk.Example.com:443"):
        assert client.post("/mcp", json=payload, headers={**signed, "Host": host}).status_code == 200
    for method, headers in (("POST", signed), ("POST", MCP_HEADERS), ("GET", {})):
        response = client.request(method, "/mcp", json=payload, headers={**headers, "Host": "evil.example.com"})
        assert (response.status_code, response.json()) == (421, {"error": "misdirected_request"})
        assert "www-authenticate" not in response.headers and "allow" not in response.headers
    response = client.get("/.well-known/oauth-protected-resource", headers={"Host": "evil.example.com"})
    assert response.status_code == 421
    assert client.get("/mcp", headers={"Host": "refdesk.example.com"}).status_code == 405
    assert client.post("/mcp", json=payload, headers={**MCP_HEADERS, "Host": "refdesk.example.com"}).status_code == 401
    # Browser origins are unchanged: the gateway's own https origin and claude.ai pass, any other gets the SDK's 403.
    for origin, status in (("https://refdesk.example.com", 200), ("https://claude.ai", 200), ("https://evil.example", 403)):
        headers = {**signed, "Host": "refdesk.example.com", "Origin": origin}
        assert client.post("/mcp", json=payload, headers=headers).status_code == status


def test_oauth_groups_reach_mcp_policy_and_pseudonymous_telemetry(make_gateway, events, monkeypatch):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    issuer = "https://idp.example.com"
    audience = "refdesk-api"
    monkeypatch.setenv("REFDESK_OAUTH_ISSUER", issuer)
    monkeypatch.setenv("REFDESK_OAUTH_AUDIENCE", audience)
    monkeypatch.setenv("REFDESK_OAUTH_JWKS_URI", f"{issuer}/jwks")
    monkeypatch.setenv("REFDESK_OAUTH_GROUP_MAP", '{"warehouse-readers":"group:default/analytics"}')
    monkeypatch.setenv("REFDESK_ACTOR_HASH_SALT", "oauth-e2e-salt")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: {"keys": [{**public_key, "kid": "test-key"}]})
    subject = "operator@example.com"
    credential = jwt.encode(
        {"iss": issuer, "aud": audience, "sub": subject, "exp": int(time.time()) + 600, "groups": ["warehouse-readers"]},
        key,
        algorithm="RS256",
        headers={"kid": "test-key"},
    )
    gateway = make_gateway(config=replace(load_gateway_config(OBS_CONFIG), allow_static_keys_with_oauth=True))
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    response = gateway.post(payload, key=credential)
    assert response.status_code == 200
    assert response.json()["result"] == gateway.post(payload, key=ANALYTICS_KEY).json()["result"]
    # Without the opt-in the same deployment accepts the OAuth token and refuses the static key.
    jwt_only = make_gateway()
    assert jwt_only.post(payload, key=credential).status_code == 200
    assert jwt_only.post(payload, key=ANALYTICS_KEY).status_code == 401
    oauth_events = [event for event in events if event.get("client") == "oauth"]
    assert oauth_events
    assert all(event.get("actor_id", "").startswith("a_") for event in oauth_events)
    assert all(event["actor_groups"] == ["group:default/analytics"] for event in oauth_events)
    assert subject not in json.dumps(events)


def test_tools_list_has_exactly_eight_tools_with_hints_and_no_asker(make_gateway):
    tools = make_gateway().rpc("tools/list")["tools"]
    assert {t["name"] for t in tools} == set(EXPECTED_TOOLS)
    assert len(tools) == len(EXPECTED_TOOLS)
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"] is EXPECTED_TOOLS[tool["name"]], tool["name"]
        assert tool["annotations"]["destructiveHint"] is False
        assert "asker" not in tool["inputSchema"].get("properties", {}), tool["name"]
    feedback = next(tool for tool in tools if tool["name"] == "report_feedback")
    fields = feedback["inputSchema"]["properties"]  # identifier guidance lives on the fields it is about
    assert "identifier, e.g. table.column" in fields["missing_entity"]["description"]
    assert "snake_case metric name" in fields["stuck_metric"]["description"]


def test_disabled_feedback_advertises_only_read_only_tools(make_gateway):
    cfg = load_gateway_config(OBS_CONFIG)
    gateway = make_gateway(config=replace(cfg, feedback=replace(cfg.feedback, enabled=False)))
    tools = gateway.rpc("tools/list")["tools"]
    assert {t["name"]: t["annotations"]["readOnlyHint"] for t in tools} == {
        name: True for name in EXPECTED_TOOLS if name != "report_feedback"
    }
    response = gateway.post({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "report_feedback", "arguments": {"kind": "feature_request", "summary": "Should be refused."}},
    })
    assert response.status_code == 200  # 2025-06-18 carries JSON-RPC errors in a 200
    assert response.json() == {"jsonrpc": "2.0", "id": 7, "error": {"code": -32602, "message": "Unknown tool: report_feedback"}}


@pytest.mark.parametrize(
    ("enabled", "selector"), [(False, ""), (True, ""), (True, "?read_only=true")],
    ids=["feedback_disabled", "feedback_enabled", "feedback_hidden_by_selector"],
)
def test_agent_facing_text_offers_report_feedback_only_when_it_is_enabled_and_visible(make_gateway, enabled, selector):
    base = load_gateway_config(OBS_CONFIG)
    # Lets an undeclared table pass policy, so describe_table reaches its "not found" answer.
    analytics_reads_any = PolicyRule(
        rule_id="test.analytics_read_any", effect="permit", resource_kind="dataset", principal_groups=("group:default/analytics",)
    )
    cfg = replace(base, feedback=replace(base.feedback, enabled=enabled), policies=(*base.policies, analytics_reads_any))
    bq = FakeBQClient(
        rows=[], live_columns=REQUEST_ACTIVITY_COLUMNS + ["edge_colo"], forbidden=["acme-observatory.obs_curated.missing_table"]
    )
    gateway = make_gateway(bq, config=cfg)
    gateway.path += selector
    offered = enabled and not selector

    def error(result: dict) -> str:
        assert result["isError"] is True, result
        return _text(result)

    tools = gateway.rpc("tools/list")["tools"]
    concept_resource = gateway.post(
        {"jsonrpc": "2.0", "id": 99, "method": "resources/read", "params": {"uri": "concept://edge_request_activity"}},
        key=EDITORIAL_KEY,
    )
    uncontracted_sql = "SELECT edge_colo FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'"
    offers = {  # every place that offers `report_feedback` while it is registered
        "initialize instructions": gateway.rpc(
            "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
        )["instructions"],
        "tools/list": json.dumps(tools),
        "prompts/get analyze_metric": json.dumps(
            gateway.rpc("prompts/get", {"name": "analyze_metric", "arguments": {"metric_name": "page views"}})
        ),
        "guide://agent-skill": json.dumps(gateway.post(  # the whole rulebook: absent for a narrowed caller
            {"jsonrpc": "2.0", "id": 98, "method": "resources/read", "params": {"uri": "guide://agent-skill"}}
        ).json()),
        "describe_table missing": error(gateway.call("describe_table", {"table": "missing_table"})),
        "describe_table uncontracted": gateway.call("describe_table", {"table": "request_activity_daily"})["structuredContent"][
            "uncontracted_columns_note"
        ],
        "describe_table denied": error(gateway.call("describe_table", {"table": "request_activity_daily"}, key=EDITORIAL_KEY)),
        "describe_table denied qualified": error(
            gateway.call("describe_table", {"table": "obs_curated.request_activity_daily"}, key=EDITORIAL_KEY)
        ),
        "get_metric missing": error(gateway.call("get_metric", {"query": "qqqxyz"})),
        "get_metric hidden": error(gateway.call("get_metric", {"query": "ai crawler share"}, key=EDITORIAL_KEY)),
        "get_concept hidden": error(gateway.call("get_concept", {"query": "edge_request_activity"}, key=EDITORIAL_KEY)),
        "concept:// hidden": concept_resource.json()["error"]["message"],
        "run_query 0 rows": gateway.call("run_query", {"sql": ALLOWED_SQL})["structuredContent"]["hint"],
        "run_query policy denied": error(gateway.call("run_query", {"sql": ALLOWED_SQL}, key=EDITORIAL_KEY)),
        "run_query uncontracted column": error(gateway.call("run_query", {"sql": uncontracted_sql})),
    }
    prompts_list = json.dumps(gateway.rpc("prompts/list"))  # describes the prompt; never offers feedback
    assert "was not found in approved datasets" in offers["describe_table missing"]
    # A bare name names no dataset and confirms no table; a qualified one is told about exactly that table.
    assert "`request_activity_daily` is not a table your access groups may query" in offers["describe_table denied"]
    assert "obs_curated" not in offers["describe_table denied"]
    assert "not permitted to query `obs_curated.request_activity_daily`" in offers["describe_table denied qualified"]
    assert "not in the data contract" in offers["run_query uncontracted column"]
    access_offers = {name: text for name, text in offers.items() if "kind='access_request'" in text}
    assert sorted(access_offers) == (sorted([
        "concept:// hidden", "describe_table denied", "describe_table denied qualified", "get_concept hidden",
        "get_metric hidden", "run_query policy denied",
    ]) if offered else [])
    assert [name for name, text in access_offers.items() if "after confirming with them" not in text] == []

    assert ("Unknown resource: guide://agent-skill" in offers["guide://agent-skill"]) == bool(selector)
    # The skill export is not request-scoped: it follows `feedback.enabled` alone.
    assert ("report_feedback" in GatewayRuntime(cfg).semantic.export_claude_skill()) == enabled
    if offered:
        assert [name for name, text in offers.items() if "report_feedback" not in text] == []
    else:
        assert [name for name, text in {**offers, "prompts/list": prompts_list}.items() if "report_feedback" in text] == []


def test_identical_run_query_calls_over_http_share_one_bigquery_job(make_gateway, events):
    bq = FakeBQClient()
    gateway = make_gateway(bq)
    first = gateway.call("run_query", {"sql": ALLOWED_SQL})["structuredContent"]
    second = gateway.call("run_query", {"sql": ALLOWED_SQL})["structuredContent"]
    assert len(bq.job_configs) == 1
    assert (first["served_from"], second["served_from"]) == ("bigquery", "refdesk_cache")
    assert (second["bytes_billed"], second["cache_hit"]) == (0, True) and second["cached_at_utc"]
    assert first["data_as_of_utc"] is None and first["freshness_note"]  # the fake reports no refresh time
    queries = [e for e in events if e["event"] == "query"]
    assert [e["served_from"] for e in queries] == ["bigquery", "refdesk_cache"]
    assert queries[0]["rid"] != queries[1]["rid"]  # each logged under its own request


def _table_names(gateway: Gateway, key: str) -> set[str]:
    return {t["table"] for t in gateway.call("list_tables", key=key)["structuredContent"]["tables"]}


def test_two_keys_bind_distinct_groups_with_zero_cross_leakage(make_gateway, events):
    gateway = make_gateway()
    editorial, analytics = _table_names(gateway, EDITORIAL_KEY), _table_names(gateway, ANALYTICS_KEY)
    assert editorial == {"obs_curated.granted_page_views_daily", "obs_curated.gsc_site_impressions_daily"}
    assert {"obs_curated.request_activity_daily", "obs_telemetry.page_events_dedup"} <= analytics

    # Interleaved concurrent requests on one event loop: each sees only its own key's groups.
    keys = [EDITORIAL_KEY, ANALYTICS_KEY] * 12
    with ThreadPoolExecutor(max_workers=8) as pool:
        seen = list(pool.map(lambda key: (key, _table_names(gateway, key)), keys))
    for key, names in seen:
        assert names == (editorial if key == EDITORIAL_KEY else analytics)

    assert gateway.call("run_query", {"sql": ALLOWED_SQL}, key=EDITORIAL_KEY)["isError"] is True
    assert gateway.call("run_query", {"sql": ALLOWED_SQL}, key=ANALYTICS_KEY)["isError"] is False

    tagged = [e for e in events if e.get("client") in GROUPS_BY_CLIENT]
    assert len(tagged) > 2 * len(keys)
    for event in tagged:
        assert event["actor_groups"] == GROUPS_BY_CLIENT[event["client"]], event
        assert "actor_id" not in event  # static keys carry no per-user identity


def test_whats_new_reaches_each_key_only_for_tables_it_may_see(make_gateway, events):
    today = datetime.now(timezone.utc).date()
    shipped = (
        ShippedEntry("dc_0000000000000001", today, "other", ("obs_curated.granted_page_views_daily",)),
        ShippedEntry("dc_0000000000000002", today, "other", ("obs_curated.request_activity_daily",)),
    )
    cfg = load_gateway_config(OBS_CONFIG)
    gateway = make_gateway(config=replace(cfg, shipped=shipped))
    described = {t["name"]: t["description"] for t in gateway.rpc("tools/list")["tools"]}["list_tables"]
    assert "When the result has `whats_new`" in described

    editorial = gateway.call("list_tables", key=EDITORIAL_KEY)["structuredContent"]["whats_new"]
    analytics = gateway.call("list_tables", key=ANALYTICS_KEY)["structuredContent"]["whats_new"]
    assert [entry["tables"] for entry in editorial] == [["obs_curated.granted_page_views_daily"]]
    assert ["obs_curated.request_activity_daily"] in [entry["tables"] for entry in analytics]
    for entry in editorial + analytics:
        assert set(entry) == {"shipped", "change_type", "summary", "tables"} and entry["shipped"] == today.isoformat()
    assert "dc_000000000000000" not in json.dumps(events)  # entry ids and feedback links stay off telemetry


def test_restricted_metric_is_invisible_to_editorial_on_every_channel(make_gateway, events):
    gateway = make_gateway()
    listed = {m["name"] for m in gateway.call("list_metrics", key=EDITORIAL_KEY)["structuredContent"]["metrics"]}
    assert "ai_crawler_request_share" not in listed and "granted_page_views" in listed

    denied = gateway.call("get_metric", {"query": "ai crawler share"}, key=EDITORIAL_KEY)
    assert denied["isError"] is True
    text = _text(denied)
    assert "access_request" in text
    for secret in ("request_activity_daily", "provider_category", "SAFE_DIVIDE", "ai_crawler_request_share"):
        assert secret not in text
    denial = [e for e in events if e["event"] == "policy_denied" and e.get("tool") == "get_metric"]
    assert denial and denial[-1]["policy_rule"] == "policy.metric_source_denied"
    assert denial[-1]["denied_resource"] == "ai crawler share"

    metric_uri = "metric://ai_crawler_request_share"
    hidden = gateway.rpc("resources/read", {"uri": metric_uri}, key=EDITORIAL_KEY)["contents"][0]["text"]
    assert "not found" in hidden and "SAFE_DIVIDE" not in hidden
    skill = gateway.rpc("resources/read", {"uri": "guide://agent-skill"}, key=EDITORIAL_KEY)["contents"][0]["text"]
    # The metric, its formula and the restricted table's row are gone (a concept's authored
    # "not to be confused with" note may still name the table).
    for secret in ("ai_crawler_request_share", "training_crawler", "`obs_curated.request_activity_daily`"):
        assert secret not in skill

    # The analytics key still sees the metric everywhere.
    assert gateway.call("get_metric", {"query": "ai crawler share"})["structuredContent"]["name"] == "ai_crawler_request_share"
    assert "SAFE_DIVIDE" in gateway.rpc("resources/read", {"uri": metric_uri})["contents"][0]["text"]
    assert "ai_crawler_request_share" in gateway.rpc("resources/read", {"uri": "guide://agent-skill"})["contents"][0]["text"]


def test_hidden_concept_is_denied_on_tool_and_resource_without_its_body(make_gateway, events):
    gateway = make_gateway()
    body = next(c.body_markdown for c in load_gateway_config(OBS_CONFIG).concepts if c.concept_id.endswith("/edge_request_activity"))
    snippets = [line for line in body.splitlines() if len(line) > 30][:3]
    assert snippets

    denied = gateway.call("get_concept", {"query": "edge_request_activity"}, key=EDITORIAL_KEY)
    assert denied["isError"] is True and "access_request" in _text(denied)

    response = gateway.post(
        {"jsonrpc": "2.0", "id": 99, "method": "resources/read", "params": {"uri": "concept://edge_request_activity"}},
        key=EDITORIAL_KEY,
    )
    assert response.status_code == 200
    assert "access_request" in response.json()["error"]["message"]
    for text in (json.dumps(denied), response.text):
        assert "Edge Request Activity" not in text
        assert not any(snippet in text for snippet in snippets)

    denials = [e for e in events if e["event"] == "policy_denied" and e.get("tool") == "get_concept"]
    assert len(denials) == 2 and {e["policy_rule"] for e in denials} == {"policy.concept_source_denied"}
    assert all(e["client"] == "claude_editorial" for e in denials)

    assert gateway.call("get_concept", {"query": "page_view"}, key=EDITORIAL_KEY)["isError"] is False
    page_view = gateway.rpc("resources/read", {"uri": "concept://page_view"}, key=EDITORIAL_KEY)["contents"][0]["text"]
    assert page_view and "not found" not in page_view
    analytics = gateway.rpc("resources/read", {"uri": "concept://edge_request_activity"})["contents"][0]["text"]
    assert analytics == body


@pytest.mark.parametrize("enabled_first", [True, False])
def test_each_gateway_request_log_keeps_its_own_telemetry_setting(make_gateway, events, enabled_first):
    cfg = load_gateway_config(OBS_CONFIG)
    gateways = {}
    for flag in (enabled_first, not enabled_first):  # construction order
        gateways[flag] = make_gateway(config=replace(cfg, telemetry=replace(cfg.telemetry, enabled=flag)))
    for flag in (True, False, True, False):
        gateways[flag].call("list_tables")
    assert [e["event"] for e in events] == ["request_received", "table_inspect", "request"] * 2


def test_list_tables_carries_estate_notes(make_gateway):
    content = make_gateway().call("list_tables")["structuredContent"]
    assert content["estate_notes"] == load_gateway_config(OBS_CONFIG).instructions_extra.strip()
    assert "Pacific Time for GSC" in content["estate_notes"]


def test_describe_contracted_table_exposes_only_contract_columns(make_gateway):
    bq = FakeBQClient(live_columns=REQUEST_ACTIVITY_COLUMNS + ["edge_colo", "ray_id_sample"])
    described = make_gateway(bq).call("describe_table", {"table": "request_activity_daily"})["structuredContent"]
    assert [c["name"] for c in described["columns"]] == REQUEST_ACTIVITY_COLUMNS
    assert described["uncontracted_column_count"] == 2
    assert "report_feedback(kind='data_gap')" in described["uncontracted_columns_note"]
    assert "edge_colo" not in json.dumps(described)


def test_a_listed_table_with_a_name_past_256_characters_can_be_described(make_gateway):
    """BigQuery allows 1,024-character table names: one that list_tables discovers stays describable by every form."""
    long_name = "t" * 300
    cfg = GatewayConfig(
        server_name="Test", billing_project="acme-bill", data_project="acme-dwh", location="EU",
        default_dataset="curated", allowed_datasets=(("acme-dwh", "curated"),), default_allow_dataset=True,
    )

    class DiscoveryBQ(FakeBQClient):
        def list_tables(self, dataset: str):
            return [SimpleNamespace(table_id=long_name)]

    gateway = make_gateway(DiscoveryBQ(live_columns=["order_date"]), config=cfg)
    (listed,) = gateway.call("list_tables")["structuredContent"]["tables"]
    assert listed["table"] == f"curated.{long_name}"
    for name in (long_name, listed["table"], listed["fq_name"]):
        result = gateway.call("describe_table", {"table": name})
        assert result["isError"] is False, _text(result)
        described = result["structuredContent"]
        assert (described["fq_name"], [c["name"] for c in described["columns"]]) == (listed["fq_name"], ["order_date"])


def test_wide_result_is_trimmed_to_response_size_cap(make_gateway, events):
    rows = [{"path": f"/p/{i}", "blob": "x" * 1000} for i in range(300)]
    result = make_gateway(FakeBQClient(rows=rows)).call("run_query", {"sql": ALLOWED_SQL, "max_rows": 300})
    assert result["isError"] is False
    assert result_bytes(result) <= MAX_RESULT_BYTES
    content = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == content and len(result["content"]) == 1
    returned = content["rows"]
    assert 0 < len(returned) < len(rows)
    _assert_longest_fitting_prefix(content, rows)
    assert content["truncated"] is True and content["truncated_reason"] == "response_size_cap"
    assert content["total_rows"] == len(rows)
    assert content["hint"].startswith(f"Result truncated at the 64 KiB response limit after {len(returned)} of 300 rows.")
    query = [e for e in events if e["event"] == "query"][-1]
    assert query["truncated_reason"] == "response_size_cap" and query["rows_returned"] == len(returned)


def _assert_longest_fitting_prefix(content: dict, rows: list[dict]) -> None:
    """`content` holds the longest row prefix whose result fits the published 64 KiB budget on every protocol
    version (the 2026-07-28 serverInfo stamp included): one more row would not."""
    reserve = stamp_reserve(create_mcp_server(load_gateway_config(OBS_CONFIG), bq_client=FakeBQClient())[0])
    kept = len(content["rows"])
    assert content["rows"] == rows[:kept]
    assert estimate_tool_result_bytes(content, stamp_reserve=reserve) <= MAX_RESULT_BYTES
    more = {**content, "rows": rows[: kept + 1], "hint": content["hint"].replace(f"after {kept} of", f"after {kept + 1} of")}
    assert estimate_tool_result_bytes(more, stamp_reserve=reserve) > MAX_RESULT_BYTES


def test_a_one_row_result_that_fits_whole_is_returned_whole(make_gateway, events):
    """About 58 KB of row in both copies plus short metadata is under 64 KiB: no reserve may cut it to 0 rows."""
    rows = [{"blob": "x" * 29_000}]
    result = make_gateway(FakeBQClient(rows=rows)).call("run_query", {"sql": ALLOWED_SQL})
    assert result["isError"] is False and result_bytes(result) <= MAX_RESULT_BYTES
    content = result["structuredContent"]
    assert (content["rows"], content["truncated"], content["truncated_reason"]) == (rows, False, None)
    query = [e for e in events if e["event"] == "query"][-1]
    assert (query["rows_returned"], query["truncated"], query.get("truncated_reason")) == (1, False, None)


WIDE_COLUMNS = [f"column_with_a_long_name_{i:03d}" for i in range(240)]


def test_query_telemetry_matches_the_rows_delivered_fresh_and_from_cache(make_gateway, events):
    rows = [{column: "v" for column in WIDE_COLUMNS} for _ in range(30)]
    gateway = make_gateway(FakeBQClient(rows=rows))
    for served_from in ("bigquery", "refdesk_cache"):
        before = len(events)
        result = gateway.call("run_query", {"sql": ALLOWED_SQL, "max_rows": 30})
        content = result["structuredContent"]
        assert result["isError"] is False and content["served_from"] == served_from
        assert 0 < len(content["rows"]) < 30 and content["truncated_reason"] == "response_size_cap"
        _assert_longest_fitting_prefix(content, rows)
        (query,) = [e for e in events[before:] if e["event"] == "query"]
        assert (query["rows_returned"], query["truncated"], query["truncated_reason"], query["served_from"]) == (
            len(content["rows"]), True, "response_size_cap", served_from,
        )


def test_a_result_too_wide_for_any_row_is_an_error_in_telemetry_too(make_gateway, events):
    columns = [f"column_with_a_long_name_{i:04d}" for i in range(2_500)]
    gateway = make_gateway(FakeBQClient(rows=[{column: 1 for column in columns}]))
    for _ in range(2):  # an error is never cached: the second call fails the same way
        before = len(events)
        result = gateway.call("run_query", {"sql": ALLOWED_SQL, "max_rows": 1})
        assert result["isError"] is True and "structuredContent" not in result
        assert _text(result) == "Response exceeds the 64 KiB limit. Select fewer or narrower columns, or aggregate in SQL."
        emitted = events[before:]
        assert not [e for e in emitted if e["event"] == "query"]  # no delivered row count for an error
        (error,) = [e for e in emitted if e["event"] == "query_error"]
        assert error["error_class"] == "other" and error["reason"].startswith("Response exceeds the 64 KiB limit.")


FORGED_CURSOR = encode_cursor(  # well formed, but signed with a key this gateway does not hold
    CursorSigner.from_secret(b"not-this-gateway"), tool="list_tables", binding="0" * 64, position={"o": 1, "k": "0" * 16},
)


@pytest.mark.parametrize(
    "cursor", ["abc==", "a" * 513, "has space", "é", "abc", "aaa.bbb", FORGED_CURSOR],
    ids=["padding", "too_long", "space", "non_ascii", "no_signature", "bad_signature", "forged"],
)
def test_a_malformed_cursor_gets_the_restart_instruction_before_any_backend_call(make_gateway, cursor):
    bq = FakeBQClient()
    gateway = make_gateway(bq)
    calls = len(bq.get_table_calls) + len(bq.executed_sql)
    for tool, arguments in (("list_tables", {}), ("describe_table", {"table": "request_activity_daily"}), ("list_metrics", {})):
        result = gateway.call(tool, {**arguments, "cursor": cursor})
        assert result["isError"] is True and _text(result) == CURSOR_ERROR, (tool, _text(result))
    assert len(bq.get_table_calls) + len(bq.executed_sql) == calls


def test_a_malformed_cursor_beside_an_unknown_argument_reports_the_arguments(make_gateway):
    result = make_gateway().call("list_metrics", {"cursor": "abc==", "secret_extra": "SECRET-VALUE"})
    text = _text(result)
    assert result["isError"] is True and text.startswith("Invalid arguments for list_metrics: ")
    assert "1 unknown argument. Allowed: cursor" in text
    assert "SECRET-VALUE" not in text and "secret_extra" not in text and "abc==" not in text


def test_run_query_tool_without_max_rows_returns_configured_default_rows(make_gateway):
    cfg = load_gateway_config(OBS_CONFIG)
    bq = FakeBQClient(rows=[{"path": f"/p/{i}"} for i in range(20)])
    gateway = make_gateway(bq, config=replace(cfg, limits=replace(cfg.limits, max_rows=10, default_rows=5)))
    max_rows = {t["name"]: t for t in gateway.rpc("tools/list")["tools"]}["run_query"]["inputSchema"]["properties"]["max_rows"]
    assert (max_rows["default"], max_rows["minimum"], max_rows["maximum"]) == (5, 1, 10)

    for arguments, expected in (({}, 5), ({"max_rows": 10}, 10)):
        result = gateway.call("run_query", {"sql": ALLOWED_SQL, **arguments})
        assert result["isError"] is False
        assert len(result["structuredContent"]["rows"]) == expected, arguments

    jobs = len(bq.job_configs)
    over = gateway.call("run_query", {"sql": ALLOWED_SQL, "max_rows": 50})  # out of range: refused before BigQuery
    assert over["isError"] is True and "structuredContent" not in over
    assert _text(over) == "Invalid arguments for run_query: max_rows: Input should be less than or equal to 10."
    assert len(bq.job_configs) == jobs


def test_query_timeout_cancels_job_and_returns_tool_error(make_gateway, events):
    bq = FakeBQClient(result_error=FuturesTimeoutError())
    result = make_gateway(bq).call("run_query", {"sql": ALLOWED_SQL})
    assert result["isError"] is True
    assert "cancellation was requested" in _text(result)
    assert bq.cancelled == ["bquxjob_fake_123"]
    error = [e for e in events if e["event"] == "query_error"][-1]
    assert error["error_class"] == "timeout" and error["job_id"] == "bquxjob_fake_123"


def test_unexpected_exception_returns_generic_tool_error(make_gateway, events):
    bq = FakeBQClient(result_error=RuntimeError("boom at /srv/secret/path"))
    gateway = make_gateway(bq)
    response = gateway.post({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_query", "arguments": {"sql": ALLOWED_SQL}}})
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["isError"] is True
    assert _text(result) == "Error executing tool run_query: Internal query execution error."
    assert "boom" not in response.text and "Traceback" not in response.text
    error = [e for e in events if e["event"] == "query_error"][-1]
    assert error["error_class"] == "internal" and error["reason"].startswith("RuntimeError")


def test_config_disabled_telemetry_silences_events_but_keeps_feedback(make_gateway, events):
    cfg = load_gateway_config(OBS_CONFIG)
    gateway = make_gateway(config=replace(cfg, telemetry=replace(cfg.telemetry, enabled=False)))
    gateway.call("list_tables")
    feedback = gateway.call("report_feedback", {"kind": "feature_request", "summary": "Telemetry-off feedback check."})
    assert feedback["isError"] is False
    assert [e["event"] for e in events] == ["feedback"]


def _load_smoke_test():
    spec = importlib.util.spec_from_file_location("refdesk_smoke_test", ROOT / "scripts" / "smoke_test.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OBSERVATORY_SMOKE_ENV = {
    "REFDESK_SMOKE_SQL": ALLOWED_SQL,
    "REFDESK_SMOKE_PII_SQL": "SELECT client_id FROM obs_telemetry.page_events_dedup LIMIT 1",
    "REFDESK_SMOKE_TABLE": "obs_curated.request_activity_daily",
}


ORDERS_DAILY = SimpleNamespace(project="acme-analytics", dataset_id="curated_mart", table_id="orders_daily")


def _run_smoke_test(monkeypatch, capsys, config: GatewayConfig, args: list[str], env=None, referenced=None):
    """Run scripts/smoke_test.py unmodified against `config` served by uvicorn; its exit code and report lines."""
    for name in OBSERVATORY_SMOKE_ENV:
        monkeypatch.delenv(name, raising=False)
    for name, value in (env or {}).items():
        monkeypatch.setenv(name, value)
    bq = FakeBQClient(referenced_tables=referenced)
    app, _ = build_asgi_app(config, bq_client=bq, keys_json=KEYS_JSON)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="on"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline and thread.is_alive(), "uvicorn did not start"
        time.sleep(0.02)
    try:
        port = server.servers[0].sockets[0].getsockname()[1]
        monkeypatch.setenv("REFDESK_URL", f"http://127.0.0.1:{port}/mcp")
        monkeypatch.setenv("REFDESK_KEY", ANALYTICS_KEY)
        monkeypatch.setattr(sys, "argv", ["smoke_test.py", *args])
        exit_code = _load_smoke_test().main()
    finally:
        server.should_exit = True
        thread.join(timeout=10)
    report = [line for line in capsys.readouterr().out.splitlines() if line.startswith(("PASS", "FAIL", "WARN", "SKIP"))]
    return exit_code, report


@pytest.mark.parametrize(("config", "env", "referenced"), [
    (ROOT / "examples" / "acme-commerce" / "gateway.yaml", {}, [ORDERS_DAILY]),  # the script's --with-data defaults
    (OBS_CONFIG, OBSERVATORY_SMOKE_ENV, None),
])
def test_smoke_test_script_passes_against_live_server(monkeypatch, capsys, config, env, referenced):
    exit_code, report = _run_smoke_test(monkeypatch, capsys, load_gateway_config(config), ["--with-data"], env, referenced)
    assert exit_code == 0, report
    assert len(report) == 11 and all(line.startswith("PASS") for line in report), report


def _metrics_only_acme() -> GatewayConfig:
    """acme-commerce with net_revenue executable and no free-form SQL (`server.disable_run_query`)."""
    acme = load_gateway_config(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
    metrics = tuple(
        replace(m, executable=True, date_field="order_date") if m.name == "net_revenue" else m for m in acme.metrics
    )
    return replace(acme, metrics=metrics, disable_run_query=True)


def test_smoke_test_script_has_a_metrics_only_expectation(monkeypatch, capsys):
    metrics_only = _metrics_only_acme()
    exit_code, report = _run_smoke_test(monkeypatch, capsys, metrics_only, ["--metrics-only"])
    assert exit_code == 0, report
    assert len(report) == 8 and all(line.startswith("PASS") for line in report), report
    # With feedback.enabled: false the server leaves report_feedback unregistered; that is still a healthy server.
    no_feedback = replace(metrics_only, feedback=replace(metrics_only.feedback, enabled=False))
    exit_code, report = _run_smoke_test(monkeypatch, capsys, no_feedback, ["--metrics-only"])
    assert exit_code == 0, report
    assert len(report) == 8 and all(line.startswith("PASS") for line in report), report

    # The default expectation still wants free-form SQL, so it fails a metrics-only server ...
    exit_code, report = _run_smoke_test(monkeypatch, capsys, metrics_only, [])
    assert exit_code == 1 and "FAIL MCP tools/list — missing tools: run_query" in report, report
    # ... and the metrics-only expectation fails a server that offers run_query or lacks run_metric.
    acme = load_gateway_config(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
    exit_code, report = _run_smoke_test(monkeypatch, capsys, acme, ["--metrics-only"])
    assert exit_code == 1 and "FAIL MCP tools/list — missing tools: run_metric" in report, report
    with_sql = replace(metrics_only, disable_run_query=False)
    exit_code, report = _run_smoke_test(monkeypatch, capsys, with_sql, ["--metrics-only"])
    assert exit_code == 1 and any(
        line.startswith("FAIL MCP tools/list — run_query is offered") for line in report
    ), report
    # --with-data's queries need run_query, so the two flags are refused together before any request.
    exit_code, report = _run_smoke_test(monkeypatch, capsys, metrics_only, ["--metrics-only", "--with-data"])
    assert exit_code == 1 and report == [
        "FAIL setup — --with-data runs run_query, which a metrics-only server does not offer"
    ], report
