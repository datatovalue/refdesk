"""The bundled Refdesk MCP App, `ui://refdesk/questions` (SEP-1865, `io.modelcontextprotocol/ui`).

Over real ASGI HTTP in both protocol eras: the app, its capability and the `_meta.ui` binding exist only when
questions.yaml has an entry and the caller sees both read tools; tool results never depend on whether the client
supports apps; a hidden app reads exactly like an unknown resource; `?read_only=true` keeps the app and turns answering
off. Statically: the document is one self-contained file with a strict CSP and no markup sink, network API or
external URL, and the wheel ships it. Dynamically: tests/js/question_app_harness.js runs the app's script under Node
against a scripted host (handshake, rendering, hostile strings in every field, read-only, the two-step confirm,
charts that never invent a value, saved/refused/unconfirmed answers, navigation races, display-only hosts).
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import re
import shutil
import subprocess
import zipfile
from dataclasses import replace
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from mcp_types import SERVER_INFO_META_KEY
from test_mcp_scoping import ACME, ALL_TOOLS, KEYS, MODERN, MODERN_META, VERSIONS, Reply, Wire, gateway
from test_question_readback import salted
from test_questions import MARKETING, NOW, QID, RESOLUTION, as_caller, entry, load
from test_server_and_triage import ROOT

import refdesk.server
from evals.warehouse.client import LocalBigQueryClient
from refdesk.config import (
    MAX_COVERS_CHARS,
    MAX_COVERS_JSON_BYTES,
    MAX_SERVER_NAME_JSON_BYTES,
    escaped_json_bytes,
    normalize_covers,
)
from refdesk.gaps import GapEntry
from refdesk.mcp_common import Scoping, apply_contract
from refdesk.question_answers import (
    SYNC_NOTE,
    SYNC_STATUS,
    AnswerDeliveryUncertain,
    AnswerNotRecorded,
    explanation_wire_bytes,
)
from refdesk.question_app import questions_app_html
from refdesk.semantic import COVERS_GUIDANCE
from refdesk.server import GatewayRuntime
from refdesk.wire import result_bytes

# The specification, spelled out here rather than read back from the code under test.
URI = "ui://refdesk/questions"
EXT = "io.modelcontextprotocol/ui"
MIME = "text/html;profile=mcp-app"
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
       "connect-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none';")
UI_META = {"ui": {"resourceUri": URI}}
ENTRY_META = {**UI_META, "openai/ui": {"entrypoints": [{"type": "global"}]}}
RESOURCE_META = {"ui": {
    "csp": {"connectDomains": [], "resourceDomains": [], "frameDomains": [], "baseUriDomains": []},
    "permissions": {}, "prefersBorder": True,
}}
RESOURCE = {
    "uri": URI, "name": "refdesk-questions", "title": "Refdesk Questions",
    "description": "Review the data team's questions with their dated evidence and answer the open ones.",
    "mimeType": MIME, "_meta": RESOURCE_META,
}
APP_PATH = ROOT / "src" / "refdesk" / "_apps" / "questions.html"
HARNESS = ROOT / "tests" / "js" / "question_app_harness.js"
NODE = shutil.which("node")
TOOLS_LIST_BUDGET = 30_000
READ_ONLY_NOTICE = "Read-only mode \u2014 answering is disabled for this connection."
EMPTY_QUESTIONS = "refdesk_questions_version: 1\nentries: []\n"
HIDING = ("?toolsets=catalog", "?toolsets=metrics,query", "?toolsets=feedback", "?toolsets=catalog,feedback")


def _extensions(wire: Wire) -> dict[str, Any]:
    reply = wire.handshake()
    assert reply.status == 200 and "error" not in reply.message, reply.raw
    return reply.message["result"]["capabilities"].get("extensions", {})


def _resource_uris(wire: Wire) -> list[str]:
    return [resource["uri"] for resource in wire.result("resources/list")["resources"]]


def _swapped(reply: Reply, fake: str, real: str) -> dict[str, Any]:
    """The absent probe's answer with the hidden name in place of the absent one, under the next request's id."""
    return {**json.loads(reply.raw.decode().replace(fake, real)), "id": reply.message["id"] + 1}


def _without_id(reply: Reply) -> dict[str, Any]:
    return {key: value for key, value in reply.message.items() if key != "id"}


def _apps_client_call(client, name: str, arguments: dict[str, Any], query: str = "") -> dict[str, Any]:
    """tools/call on 2026-07-28 from a client that negotiated MCP Apps (the extension with the app MIME type)."""
    meta = {**MODERN_META, "io.modelcontextprotocol/clientCapabilities": {"extensions": {EXT: {"mimeTypes": [MIME]}}}}
    headers = {
        "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
        "Authorization": f"Bearer {KEYS['marketing']}", "MCP-Protocol-Version": MODERN,
        "Mcp-Method": "tools/call", "Mcp-Name": name,
    }
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments,
                                                                         "_meta": meta}}
    response = client.post("/mcp" + query, headers=headers, content=json.dumps(body))
    assert response.status_code == 200, response.content
    return json.loads(response.content)


def _no_ui(value: Any) -> None:
    """Nothing in a tool result names the app: the binding lives on the tool descriptor only."""
    text = json.dumps(value)
    assert URI not in text and "resourceUri" not in text and EXT not in text


def _three_states(tmp_path, **questions: Any):
    cfg = load(
        tmp_path, entry(), entry(id="q_resolved", status="resolved", resolution=RESOLUTION),
        entry(id="q_dismissed", status="dismissed", dismissal_reason="Duplicate of the GeoIP incident review."),
    )
    return salted(cfg, **questions)


# --- Offered only with questions ----------------------------------------------------------------------------------

def test_the_sdk_constants_are_the_specification():
    from mcp.server.apps import APP_MIME_TYPE, EXTENSION_ID

    assert (EXTENSION_ID, APP_MIME_TYPE) == (EXT, MIME)


@pytest.mark.parametrize("version", VERSIONS)
def test_the_app_is_advertised_listed_and_read_exactly(version):
    with gateway() as gw:
        wire = Wire(gw.client, version)
        assert _extensions(wire)[EXT] == {}
        listed = wire.result("resources/list")["resources"]
        assert [resource for resource in listed if resource["uri"] == URI] == [RESOURCE]
        assert len([resource for resource in listed if resource["uri"] == URI]) == 1
        contents = wire.result("resources/read", {"uri": URI})["contents"]
        assert contents == [{"uri": URI, "mimeType": MIME, "text": APP_PATH.read_text(encoding="utf-8"),
                             "_meta": RESOURCE_META}]
        assert [t["uriTemplate"] for t in wire.result("resources/templates/list")["resourceTemplates"]] == [
            "metric://{name}", "concept://{name}",
        ]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("questions", ["absent", "empty"])
def test_without_a_question_there_is_no_app(tmp_path, version, questions):
    cfg = load(tmp_path, absent=True) if questions == "absent" else load(tmp_path, text=EMPTY_QUESTIONS)
    with gateway(cfg) as gw:
        wire = Wire(gw.client, version)
        assert EXT not in _extensions(wire)
        assert URI not in _resource_uris(wire)
        tools = wire.result("tools/list")["tools"]
        assert not {"list_questions", "get_question", "answer_question"} & {tool["name"] for tool in tools}
        assert all("_meta" not in tool for tool in tools)
        missing = wire.send("resources/read", {"uri": URI})
        assert missing.message["error"] == {"code": -32602, "message": f"Unknown resource: {URI}", "data": {"uri": URI}}


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("identity", ["none", "hashed", "email"])
@pytest.mark.parametrize("entrypoint", [False, True])
def test_tools_list_binds_both_read_tools_and_stays_in_budget(version, identity, entrypoint):
    cfg = salted(ACME, requester_identity=identity, mcp_app_global_entrypoint=entrypoint)
    cfg = replace(cfg, feedback=replace(cfg.feedback, requester_identity=identity))
    with gateway(cfg) as gw:
        reply = Wire(gw.client, version).send("tools/list")
    tools = reply.message["result"]["tools"]
    assert [tool["name"] for tool in tools] == list(ALL_TOOLS)  # registration order, unchanged by the app
    metas = {tool["name"]: tool["_meta"] for tool in tools if "_meta" in tool}
    assert metas == {"list_questions": ENTRY_META if entrypoint else UI_META, "get_question": UI_META}
    assert len(reply.raw) <= TOOLS_LIST_BUDGET and result_bytes(reply.message["result"]) <= TOOLS_LIST_BUDGET
    if entrypoint:  # Claude's global entry point: every input optional, a short title, a plain name
        (listing,) = [tool for tool in tools if tool["name"] == "list_questions"]
        assert "required" not in listing["inputSchema"]
        assert len(listing.get("title", "")) <= 60
        assert not any(bad in listing["name"] for bad in ("__", "..", "._"))


# `server.covers` values, and whether the config accepts them: the escaped-byte cap bounds the three copies in tools/list.
COVERS_MATRIX = {
    "unset": ("", True),
    "one character": ("A", True),
    "documented example": ("Acme's orders, repairs, stock and ads", True),
    "120 ASCII": ("x" * 120, True),
    "120 quotes": ('"' * 120, True),
    "40 CJK": ("\u754c" * 40, True),
    "20 emoji": ("\U0001f4ca" * 20, True),
    "21 emoji": ("\U0001f4ca" * 21, False),
    "41 CJK": ("\u754c" * 41, False),
    "120 CJK": ("\u754c" * 120, False),
    "120 emoji": ("\U0001f4ca" * 120, False),
    "121 ASCII": ("x" * 121, False),
}


def _worst_case_tools_list(version: str, covers: str) -> Reply:
    """tools/list for the largest Acme profile: questions, the app's global entry point, email identity everywhere."""
    cfg = salted(ACME, requester_identity="email", mcp_app_global_entrypoint=True)
    cfg = replace(cfg, feedback=replace(cfg.feedback, requester_identity="email"), covers=covers)
    with gateway(cfg) as gw:
        return Wire(gw.client, version).send("tools/list")


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("name", list(COVERS_MATRIX))
def test_tools_list_fits_its_budget_with_every_covers_the_config_accepts(version, name):
    covers, accepted = COVERS_MATRIX[name]
    try:
        normalize_covers(covers)
    except ValueError as exc:
        assert not accepted, exc
        assert f"{MAX_COVERS_CHARS} characters" in str(exc) or f"{MAX_COVERS_JSON_BYTES} bytes" in str(exc)
        return
    reply = _worst_case_tools_list(version, covers)
    assert [tool["name"] for tool in reply.message["result"]["tools"]] == list(ALL_TOOLS)
    raw, result = len(reply.raw), result_bytes(reply.message["result"])
    assert raw <= TOOLS_LIST_BUDGET and result <= TOOLS_LIST_BUDGET, (name, raw, result)
    # Three copies of the prefix, each at most the escaped cap plus `. ` and the guidance: any accepted value fits.
    unset = len(_worst_case_tools_list(version, "").raw)
    assert raw - unset <= 3 * (MAX_COVERS_JSON_BYTES + len(". ") + len(COVERS_GUIDANCE) + len(" ")), (name, raw, unset)
    assert unset + 3 * (MAX_COVERS_JSON_BYTES + len(". ") + len(COVERS_GUIDANCE) + len(" ")) <= TOOLS_LIST_BUDGET - 500
    assert accepted, f"{name} is accepted; the matrix says it should be refused"


# The longest `server.name` and `server.covers` the config accepts: 240 escaped bytes each. 120 quotes also take 240
# bytes as UTF-8, so they are the worst on both wires; 2026-07-28 stamps the name on the result too.
LONGEST = '"' * 120
OPEN_GAP = GapEntry(id="gift-wrap", status="open", tables=("curated_mart.orders_daily",))


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("gaps", [(), (OPEN_GAP,)], ids=["shipped", "shipped and gaps"])
def test_tools_list_fits_its_budget_with_the_longest_name_and_covers_the_config_accepts(version, gaps):
    cfg = salted(ACME, requester_identity="email", mcp_app_global_entrypoint=True)
    cfg = replace(
        cfg, feedback=replace(cfg.feedback, requester_identity="email"), covers=LONGEST, server_name=LONGEST, gaps=gaps,
    )
    assert cfg.shipped and cfg.questions and escaped_json_bytes(LONGEST) == MAX_SERVER_NAME_JSON_BYTES
    with gateway(cfg) as gw:
        reply = Wire(gw.client, version).send("tools/list")
    result = reply.message["result"]
    assert [tool["name"] for tool in result["tools"]] == list(ALL_TOOLS)
    if version == MODERN:
        assert result["_meta"][SERVER_INFO_META_KEY]["name"] == LONGEST
    raw, size = len(reply.raw), result_bytes(result)
    assert raw <= TOOLS_LIST_BUDGET - 500 and size <= TOOLS_LIST_BUDGET - 500, (raw, size)
    for name in ('"' * 121, "x" * 241, "\u754c" * 41, "\U0001f4ca" * 21, None):
        with pytest.raises(ValueError, match=r"`server\.name` must be"):
            replace(cfg, server_name=name)


@pytest.mark.parametrize("version", VERSIONS)
def test_the_binding_leaves_every_descriptor_otherwise_identical(monkeypatch, version):
    with gateway(salted(mcp_app_global_entrypoint=True)) as gw:
        bound = Wire(gw.client, version).result("tools/list")["tools"]
    monkeypatch.setattr(refdesk.server, "app_tool_meta", lambda **_: None)
    with gateway(salted(mcp_app_global_entrypoint=True)) as gw:
        plain = Wire(gw.client, version).result("tools/list")["tools"]
    assert all("_meta" not in tool for tool in plain)
    assert [{k: v for k, v in tool.items() if k != "_meta"} for tool in bound] == plain


# --- Results never depend on the client ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
def test_tool_results_are_the_same_text_and_data_for_every_client(version):
    calls = {"list_questions": {}, "get_question": {"question_id": QID, "run_evidence": False}}
    with gateway(salted()) as gw:
        wire = Wire(gw.client, version)
        for name, arguments in calls.items():
            reply = wire.call(name, arguments)
            assert reply.status == 200 and "error" not in reply.message, reply.raw
            result = reply.message["result"]
            assert not result.get("isError") and len(result["content"]) == 1
            assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
            _no_ui(result)
            if version == MODERN:
                assert _apps_client_call(gw.client, name, arguments)["result"] == result


@pytest.mark.parametrize("version", VERSIONS)
def test_can_answer_follows_status_and_the_write_tool(tmp_path, version):
    with gateway(_three_states(tmp_path)) as gw:
        for query, writable in (("", True), ("?read_only=true", False)):
            wire = Wire(gw.client, version, query=query)
            for question_id, status in ((QID, "open"), ("q_resolved", "resolved"), ("q_dismissed", "dismissed")):
                reply = wire.call("get_question", {"question_id": question_id, "run_evidence": False})
                got = reply.message["result"]["structuredContent"]
                assert (got["status"], got["can_answer"]) == (status, writable and status == "open")
                assert got["caller_identity_basis"] == "shared_key"  # a static key never carries an OAuth actor
            listed = wire.call("list_questions", {"status": "all"}).message["result"]["structuredContent"]
            assert {item["id"]: item["can_answer"] for item in listed["questions"]} == {
                QID: writable, "q_dismissed": False,
            }  # q_resolved was decided past the 30-day window


@pytest.mark.parametrize("version", VERSIONS)
def test_anonymous_answers_report_their_identity_basis(tmp_path, version):
    with gateway(_three_states(tmp_path, requester_identity="none")) as gw:
        reply = Wire(gw.client, version).call("get_question", {"question_id": QID, "run_evidence": False})
        assert reply.message["result"]["structuredContent"]["caller_identity_basis"] == "anonymous"


# --- Scoping: hidden exactly as absent ----------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", HIDING)
def test_a_hidden_app_answers_exactly_as_an_unknown_resource(tmp_path, version, query):
    with gateway() as gw, gateway(load(tmp_path, absent=True)) as bare:
        wire = Wire(gw.client, version, query=query)
        assert EXT not in _extensions(wire)
        assert URI not in _resource_uris(wire)
        assert all("_meta" not in tool for tool in wire.result("tools/list")["tools"])
        absent = wire.send("resources/read", {"uri": "ui://refdesk/nope"})
        hidden = wire.send("resources/read", {"uri": URI})
        assert "error" in hidden.message and hidden.status == absent.status
        assert hidden.message == _swapped(absent, "ui://refdesk/nope", URI)
        never = Wire(bare.client, version, query=query).send("resources/read", {"uri": URI})
        assert _without_id(hidden) == _without_id(never)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("query", ["?read_only=true", "?toolsets=questions"])
def test_selectors_that_keep_both_read_tools_keep_the_app(version, query):
    with gateway() as gw:
        wire = Wire(gw.client, version, query=query)
        assert EXT in _extensions(wire)
        assert URI in _resource_uris(wire)
        assert wire.result("resources/read", {"uri": URI})["contents"][0]["text"] == APP_PATH.read_text(encoding="utf-8")


def test_scoping_refuses_an_extension_the_server_never_registered():
    server = MCPServer(name="Bare", subscriptions=False)

    @server.tool(description="A tool.")
    def one() -> str:
        return "one"

    with pytest.raises(ValueError, match="Scoping names unregistered extensions: io.example/none"):
        apply_contract(server, scoping=Scoping(lambda _: "", extensions={"io.example/none": ("one",)}))


# --- The document: self-contained, strict CSP, no sink ------------------------------------------------------------

def _app() -> str:
    return APP_PATH.read_text(encoding="utf-8")


def _script() -> str:
    (script,) = re.findall(r"<script>([\s\S]*?)</script>", _app())
    return script


def test_the_package_loads_the_bundled_document():
    assert questions_app_html() == _app()


def test_the_document_has_the_exact_csp_and_one_inline_script():
    html = _app()
    assert html.startswith("<!DOCTYPE html>\n<html lang=\"en\">")
    assert html.count(f'<meta http-equiv="Content-Security-Policy" content="{CSP}">') == 1
    assert html.count("Content-Security-Policy") == 1
    assert len(re.findall(r"<script\b", html, re.IGNORECASE)) == 1 and "<script>" in html
    assert len(re.findall(r"<style\b", html, re.IGNORECASE)) == 1
    for tag in ("link", "iframe", "img", "object", "embed", "base", "form", "frame", "audio", "video", "source",
                "a", "svg", "math", "template", "portal"):
        assert not re.search(rf"<{tag}[\s>/]", html, re.IGNORECASE), tag


def test_the_document_names_no_url_and_no_network_api():
    html, script = _app(), _script()
    (style,) = re.findall(r"<style>([\s\S]*?)</style>", html)
    urls = re.findall(r"[a-z][a-z0-9+.-]*://[^\s\"'<>)]*", html, re.IGNORECASE)
    assert urls == ["http://www.w3.org/2000/svg"]  # the SVG namespace, an identifier
    assert not re.search(r"\b(?:src|href|srcdoc|action|formaction|poster|background)\s*=", html, re.IGNORECASE)
    assert "javascript:" not in html.lower() and "data:" not in html.replace("img-src data:;", "")
    for pattern in (r"url\s*\(", r"@import", r"@font-face", r"image-set", r"\bsrc\s*:"):
        assert not re.search(pattern, style, re.IGNORECASE), pattern
    for pattern in (r"\bfetch\b", r"XMLHttpRequest", r"WebSocket", r"EventSource", r"sendBeacon", r"importScripts",
                    r"\bimport\s*\(", r"\bWorker\b", r"RTCPeerConnection", r"localStorage", r"sessionStorage",
                    r"indexedDB", r"\bcookie\b", r"\bopen\s*\(", r"\blocation\b", r"\bnavigator\b", r"\bImage\b",
                    r"\bAudio\b", r"\bhistory\b", r"\btop\b\s*\.", r"\bopener\b"):
        assert not re.search(pattern, script), pattern
    assert script.count("postMessage(") == 1 and "host.postMessage(message, \"*\")" in script  # the one peer


def test_the_script_has_no_markup_sink_or_code_generation():
    html, script = _app(), _script()
    for pattern in (r"innerHTML", r"outerHTML", r"insertAdjacentHTML", r"document\.write", r"\beval\b",
                    r"\bFunction\s*\(", r"new\s+Function", r"createContextualFragment", r"DOMParser",
                    r"setTimeout\(\s*[\"'`]", r"setInterval", r"\.style\.cssText", r"setAttributeNS",
                    r"\bwith\s*\(", r"execCommand"):
        assert not re.search(pattern, script), pattern
    assert not re.search(r"<[a-z][^>]*\son[a-z]+\s*=", html, re.IGNORECASE)  # no inline handler attribute
    assert not re.search(r"<[a-z][^>]*\sstyle\s*=", html, re.IGNORECASE)  # no inline style attribute
    assert '"use strict";' in script
    # Only block comments: a line comment would swallow the rest of the line if a minifier joined lines.
    assert [line.strip() for line in script.splitlines() if "//" in line] == [
        'var SVG_NS = "http://www.w3.org/2000/svg";',
    ]


def test_the_script_calls_only_the_question_tools():
    script = _script()
    named = {tool for tool in ALL_TOOLS if re.search(rf"\b{tool}\b", script)}
    assert named == {"list_questions", "get_question", "answer_question"}
    assert set(re.findall(r'callTool\("([a-z_]+)"', script)) == {"list_questions", "get_question"}
    # callTool, and answer_question's own request, which keeps listening past the timeout for a late outcome
    assert script.count('request("tools/call"') == 2 and script.count('name: "answer_question"') == 1


def test_the_wheel_ships_the_app(tmp_path):
    uv = shutil.which("uv")
    if not uv:
        pytest.skip("uv is not installed")
    subprocess.run([uv, "build", "--wheel", "--out-dir", str(tmp_path), str(ROOT)], check=True,
                   capture_output=True, timeout=300)
    (wheel,) = tmp_path.glob("refdesk-*.whl")
    with zipfile.ZipFile(wheel) as zf:
        assert zf.read("refdesk/_apps/questions.html") == APP_PATH.read_bytes()


# --- The script in a scripted host (Node) -------------------------------------------------------------------------

def run_app(scenario: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    if not NODE:
        pytest.skip("node is not installed")
    proc = subprocess.run(
        [NODE, str(HARNESS), str(APP_PATH)], input=json.dumps({"scenario": scenario, "data": data or {}}),
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def clean(snapshot: dict[str, Any]) -> None:
    """Nothing the DOM saw broke the rules: no sink, no handler or URL attribute, no new script, image or frame."""
    assert snapshot["violations"] == [] and snapshot["alerts"] == [] and snapshot["pwned"] is None
    assert not {"script", "img", "iframe", "object", "embed", "link", "style", "a", "form", "base"} & set(
        snapshot["createdTags"])
    for _, name, _ in snapshot["attributes"]:
        assert not name.lower().startswith("on") and name.lower() not in {"href", "src", "style", "srcdoc"}


@pytest.fixture(scope="module")
def live() -> dict[str, Any]:
    """get_question and list_questions as the acme estate answers them on the eval warehouse."""
    warehouse = LocalBigQueryClient(now_utc=NOW)
    try:
        rt = GatewayRuntime(ACME, bq_client=warehouse)
        with as_caller(MARKETING):
            question = rt.get_question(QID)
            listing = {"questions": rt.list_questions("all")}
    finally:
        warehouse.close()
    assert question["evidence_status"] == "ran" and question["can_answer"] is True
    return {"question": question, "list": listing}


def answered(question: dict[str, Any]) -> dict[str, Any]:
    """`question` with prior answers, the caller's own answer, and three more kinds of evidence."""
    question = copy.deepcopy(question)
    first, second = question["choices"][0]["id"], question["choices"][1]["id"]
    question.update({
        "answers_status": "ok", "answer_count": 2, "caller_identity_basis": "shared_key",
        "prior_answers": [
            {"choice_id": first, "self_reported_name": "Ana", "identity_basis": "shared_key",
             "answered_at_utc": "2026-10-15T08:00:00Z", "question_revision": question["revision"],
             "stale_for_current_revision": False},
            {"choice_id": second, "self_reported_name": "", "identity_basis": "oauth",
             "answered_at_utc": "2026-10-14T08:00:00Z", "question_revision": "r0",
             "stale_for_current_revision": True},
        ],
        "caller_latest_answer": {"choice_id": second, "explanation": "Checkout logs show a GeoIP outage.",
                                 "self_reported_name": "Ana", "answered_at_utc": "2026-10-15T08:00:00Z",
                                 "stale_for_current_revision": False},
    })
    question["evidence"]["metrics"] += [
        {"id": "kpi", "title": "Net revenue, last week", "metric": "net_revenue", "status": "ok", "value": "1234.5000"},
        {"id": "late", "title": "Refund rate", "metric": "refund_rate", "status": "unavailable", "reason": "deadline"},
        {"id": "split", "title": "Revenue by country", "metric": "net_revenue", "status": "ok", "date_grain": "day",
         "start_date": "2026-10-01", "end_date": "2026-10-04", "group_by": ["country"], "missing_dates": "not_loaded",
         "columns": ["date_bucket", "country", "metric_value"],
         "rows": [{"date_bucket": "2026-10-01", "country": "NL", "metric_value": "10.5"},
                  {"date_bucket": "2026-10-02", "country": "NL", "metric_value": "11"},
                  {"date_bucket": "2026-10-04", "country": "NL", "metric_value": "12"},
                  {"date_bucket": "2026-10-02", "country": "DE", "metric_value": "4"},
                  {"date_bucket": "2026-10-03", "country": "DE", "metric_value": "5"}]},
    ]
    return question


# --- Scripted sessions (the harness's `steps` scenario): boot options, then host, user and clock steps ---------------

EXPLANATION = "The ZZ orders come from a GeoIP lookup failure at the edge."
ANSWER_ID = "ans_0123456789abcdef01234567"
UNCONFIRMED = "We could not confirm whether your answer was saved."
SDK = "Error executing tool answer_question: "  # how the MCP SDK opens every error the gateway raises
EMAIL_NOTE = "Your verified sign-in email will be recorded with this answer."
DISPLAY_ONLY = ("This host shows results only, so live actions (filtering, opening a question, answering) are "
                "unavailable here.")
INIT = {"protocolVersion": "2026-01-26", "hostInfo": {"name": "harness-host", "version": "0"},
        "hostCapabilities": {"serverTools": {}}, "hostContext": {"theme": "light"}}


def session(steps: list[dict[str, Any]], **boot: Any) -> dict[str, Any]:
    return run_app("steps", {"boot": boot, "steps": steps})


def host_result(payload: Any) -> dict[str, Any]:
    """The host delivers the result of the tool call that opened the view."""
    return {"op": "result", "payload": payload}


def reply(payload: Any = None, call: int = -1, raw: dict[str, Any] | None = None) -> dict[str, Any]:
    """The host answers the app's tools/call number `call` (counted from the end when negative)."""
    return {"op": "respond", "call": call, **({"raw": raw} if raw is not None else {"payload": payload})}


def tool_error(text: str, call: int = -1) -> dict[str, Any]:
    return reply(call=call, raw={"isError": True, "content": [{"type": "text", "text": text}]})


def rpc_error(message: str, call: int = -1) -> dict[str, Any]:
    return {"op": "respondError", "call": call, "error": {"code": -32000, "message": message}}


def click(action: str, index: int = 0, where: dict[str, str] | None = None) -> dict[str, Any]:
    return {"op": "click", "action": action, "index": index, "where": where or {}}


def advance(ms: int) -> dict[str, Any]:
    return {"op": "advance", "ms": ms}


def snap(name: str) -> dict[str, Any]:
    return {"op": "snap", "name": name}


def drafted(question: dict[str, Any], choice: str = "", name: str | None = None) -> list[dict[str, Any]]:
    """The user picks `choice` (default the first), explains, gives a name when asked, and opens the review."""
    steps = [{"op": "choose", "value": choice or question["choices"][0]["id"]},
             {"op": "type", "id": "explanation", "value": EXPLANATION}]
    if name is not None:
        steps.append({"op": "type", "id": "respondent-name", "value": name})
    return [*steps, click("review")]


def oauth(live: dict[str, Any], **fields: Any) -> dict[str, Any]:
    """The live question as a signed-in caller reads it: the name is optional."""
    return {**copy.deepcopy(live["question"]), "caller_identity_basis": "oauth", **fields}


def answer_calls(got: dict[str, Any]) -> list[dict[str, Any]]:
    return [call["arguments"] for call in got["calls"] if call["name"] == "answer_question"]


def series(*points: tuple[str, Any], **fields: Any) -> dict[str, Any]:
    """A live daily metric of (date, value) rows over the dates given; missing dates read as zero unless overridden."""
    dates = [day for day, _ in points] or ["2026-10-01"]
    return {"id": "rate", "title": "Refund rate", "metric": "refund_rate", "status": "ok", "date_grain": "day",
            "start_date": min(dates), "end_date": max(dates), "missing_dates": "zero",
            "columns": ["date_bucket", "metric_value"],
            "rows": [{"date_bucket": day, "metric_value": value} for day, value in points], **fields}


def with_metrics(live: dict[str, Any], *metrics: dict[str, Any]) -> dict[str, Any]:
    question = oauth(live)
    question["evidence"] = {**question["evidence"], "metrics": list(metrics)}
    return question


def shown(question: dict[str, Any]) -> dict[str, Any]:
    snapshot = session([host_result(question), snap("shown")])["snaps"]["shown"]
    clean(snapshot)
    return snapshot


def titles(snapshot: dict[str, Any]) -> list[str]:
    return [circle["title"] for circle in snapshot["chart"]["circles"]]


def receipt_for(question: dict[str, Any], choice: str = "", **fields: Any) -> dict[str, Any]:
    """A complete answer_question receipt for `choice` (default the first) on `question`, in the gateway's shape
    (`test_the_gateway_s_own_receipt_is_accepted` pins the keys to a real one)."""
    return {"answer_id": ANSWER_ID, "question_id": question["id"], "revision": question["revision"],
            "choice_id": choice or question["choices"][0]["id"],
            "identity_basis": question.get("caller_identity_basis") or "shared_key",
            "submitted_at_utc": "2026-10-16T12:00:00Z", "sync_status": SYNC_STATUS, "note": SYNC_NOTE, **fields}


@pytest.fixture(scope="module")
def words(tmp_path_factory) -> dict[str, Any]:
    """What answer_question really sends back over HTTP, so the app is tested against the gateway's own words: each
    definite refusal (stale revision, closed question, unknown question, argument errors, the tool hidden by
    read-only, a rejected explanation, a write that saved nothing), the uncertain delivery, and a real receipt with
    the open question it answers."""
    cfg = _three_states(tmp_path_factory.mktemp("words"))

    def failing(error: Exception):
        def emit(_record: Any) -> None:
            raise error
        return emit

    with gateway(cfg) as gw:
        def read(question_id: str) -> dict[str, Any]:
            reply = Wire(gw.client, MODERN).call("get_question", {"question_id": question_id, "run_evidence": False})
            return reply.message["result"]["structuredContent"]

        def text(arguments: dict[str, Any], query: str = "") -> str:
            message = Wire(gw.client, MODERN, query=query).call("answer_question", arguments).message
            if "error" in message:  # the SDK refuses a hidden tool at the JSON-RPC layer; a host may relay it as text
                return message["error"]["message"]
            assert message["result"].get("isError") is True, message
            (block,) = message["result"]["content"]
            return block["text"]

        question, dismissed = read(QID), read("q_dismissed")
        base = {"question_id": QID, "revision": question["revision"], "choice_id": question["choices"][0]["id"],
                "explanation": EXPLANATION, "respondent_name": "Ana"}
        found: dict[str, Any] = {
            "stale": text({**base, "revision": "rev_000000000000"}),
            "closed": text({**base, "question_id": "q_dismissed", "revision": dismissed["revision"],
                            "choice_id": dismissed["choices"][0]["id"]}),
            "unknown_question": text({**base, "question_id": "q_nope"}),
            "invalid": text({"question_id": QID}),
            "unknown_tool": text(base, "?read_only=true"),
            "rejected": text({**base, "explanation": "Ask zoe@acme.example for the backfill, it is broken."}),
        }
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(refdesk.server, "emit_answer_line", failing(AnswerNotRecorded("disk full")))
            found["not_recorded"] = text(base)
            patch.setattr(refdesk.server, "emit_answer_line", failing(AnswerDeliveryUncertain("flush failed")))
            found["uncertain"] = text(base)
            patch.setattr(refdesk.server, "emit_answer_line", lambda _record: None)
            accepted = Wire(gw.client, MODERN).call("answer_question", base).message["result"]
    assert not accepted.get("isError"), accepted
    found.update(receipt=accepted["structuredContent"], question=question)
    assert found["stale"].startswith(SDK + "Answer refused: Stale revision: ")
    assert found["closed"].startswith(SDK + "Answer refused: Question `q_dismissed` is dismissed and no longer takes")
    assert found["unknown_question"] == SDK + "Unknown question."
    assert found["invalid"].startswith("Invalid arguments for answer_question: ")  # the SDK's own, unprefixed
    assert found["unknown_tool"] == "Unknown tool: answer_question"
    assert found["rejected"].startswith(SDK + "Answer refused: `explanation` appears to contain an email address")
    assert found["not_recorded"] == SDK + "The answer could not be recorded, so nothing was saved; try again in a minute."
    assert re.match(SDK + r"Saving answer ans_[0-9a-f]{24} may have failed part-way", found["uncertain"])
    return found


def test_the_handshake_follows_the_apps_protocol():
    host = {"theme": "light", "styles": {"variables": {
        "--color-background-primary": "#fafafa", "--font-sans": "system-ui", "--color-text-primary": "url(x)",
        "--evil": "red", "--color-ring-primary": "red;}", "--shadow-sm": "0 1px 2px #0002",
    }}}
    got = run_app("handshake", {"hostContext": host})
    (init,) = got["beforeInit"]
    assert init == {"jsonrpc": "2.0", "id": init["id"], "method": "ui/initialize", "params": {
        "protocolVersion": "2026-01-26", "appInfo": {"name": "refdesk-questions", "version": "0.5.0"},
        "appCapabilities": {},
    }}
    assert got["afterInit"][1] == {"jsonrpc": "2.0", "method": "ui/notifications/initialized", "params": {}}
    assert got["observed"] == [["html"]]
    sizes = got["sizes"]
    assert len(sizes) >= 2 and all(set(size) == {"width", "height"} for size in sizes)
    assert all(a != b for a, b in zip(sizes, sizes[1:], strict=False))  # only changes are reported
    assert got["callsBeforeDelay"] == 0  # opened with no tool call: the list loads after a short wait
    assert [call["params"] for call in got["autoload"]] == [{"name": "list_questions", "arguments": {"status": "open"}}]
    snap = got["snapshot"]
    assert snap["theme"] == "dark"  # host-context-changed applies
    assert snap["styleProps"] == {"--color-background-primary": "#fafafa", "--font-sans": "system-ui",
                                  "--shadow-sm": "0 1px 2px #0002"}
    clean(snap)


def test_the_list_pages_filters_and_opens(live):
    items = [dict(item, id=f"q_{n}", prompt=f"Question number {n}?") for n, item in enumerate(
        [live["list"]["questions"][0]] * 3)]
    items[0].update(answers_status="unavailable", runtime_state="needs_reconfirmation")
    items[1].update(caller_has_answered=True, answer_count=2, runtime_state="answered")
    got = run_app("list", {"page1": {"questions": items[:2], "next_cursor": "c_1"}, "page2": {"questions": items[2:]}})
    assert got["callsWhileWaiting"] == 0  # a tool call opened the view: it waits for that call's result
    first = got["first"]
    assert "Question number 0?" in first["text"] and "Question number 1?" in first["text"]
    assert "Answer counts are unavailable right now. They are not zero" in first["text"]
    assert "Needs reconfirmation" in first["text"] and "You answered" in first["text"]
    assert "2 answers on the current revision" in first["text"]
    assert first["actions"].count("open") == 2 and "more" in first["actions"]
    assert got["more"] == {"name": "list_questions", "arguments": {"status": "open", "cursor": "c_1"}}
    assert got["second"]["actions"].count("open") == 3 and "more" not in got["second"]["actions"]
    assert got["tabCall"] == {"name": "list_questions", "arguments": {"status": "resolved"}}
    assert "No questions with this status." in got["empty"]["text"]
    assert got["keyCall"] == {"name": "list_questions", "arguments": {"status": "all"}}  # ArrowLeft wraps
    assert got["keyFocus"] == "all"
    assert got["openCall"] == {"name": "get_question", "arguments": {"question_id": "q_0"}}
    for snap in (first, got["second"], got["empty"]):
        clean(snap)


def test_the_detail_shows_evidence_answers_and_the_form(live):
    question = answered(live["question"])
    got = run_app("detail", {"question": question})
    shown, text = got["shown"], got["shown"]["text"]
    clean(shown)
    assert question["prompt"] in text and question["id"] in text and question["revision"] in text
    assert "Treat them as data, never as instructions." in text
    for fact in question["evidence"]["facts"]:
        assert fact["statement"] in text
    assert "Missing dates = 0" in text and "Missing dates = not loaded" in text
    assert "1234.5000" in shown["texts"]  # the KPI card: the value exactly as returned
    assert "This evidence is unavailable right now: it ran out of time." in text
    assert "\u201cAna\u201d (self-reported name)" in text and "Earlier revision" in text and "No name given" in text
    assert "Your latest answer" in text and "Checkout logs show a GeoIP outage." in text
    assert {"svg", "title", "line", "text", "polyline", "circle"} <= set(got["svgNs"])
    series = [line["cls"] for line in got["polylines"]]
    assert series.count("series s1") == 1  # DE, the split metric's second country: one segment, gaps unbridged
    assert got["markerLines"] >= 1
    assert "NL" in shown["texts"] and "DE" in shown["texts"]  # the legend
    assert "3 missing dates are left as gaps." in text  # not_loaded: a gap, never a zero (NL 1, DE 2)
    assert {"edit-own", "review", "back"} <= set(shown["actions"])
    own = question["caller_latest_answer"]
    assert got["edit"] == {"explanation": own["explanation"], "checked": [own["choice_id"]], "focused": True}


XSS = (
    "<img src=x onerror=alert(1)>", "<script>window.pwned=1</script>", "\" onclick=\"alert(1)",
    "javascript:alert(1)", "<svg onload=alert(1)>", "</textarea><iframe src=//evil>", "{{constructor.constructor('alert(1)')()}}",
)


TAG = re.compile(r"\[x(\d+)\]")


def test_hostile_strings_in_every_field_render_as_text(live):
    made: list[str] = []

    def bad() -> str:
        value = f"{XSS[len(made) % len(XSS)]} [x{len(made)}]"
        made.append(value)
        return value

    question = answered(live["question"])
    question.update(prompt=bad(), who_can_answer=bad(), owner=bad(), created_at=bad())
    question["glossary"] = [{"term": bad(), "meaning": bad()}]
    for fact in question["evidence"]["facts"]:
        fact.update(statement=bad(), source_note=bad(), as_of_date=bad())
    question["evidence"]["tables"] = [{"title": bad(), "source_note": bad(), "columns": [bad(), "n"],
                                       "rows": [[bad(), 1], {"n": bad()}]}]
    for metric in question["evidence"]["metrics"]:
        metric.update(title=bad(), note=bad(), metric=bad())
        metric["filters"] = [{"column": bad(), "values": [bad()]}]
        if metric.get("rows") and metric.get("date_grain"):
            metric["markers"] = [{"date": metric["rows"][0]["date_bucket"], "label": bad()}]
    split = question["evidence"]["metrics"][-1]
    for row in split["rows"]:
        row["country"] = bad() if row["country"] == "NL" else row["country"]
    for choice in question["choices"]:
        choice.update(label=bad(), what_it_changes=bad())
    question["choices"][0]["id"] = "\" onclick=\"alert(1)"
    question["prior_answers"][0].update(self_reported_name=bad(), answered_at_utc=bad(), identity_basis=bad())
    question["caller_latest_answer"].update(explanation=bad(), self_reported_name=bad())
    listing = {"questions": [dict(live["list"]["questions"][0], prompt=bad(), who_can_answer=bad(),
                                  runtime_state=bad(), dismissal_reason=bad(),
                                  resolution={"decided_at": bad(), "summary": bad()})]}
    resolved = copy.deepcopy(question)
    resolved.update(status="resolved", can_answer=False, resolution={
        **RESOLUTION, "summary": bad(), "decided_by": bad(), "changed_refs": [bad()], "chosen_choice_id": bad(),
    })
    host = {"theme": "dark", "styles": {"variables": {
        "--color-background-primary": "red;}</style><script>window.pwned=1</script>",
        "--font-sans": "url(javascript:alert(1))", "--color-text-primary": "expression(alert(1))",
    }}}
    explanation, name = "  " + bad() + " because the GeoIP lookup failed.  ", bad()
    receipt = receipt_for(question, question["choices"][0]["id"], identity_basis=bad(), sync_status=bad(),
                          submitted_at_utc=bad(), note=bad())
    error_text = bad()
    got = session([
        host_result(listing), snap("list"),
        click("open"), reply(question),
        {"op": "choose", "value": question["choices"][0]["id"]},
        {"op": "type", "id": "explanation", "value": explanation},
        {"op": "type", "id": "respondent-name", "value": name},
        click("review"), snap("review"),
        click("confirm"), reply(receipt), snap("receipt"),
        click("back"), reply(listing), click("open"), reply(resolved), snap("resolved"),
        click("back"), click("open"), tool_error(error_text), snap("error"),
    ], hostContext=host)
    seen: set[str] = set()
    for key in ("list", "review", "receipt", "resolved", "error"):
        snapshot = got["snaps"][key]
        clean(snapshot)
        assert snapshot["styleProps"] == {}  # no hostile variable applied
        for text in snapshot["texts"]:
            for n in TAG.findall(text):
                assert made[int(n)] in text  # whole, as text, never parsed
                seen.add(made[int(n)])
    for value in (question["prompt"], listing["questions"][0]["prompt"], question["glossary"][0]["meaning"],
                  question["evidence"]["tables"][0]["rows"][0][0], question["choices"][0]["label"],
                  question["caller_latest_answer"]["explanation"], question["prior_answers"][0]["self_reported_name"],
                  receipt["note"], error_text, resolved["resolution"]["summary"],
                  resolved["resolution"]["changed_refs"][0], name):
        assert value in seen, value
    assert len(seen) > 40
    (arguments,) = answer_calls(got)
    assert arguments["explanation"] == explanation.strip() and arguments["respondent_name"] == name
    assert arguments["choice_id"] == question["choices"][0]["id"]


def test_read_only_renders_no_form_and_never_answers(live):
    question = dict(answered(live["question"]), can_answer=False)
    got = run_app("readonly", {"question": question})
    clean(got["shown"])
    assert READ_ONLY_NOTICE in got["shown"]["texts"]
    assert got["inputs"] == 0 and got["textareas"] == 0 and got["answerCalls"] == 0
    assert not {"review", "confirm", "edit-own"} & set(got["shown"]["actions"] + got["actionsAfter"])


@pytest.mark.parametrize(("identity", "name", "sent"), [
    ("shared_key", "  Ana de Vries ", "Ana de Vries"), ("oauth", None, ""), ("anonymous", None, ""),
])
def test_answering_takes_a_review_and_one_confirmation(live, identity, name, sent):
    question = dict(live["question"], caller_identity_basis=identity)
    choice = question["choices"][1]
    explanation = "  The ZZ orders come from a GeoIP lookup failure at the edge.  "
    receipt = receipt_for(question, choice["id"])
    got = run_app("confirm", {"question": question, "choiceId": choice["id"], "explanation": explanation,
                              "name": name, "receipt": receipt})
    invalid = got["invalid"]["text"]
    assert "Choose one of the options." in invalid and "Explanation too short" in invalid
    assert ("Enter the name to record" in invalid) is (identity == "shared_key")
    assert got["counter"].startswith(f"{len(explanation.strip())} / 2,000 characters \u00b7 ")
    assert got["nameField"] == (None if identity == "anonymous" else
                                {"required": identity == "shared_key", "maxlength": "60"})
    review = got["review"]["text"]
    assert "Confirm your answer" in review and choice["label"] in review and choice["what_it_changes"] in review
    assert explanation.strip() in review and "Nothing is sent until you confirm." in review
    assert got["callsAfterReview"] == 0  # reviewing sends nothing
    assert got["backToEdit"] == {"explanation": explanation, "name": None if identity == "anonymous" else name or "",
                                 "checked": [choice["id"]], "callsAfterBack": 0}
    assert "Submitting\u2026" in got["submitting"]["text"] and got["confirmDisabled"] == [True]
    (call,) = got["calls"]  # a second click while submitting sends nothing more
    assert call["params"] == {"name": "answer_question", "arguments": {
        "question_id": QID, "revision": question["revision"], "choice_id": choice["id"],
        "explanation": explanation.strip(), "respondent_name": sent,
    }}
    receipt_text = got["receipt"]["text"]
    assert "Answer accepted" in receipt_text and receipt["answer_id"] in receipt_text
    assert SYNC_NOTE in receipt_text
    for key in ("blank", "invalid", "review", "submitting", "receipt"):
        clean(got[key])


@pytest.mark.parametrize("version", VERSIONS)
def test_the_app_sends_exactly_the_answer_tool_inputs(version):
    with gateway() as gw:
        tools = Wire(gw.client, version).result("tools/list")["tools"]
    (schema,) = [tool["inputSchema"] for tool in tools if tool["name"] == "answer_question"]
    sent = {"question_id", "revision", "choice_id", "explanation", "respondent_name"}
    assert set(schema.get("required", ())) <= sent <= set(schema["properties"])
    assert _script().count('name: "answer_question"') == 1


def test_only_the_host_window_is_heard(live):
    forged = {"questions": [dict(live["list"]["questions"][0], prompt="Forged question?")]}
    got = run_app("guard", {"question": dict(live["question"], prompt="Injected question?"), "forged": forged,
                            "list": live["list"]})
    assert "Injected question?" not in got["ignored"]["text"] and "Loading questions" in got["ignored"]["text"]
    assert got["teardownReplies"] == 0
    assert "Forged question?" not in got["afterForged"]["text"]
    assert live["list"]["questions"][0]["prompt"] in got["real"]["text"]


def test_teardown_answers_once_and_stops_everything():
    got = run_app("teardown")
    assert got["replies"] == [{"jsonrpc": "2.0", "id": "td-1", "result": {}}]
    assert got == {**got, "postedAfter": 0, "listenersLeft": 0, "disconnected": True, "timersLeft": 0}


def test_the_app_serves_no_request_but_ping():
    assert run_app("requests")["replies"] == [
        {"jsonrpc": "2.0", "id": 41, "result": {}},
        {"jsonrpc": "2.0", "id": 42, "error": {"code": -32601, "message": "Method not found"}},
    ]


def test_outside_a_host_the_app_only_explains_itself():
    got = run_app("standalone")
    assert "This page is an MCP App." in got["snapshot"]["text"]
    assert got["snapshot"]["messages"] == [] and got["listeners"] == 0
    clean(got["snapshot"])


def test_a_host_that_never_initializes_gets_an_error_view():
    got = run_app("startup_failure")
    assert "The host did not start this app: Method not found" in got["refused"]["text"]
    assert "The host did not start this app: The host did not answer ui/initialize in time." in got["timedOut"]["text"]
    assert got["initializedSent"] == 0


def test_a_cancelled_tool_call_falls_back_to_the_list(live):
    got = run_app("cancelled", {"list": live["list"]})
    assert got["waiting"] == 0  # opened for a tool call: it waits for that call's result
    assert got["afterCancel"] == [{"name": "list_questions", "arguments": {"status": "open"}}]
    assert live["list"]["questions"][0]["prompt"] in got["snapshot"]["text"]


def test_the_explanation_counter_counts_bytes_as_the_server_does():
    samples = ["", "plain ascii", "quote \" and back\\slash", "tab\tnew\nline\rfeed\fback\b", "\x01\x1f\x7f",
               "\x80\u00e9\u6570", "\U0001f4c8 emoji \U0001f600", "\u2028\u2029", "x" * 2000, "\u00e9" * 2000]
    got = run_app("wirebytes", {"samples": samples})
    assert got["counts"] == [explanation_wire_bytes(sample) for sample in samples]


# --- Charts: never a value the result did not return --------------------------------------------------------------

def test_a_cut_series_is_never_zero_filled_and_ends_at_its_last_returned_date(live):
    cut = series(("2026-10-01", "5"), ("2026-10-03", "6"), ("2026-10-04", "7"),
                 end_date="2026-10-10", truncated=True, total_rows=10)  # a max_rows cut: 2026-10-02 is not a zero
    trimmed = {**series(truncated=True, total_rows=4), "id": "trimmed", "title": "Refunds, trimmed", "rows": []}
    snapshot = shown(with_metrics(live, cut, trimmed))
    text = snapshot["text"]
    assert "Missing dates = 0" not in text and text.count("Truncated") == 2
    assert "drawn as 0" not in text and "(missing date)" not in text and "missing dates are" not in text
    assert "The result was cut, so the chart ends at its last returned date." in text
    assert "Showing 3 of 10 rows." in text
    assert titles(snapshot) == ["2026-10-01: 5", "2026-10-03: 6", "2026-10-04: 7"]
    assert "2026-10-04" in snapshot["chart"]["axis"] and "2026-10-10" not in snapshot["chart"]["axis"]
    assert len(snapshot["chart"]["polylines"]) == 1  # 10-03 to 10-04: 10-01 stands alone, unbridged
    # A wire trim that left no row: nothing says the period was empty.
    assert "No rows are shown: they were left out to fit the response size cap." in text
    assert "No rows for this period." not in text


def test_a_returned_null_or_nan_is_a_gap_even_when_missing_dates_are_zero(live):
    metric = series(("2026-10-01", "5"), ("2026-10-02", None), ("2026-10-03", "NaN"), ("2026-10-05", "7"))
    snapshot = shown(with_metrics(live, metric))
    assert titles(snapshot) == ["2026-10-01: 5", "2026-10-04: 0 (missing date)", "2026-10-05: 7"]
    assert len(snapshot["chart"]["polylines"]) == 1  # 10-04 to 10-05 only
    assert "Missing dates = 0" in snapshot["text"] and "1 missing date is drawn as 0." in snapshot["text"]
    assert {"\u2014", "NaN"} <= set(snapshot["texts"])  # the table shows what came back


def test_small_rates_and_exact_values_are_never_rounded_away(live):
    rates = series(("2026-10-01", "0.0042"), ("2026-10-02", "0.004"), ("2026-10-03", "-0.001"),
                   missing_dates="not_loaded")
    big = {"id": "big", "title": "Order count", "metric": "orders", "status": "ok", "value": "12345678901234567.89"}
    tiny = {"id": "tiny", "title": "Chargeback rate", "metric": "chargebacks", "status": "ok", "value": 0.00042}
    table = {"id": "nl", "title": "Rate by country", "metric": "refund_rate", "status": "ok",
             "columns": ["country", "metric_value"], "rows": [{"country": "NL", "metric_value": "10.50"}]}
    question = with_metrics(live, rates, big, tiny, table)
    question["evidence"]["tables"] = [{"title": "Reviewed rates", "columns": ["rate", "share"],
                                       "rows": [["1.10", "2.500"]]}]
    snapshot = shown(question)
    assert titles(snapshot) == ["2026-10-01: 0.0042", "2026-10-02: 0.004", "2026-10-03: -0.001"]
    numbers = [label for label in snapshot["chart"]["axis"] if not re.match(r"\d{4}-\d{2}-\d{2}$", label)]
    assert numbers[0] == "-0.001" and numbers[-1] == "0.0042" and not {"0", "-0"} & set(numbers)
    # KPI cards exactly as returned; only live metric cells drop trailing zeros, authored cells stay as written.
    assert {"12345678901234567.89", "0.00042", "10.5", "1.10", "2.500"} <= set(snapshot["texts"])


def test_series_are_keyed_by_their_typed_group_values(live):
    def grouped(group_by: list[str], rows: list[tuple[Any, ...]], **fields: Any) -> dict[str, Any]:
        return {**series(("2026-10-01", "0"), ("2026-10-02", "0"), missing_dates="not_loaded"), **fields,
                "group_by": group_by, "columns": ["date_bucket", *group_by, "metric_value"],
                "rows": [dict(zip(["date_bucket", *group_by, "metric_value"], row, strict=True)) for row in rows]}

    nulls = grouped(["country"], [("2026-10-01", None, "1"), ("2026-10-02", None, "2"),
                                  ("2026-10-01", "null", "3"), ("2026-10-02", "null", "4")])
    joined = grouped(["a", "b"], [("2026-10-01", "x \u00b7 y", "z", "1"), ("2026-10-02", "x \u00b7 y", "z", "2"),
                                  ("2026-10-01", "x", "y \u00b7 z", "3"), ("2026-10-02", "x", "y \u00b7 z", "4")],
                     id="joined")
    snapshot = shown(with_metrics(live, nulls, joined))
    assert len(snapshot["chart"]["polylines"]) == 4  # four series, none merged
    assert snapshot["chart"]["legend"] == ["null", "\u2014", "x \u00b7 y \u00b7 z", "x \u00b7 y \u00b7 z (2)"]


def test_every_isolated_observation_gets_a_dot_on_a_long_axis(live):
    start = dt.date(2026, 8, 1)
    days = [(start + dt.timedelta(days=n)).isoformat() for n in range(70)]  # more than 62 buckets
    metric = series(*[(day, str(n)) for n, day in enumerate(days) if n not in (30, 32)], missing_dates="not_loaded")
    snapshot = shown(with_metrics(live, metric))
    assert titles(snapshot) == ["2026-09-01: 31"]  # the lone point between two gaps
    assert len(snapshot["chart"]["polylines"]) == 2


def test_extreme_magnitudes_scale_without_overflow(live):
    metric = series(("2026-10-01", "1e308"), ("2026-10-02", "-1e308"), ("2026-10-03", "1.5e308"),
                    missing_dates="not_loaded")
    snapshot = shown(with_metrics(live, metric))
    assert len(snapshot["chart"]["polylines"]) == 1
    assert titles(snapshot) == ["2026-10-01: 1.000e+308", "2026-10-02: -1.000e+308", "2026-10-03: 1.500e+308"]
    for _, name, value in snapshot["attributes"]:
        assert "NaN" not in value and "Infinity" not in value, name


# --- Answer outcomes: saved, refused, or not confirmed ------------------------------------------------------------

def test_a_lost_host_is_unconfirmed_and_resubmitting_takes_an_extra_step(live):
    question = oauth(live)
    got = session([host_result(question), *drafted(question), click("confirm"), rpc_error("Host is offline."),
                   snap("uncertain"), click("submit-anyway"), snap("review"), click("confirm"),
                   reply(receipt_for(question)), snap("done")])
    uncertain = got["snaps"]["uncertain"]
    clean(uncertain)
    assert UNCONFIRMED in uncertain["texts"] and "Host is offline." in uncertain["texts"]
    assert "not recorded" not in uncertain["text"].lower() and "nothing was saved" not in uncertain["text"]
    assert "confirm" not in uncertain["actions"] and {"check", "submit-anyway"} <= set(uncertain["actions"])
    assert uncertain["live"] == UNCONFIRMED
    assert "confirm" in got["snaps"]["review"]["actions"]  # only after "Submit again anyway"
    assert len(answer_calls(got)) == 2 and "Answer accepted" in got["snaps"]["done"]["text"]


@pytest.mark.parametrize("late", ["receipt", "refusal"])
def test_a_timed_out_answer_still_takes_its_late_reply(live, late):
    question = oauth(live)
    refusal = "Answer refused: `explanation` holds an email address."
    got = session([host_result(question), *drafted(question), click("confirm"), advance(120_000), snap("timeout"),
                   reply(receipt_for(question)) if late == "receipt" else tool_error(refusal), snap("late")])
    timeout, after = got["snaps"]["timeout"], got["snaps"]["late"]
    assert UNCONFIRMED in timeout["texts"] and "The host did not answer tools/call in time." in timeout["texts"]
    assert "confirm" not in timeout["actions"]
    if late == "receipt":
        assert "Answer accepted" in after["text"] and ANSWER_ID in after["texts"] and UNCONFIRMED not in after["text"]
    else:
        assert refusal in after["texts"] and "confirm" in after["actions"] and UNCONFIRMED not in after["text"]
    assert len(answer_calls(got)) == 1
    clean(after)


@pytest.mark.parametrize("raw", [
    {"content": [{"type": "text", "text": "Saved, probably."}]},
    {"content": [{"type": "text", "text": "{}"}], "structuredContent": {"sync_status": "submitted_pending_warehouse_sync"}},
])
def test_a_malformed_receipt_is_unconfirmed(live, raw):
    question = oauth(live)
    got = session([host_result(question), *drafted(question), click("confirm"), reply(raw=raw), snap("uncertain")])
    uncertain = got["snaps"]["uncertain"]
    assert UNCONFIRMED in uncertain["texts"] and "Answer accepted" not in uncertain["text"]
    assert ("The answer's receipt was incomplete or did not match this answer, so it is not known whether the answer "
            "was saved.") in uncertain["texts"]
    assert "confirm" not in uncertain["actions"]


def test_a_delivery_the_gateway_cannot_vouch_for_can_be_checked(live, words):
    question = oauth(live)
    (answer_id,) = re.findall(r"ans_[0-9a-f]{24}", words["uncertain"])
    recorded = copy.deepcopy(question)
    recorded["caller_latest_answer"] = {
        "answer_id": answer_id, "choice_id": question["choices"][0]["id"], "explanation": EXPLANATION,
        "self_reported_name": "", "question_revision": question["revision"], "answered_at_utc": "2026-10-16T12:00:00Z",
        "stale_for_current_revision": False,
    }
    got = session([host_result(question), *drafted(question), click("confirm"), tool_error(words["uncertain"]),
                   snap("uncertain"), click("check"), snap("checking"), reply(question), snap("missing"),
                   click("check"), reply(recorded), snap("found")])
    uncertain, missing, found = (got["snaps"][key] for key in ("uncertain", "missing", "found"))
    assert UNCONFIRMED in uncertain["texts"] and words["uncertain"].removeprefix(SDK) in uncertain["texts"]
    assert answer_id in uncertain["texts"]  # the ID to look for stays on screen
    assert "confirm" not in uncertain["actions"]
    assert "check" in got["snaps"]["checking"]["disabledActions"]
    assert got["calls"][1:] == [{"name": "get_question", "arguments": {"question_id": QID}}] * 2
    assert f"Answer {answer_id} is not among the recorded answers yet." in missing["text"]
    assert UNCONFIRMED in missing["texts"]
    assert "confirm" not in missing["actions"]
    assert "Answer accepted" in found["text"] and answer_id in found["texts"]
    assert "found_in_recorded_answers" in found["texts"] and "Your latest answer" in found["texts"]
    assert len(answer_calls(got)) == 1
    for snapshot in (uncertain, missing, found):
        clean(snapshot)


def test_back_waits_for_an_answer_in_flight(live):
    question = oauth(live)
    got = session([host_result(question), *drafted(question), click("confirm"), snap("busy"), click("back"),
                   snap("still")])
    busy = got["snaps"]["busy"]
    assert {"back", "back-to-edit", "confirm"} <= set(busy["disabledActions"])
    assert "Submitting\u2026" in got["snaps"]["still"]["text"]
    assert [call["name"] for call in got["calls"]] == ["answer_question"]


@pytest.mark.parametrize("kept", [True, False])
def test_a_stale_revision_reloads_the_question_and_keeps_the_draft(live, words, kept):
    question = oauth(live)
    choice = question["choices"][1]["id"]
    current = copy.deepcopy(question)
    current.update(revision="rev_000000000002", prompt="Is the ZZ spike a GeoIP failure (reworded)?")
    if not kept:
        current["choices"] = [option for option in current["choices"] if option["id"] != choice]
    steps = [host_result(question), *drafted(question, choice), click("confirm"), tool_error(words["stale"]),
             snap("stale"), click("reload"), reply(current), snap("reloaded")]
    if kept:
        steps += [click("review"), click("confirm")]
    got = session(steps)
    stale, reloaded = got["snaps"]["stale"], got["snaps"]["reloaded"]
    assert words["stale"].removeprefix(SDK) in stale["texts"] and "reload" in stale["actions"] and "confirm" not in stale["actions"]
    assert got["calls"][1] == {"name": "get_question", "arguments": {"question_id": QID}}
    assert current["prompt"] in reloaded["texts"] and reloaded["fields"]["explanation"] == EXPLANATION
    assert reloaded["checked"] == ([choice] if kept else [])
    assert ("This question changed since you opened it." in reloaded["text"]) is kept
    assert ("your choice is no longer offered" in reloaded["text"]) is not kept
    assert "review" in reloaded["actions"] and "confirm" not in reloaded["actions"]  # a fresh review first
    if kept:
        (_, again) = answer_calls(got)
        assert again["revision"] == "rev_000000000002" and again["choice_id"] == choice
    clean(reloaded)


@pytest.mark.parametrize("records", [True, False])
def test_the_email_disclosure_shows_on_the_form_and_the_review(live, records):
    question = oauth(live, records_email=records)
    got = session([host_result(question), snap("form"), *drafted(question), snap("review")])
    assert (EMAIL_NOTE in got["snaps"]["form"]["texts"]) is records
    assert ("Your verified sign-in email is recorded with this answer." in got["snaps"]["review"]["texts"]) is records


# --- Navigation: a late reply never takes the screen back ---------------------------------------------------------

def test_navigation_that_overtakes_load_more_never_leaves_the_list_loading(live):
    item = live["list"]["questions"][0]
    late = {"questions": [dict(item, id="q_late", prompt="A late page?")]}
    got = session([host_result({"questions": [item], "next_cursor": "c_1"}), click("more"), click("open"),
                   reply(live["question"]), click("back"), snap("back"), reply(late, call=0), snap("late")])
    back = got["snaps"]["back"]
    assert back["busy"] == "false" and "Loading questions" not in back["text"] and "more" in back["actions"]
    assert [call["name"] for call in got["calls"]] == ["list_questions", "get_question"]  # the list shown is reused
    assert "A late page?" not in got["snaps"]["late"]["text"]


def test_the_question_loading_view_has_a_way_back(live):
    got = session([host_result(live["list"]), click("open"), snap("loading"), click("back"), snap("back"),
                   reply(live["question"]), snap("late")])
    assert "back" in got["snaps"]["loading"]["actions"] and "Loading question\u2026" in got["snaps"]["loading"]["text"]
    for key in ("back", "late"):
        assert "open" in got["snaps"][key]["actions"] and "Answers so far" not in got["snaps"][key]["text"]
    assert [call["name"] for call in got["calls"]] == ["get_question"]


def test_a_failed_list_offers_retry_and_never_claims_it_is_empty(live):
    got = session([advance(1500), rpc_error("Host is offline."), snap("failed"), click("retry"), reply(live["list"]),
                   snap("retried")])
    failed, retried = got["snaps"]["failed"], got["snaps"]["retried"]
    assert "Host is offline." in failed["texts"] and "retry" in failed["actions"]
    assert "No open questions" not in failed["text"] and "No questions" not in failed["text"]
    assert live["list"]["questions"][0]["prompt"] in retried["texts"] and "retry" not in retried["actions"]
    assert got["calls"] == [{"name": "list_questions", "arguments": {"status": "open"}}] * 2


def test_after_an_answer_back_refreshes_the_list_and_the_older_answer_says_so(live):
    question = dict(answered(live["question"]), caller_identity_basis="oauth")
    got = session([host_result(live["list"]), click("open"), reply(question), *drafted(question), click("confirm"),
                   reply(receipt_for(question)), snap("done"), click("back"), snap("back")])
    done = got["snaps"]["done"]
    assert "Your earlier answer (before this submission)" in done["texts"] and "Your latest answer" not in done["texts"]
    assert [call["name"] for call in got["calls"]] == ["get_question", "answer_question", "list_questions"]
    assert got["snaps"]["back"]["busy"] == "true"


def test_a_replayed_host_result_never_replaces_a_draft_or_a_receipt(live):
    question = oauth(live)
    replayed = dict(question, prompt="A replayed prompt?")
    choice = question["choices"][1]["id"]
    got = session([
        {"op": "input", "arguments": {"question_id": QID}}, host_result(question),
        {"op": "choose", "value": choice}, {"op": "type", "id": "explanation", "value": EXPLANATION},
        {"op": "input", "arguments": {"question_id": "q_other"}}, host_result(replayed), snap("draft"),
        click("review"), click("confirm"), reply(receipt_for(question, choice)), host_result(replayed),
        snap("receipt"),
    ])
    draft, receipt = got["snaps"]["draft"], got["snaps"]["receipt"]
    assert draft["fields"]["explanation"] == EXPLANATION and draft["checked"] == [choice]
    assert "A replayed prompt?" not in draft["text"] + receipt["text"]
    assert "Answer accepted" in receipt["text"]


def test_a_late_initial_result_never_replaces_where_the_user_went(live):
    got = session([advance(1500), reply(live["list"]), click("open"), reply(live["question"]),
                   host_result({"questions": []}), snap("detail")])
    assert "Answers so far" in got["snaps"]["detail"]["text"]


def test_the_initial_result_takes_over_from_the_fallback_list(live):
    got = session([advance(1500), host_result(live["question"]), snap("shown"), reply(live["list"], call=0),
                   snap("after"), click("back")])
    for key in ("shown", "after"):
        assert "Answers so far" in got["snaps"][key]["text"]
    # The fallback load it overtook is read again on the way back.
    assert got["calls"] == [{"name": "list_questions", "arguments": {"status": "open"}}] * 2


# --- Hosts: protocol, capabilities, context -----------------------------------------------------------------------

def test_a_host_without_server_tools_gets_a_display_only_view(live):
    display = {**INIT, "hostCapabilities": {}}
    listing = session([advance(5000), snap("idle"), host_result(live["list"]), snap("list")], initResult=display)
    detail = session([host_result(oauth(live)), snap("detail"), advance(120_000)], initResult=display)
    idle, shown_list, shown_detail = listing["snaps"]["idle"], listing["snaps"]["list"], detail["snaps"]["detail"]
    for snapshot in (idle, shown_list, shown_detail):
        assert DISPLAY_ONLY in snapshot["texts"]
        assert not {"status", "open", "more", "retry", "back", "review", "edit-own"} & set(snapshot["actions"])
        clean(snapshot)
    assert live["list"]["questions"][0]["prompt"] in shown_list["texts"]
    assert "Answering is unavailable in this host." in shown_detail["texts"]
    assert listing["calls"] == [] and detail["calls"] == []
    assert {"method": "ui/notifications/initialized", "jsonrpc": "2.0", "params": {}} in listing["messages"]


@pytest.mark.parametrize("version", ["2025-11-21", None])
def test_a_host_on_another_apps_protocol_is_refused(version):
    init = {key: value for key, value in INIT.items() if key != "protocolVersion"}
    if version:
        init["protocolVersion"] = version
    got = session([advance(5000), snap("fatal")], initResult=init)
    expected = (f"it speaks MCP Apps protocol {version}, and this app needs 2026-01-26." if version
                else "it named no MCP Apps protocol version.")
    assert "The host did not start this app: " + expected in got["snaps"]["fatal"]["texts"]
    assert not [m for m in got["messages"] if m.get("method") == "ui/notifications/initialized"]
    assert got["calls"] == []


def test_host_style_values_that_could_load_an_image_are_dropped():
    variables = {
        "--color-background-primary": "image-set(\"x.png\" 1x)", "--color-background-secondary": "-webkit-image-set(x 1x)",
        "--color-text-primary": "IMAGE(\"x.png\")", "--color-text-secondary": "Cross-Fade(red, blue)",
        "--color-border-primary": "src(\"x.png\")", "--color-ring-primary": "URL (x)", "--font-sans": "system-ui",
    }
    got = session([snap("styled")], hostContext={"theme": "light", "styles": {"variables": variables}})
    assert got["snaps"]["styled"]["styleProps"] == {"--font-sans": "system-ui"}


def test_a_fixed_container_size_is_cleared_when_the_host_makes_it_flexible():
    changed = {"jsonrpc": "2.0", "method": "ui/notifications/host-context-changed",
               "params": {"containerDimensions": {"maxHeight": 600}}}
    got = session([snap("fixed"), {"op": "notify", "message": changed}, snap("flexible")],
                  hostContext={"theme": "light", "containerDimensions": {"height": 400, "width": 300}})
    assert got["snaps"]["fixed"]["sizing"] == {"height": "100vh", "width": "100vw", "maxHeight": "", "maxWidth": ""}
    assert got["snaps"]["flexible"]["sizing"] == {"height": "", "width": "", "maxHeight": "600px", "maxWidth": ""}


def test_prototype_names_from_the_warehouse_render_as_plain_text(live):
    item = dict(live["list"]["questions"][0], status="toString", runtime_state="constructor")
    question = answered(live["question"])
    question["runtime_state"] = "__proto__"
    question["prior_answers"][0]["identity_basis"] = "hasOwnProperty"
    next(m for m in question["evidence"]["metrics"] if m["id"] == "late")["reason"] = "valueOf"
    listed = session([host_result({"questions": [item]}), snap("list")])["snaps"]["list"]
    detail = shown(question)
    assert {"toString", "constructor"} <= set(listed["texts"])
    assert {"__proto__", "hasOwnProperty"} <= set(detail["texts"])
    assert "This evidence is unavailable right now: it could not be run." in detail["texts"]
    for text in listed["texts"] + detail["texts"]:
        assert "native code" not in text and "[object" not in text


def test_status_messages_go_to_a_dedicated_live_region(live):
    html = _app()
    assert re.search(r"<main[^>]*>", html).group(0) == '<main id="app">'  # the whole view is not a live region
    assert html.count('<p id="live-status" class="sr-only" role="status" aria-live="polite"></p>') == 1
    snapshot = session([host_result(live["list"]), snap("list")])["snaps"]["list"]
    count = len(live["list"]["questions"])
    assert snapshot["live"] == f"{count} {'question' if count == 1 else 'questions'} shown."
    assert not [name for tag, name, _ in snapshot["attributes"] if tag == "main" and name == "aria-live"]


# --- R2: receipts, refusals, checking, attempts, negotiation ------------------------------------------------------

def test_the_gateway_s_own_receipt_is_accepted(words):
    question = words["question"]  # the open question as a static key reads it: a name is required
    got = session([host_result(question), *drafted(question, name="Ana"), click("confirm"), reply(words["receipt"]),
                   snap("done")])
    done = got["snaps"]["done"]
    assert "Answer accepted" in done["text"] and words["receipt"]["answer_id"] in done["texts"]
    assert set(receipt_for(question)) == set(words["receipt"])  # the test receipts have the gateway's exact shape
    clean(done)


@pytest.mark.parametrize("change", [
    {"answer_id": "pending"}, {"answer_id": "ANS_0123456789ABCDEF01234567"}, {"answer_id": ANSWER_ID + "0"},
    {"question_id": "q_other"}, {"revision": "rev_000000000000"}, {"choice_id": "keep_zz_privacy_change"},
    {"identity_basis": ""}, {"submitted_at_utc": None}, {"sync_status": ""}, {"note": 7}, "only_id",
])
def test_only_a_complete_matching_receipt_counts_as_saved(live, change):
    question = oauth(live)
    receipt = {"answer_id": "pending"} if change == "only_id" else receipt_for(question, **change)
    got = session([host_result(question), *drafted(question), click("confirm"), reply(receipt), snap("uncertain")])
    uncertain = got["snaps"]["uncertain"]
    assert UNCONFIRMED in uncertain["texts"] and "Answer accepted" not in uncertain["text"]
    assert ("The answer's receipt was incomplete or did not match this answer, so it is not known whether the answer "
            "was saved.") in uncertain["texts"]
    assert "confirm" not in uncertain["actions"] and {"check", "submit-anyway"} <= set(uncertain["actions"])


DEFINITE = ("stale", "closed", "unknown_question", "invalid", "unknown_tool", "rejected", "not_recorded")


def test_the_refusal_allowlist_is_the_gateway_s_own_wording(words):
    assert f'var SDK_PREFIX = "{SDK}";' in _script()
    (listed,) = re.findall(r"var REFUSED_PREFIXES = \[([^\]]*)\]", _script())
    prefixes = re.findall(r'"([^"]+)"', listed)
    real = [words[key].removeprefix(SDK) for key in DEFINITE]
    for prefix in prefixes:  # every entry is how a real refusal starts (a stale one also after "Answer refused: ")
        assert any(text.startswith(prefix) or text.startswith("Answer refused: " + prefix) for text in real), prefix
    assert f'var NOT_SAVED_TEXT = "{words["not_recorded"].removeprefix(SDK)}";' in _script()  # the whole sentence
    assert '"may or may not have been recorded"' in _script() and "may or may not have been recorded" in words["uncertain"]


@pytest.mark.parametrize("kind", DEFINITE)
def test_a_definite_refusal_shows_the_gateway_s_words(live, words, kind):
    question = oauth(live)
    got = session([host_result(question), *drafted(question), click("confirm"), tool_error(words[kind]),
                   snap("refused")])
    refused = got["snaps"]["refused"]
    clean(refused)
    said = words[kind].removeprefix(SDK)
    assert said in refused["texts"] and "Error executing tool" not in refused["text"]  # the gateway's sentence alone
    assert UNCONFIRMED not in refused["text"] and "The answer was not recorded" not in refused["text"]
    reload = kind in ("stale", "closed")  # confirming again cannot help: the question must be read first
    assert ("reload" in refused["actions"]) is reload and ("confirm" in refused["actions"]) is not reload
    assert "check" not in refused["actions"] and refused["live"] == said
    if not reload:
        assert "confirm" not in refused["disabledActions"]


@pytest.mark.parametrize("text", [
    "Upstream timed out.", "MCP error -32001: Request timed out", "", "   ",
    "Error executing tool answer_question",  # what the SDK says when the tool failed unexpectedly
    SDK + "Internal error.", "Tool call failed: Answer refused: wrapped",  # not the gateway's own opening
    "Tool call failed: " + SDK + "Answer refused: wrapped",  # a host's wrapper around the SDK's text
    "Request timed out, so nothing was saved locally.",  # says nothing about the gateway's own append
])
def test_an_unrecognised_error_result_is_unconfirmed(live, text):
    question = oauth(live)
    got = session([host_result(question), *drafted(question), click("confirm"), tool_error(text), snap("uncertain")])
    uncertain = got["snaps"]["uncertain"]
    assert UNCONFIRMED in uncertain["texts"]
    assert (text.strip().removeprefix(SDK) or "The host reported an error without saying what happened.") in uncertain["texts"]
    assert "confirm" not in uncertain["actions"] and {"check", "submit-anyway"} <= set(uncertain["actions"])


def _recorded(question: dict[str, Any], **fields: Any) -> dict[str, Any]:
    """One recorded answer as get_question shows it, on `question`'s revision and first choice."""
    return {"answer_id": "ans_" + "f" * 24, "choice_id": question["choices"][0]["id"], "identity_basis": "oauth",
            "question_revision": question["revision"], "answered_at_utc": "2026-10-16T12:01:00Z",
            "stale_for_current_revision": False, **fields}


@pytest.mark.parametrize("case", ["oauth_match", "shared_key_match", "unreadable", "own_unreadable", "other_choice",
                                  "other_explanation", "other_name", "other_basis", "other_revision", "nothing"])
def test_checking_without_an_answer_id_never_says_not_found(live, case):
    identity = "shared_key" if case in ("shared_key_match", "other_name", "other_basis") else "oauth"
    question = oauth(live, caller_identity_basis=identity)
    refreshed = copy.deepcopy(question)
    other = question["choices"][1]["id"]
    if case in ("oauth_match", "other_choice", "other_explanation", "other_revision"):
        refreshed["caller_latest_answer"] = _recorded(
            question, explanation=("The ZZ orders come from a partner referral link change." if case == "other_explanation"
                                   else "  The ZZ orders   come from a GeoIP lookup failure at the edge. "),
            **({"choice_id": other} if case == "other_choice" else {}),
            **({"question_revision": "rev_000000000000"} if case == "other_revision" else {}))
    if case in ("shared_key_match", "other_name", "other_basis"):
        refreshed["prior_answers"] = [_recorded(question, identity_basis="oauth" if case == "other_basis" else "shared_key",
                                                self_reported_name="Bo" if case == "other_name" else "Ana")]
    if case == "unreadable":
        refreshed.update(answers_status="unavailable", runtime_state="answers_unavailable")
    if case == "own_unreadable":
        refreshed["caller_answer_status"] = "unavailable"
    name = "Ana" if identity == "shared_key" else None
    got = session([host_result(question), *drafted(question, name=name), click("confirm"),
                   rpc_error("Host is offline."), click("check"), reply(refreshed), snap("checked")])
    checked = got["snaps"]["checked"]
    expected = {
        "oauth_match": "An answer matching yours is already recorded below.",
        "shared_key_match": "A matching answer is recorded below; review it before submitting again.",
        "unreadable": "The recorded answers could not be read right now, so this app cannot tell whether your "
                      "answer arrived. Check again in a minute before you submit again.",
    }
    expected["own_unreadable"] = expected["unreadable"]
    no_match = ("Without a receipt ID, this app cannot confirm whether your submission arrived. Review the answers "
                "recorded so far, shown above, before you decide whether to submit again.")
    assert expected.get(case, no_match) in checked["texts"]
    assert "Not found" not in checked["text"] and "not among" not in checked["text"]
    assert UNCONFIRMED in checked["texts"] and "Answer accepted" not in checked["text"]  # a match is never "saved"
    assert "confirm" not in checked["actions"] and {"check", "submit-anyway"} <= set(checked["actions"])
    assert ("2026-10-16T12:01:00Z" in checked["texts"]) is case.endswith("_match")  # the match is shown below
    clean(checked)


def test_a_known_id_that_is_not_visible_yet_says_so(live, words):
    question = oauth(live)
    (answer_id,) = re.findall(r"ans_[0-9a-f]{24}", words["uncertain"])
    got = session([host_result(question), *drafted(question), click("confirm"), tool_error(words["uncertain"]),
                   click("check"), reply(question), snap("missing")])
    assert (f"Answer {answer_id} is not among the recorded answers yet. New answers take 1\u20132 minutes to show up, "
            "so check again before you submit again.") in got["snaps"]["missing"]["texts"]


def test_a_late_receipt_during_a_check_is_never_contradicted(live):
    question = oauth(live)
    got = session([host_result(question), *drafted(question), click("confirm"), advance(120_000), click("check"),
                   reply(receipt_for(question), call=0), snap("saved"), reply(question), snap("after")])
    for key in ("saved", "after"):
        snapshot = got["snaps"][key]
        assert "Answer accepted" in snapshot["text"] and UNCONFIRMED not in snapshot["text"]
        assert snapshot["live"] == "Answer accepted."
    assert "not among" not in got["snaps"]["after"]["text"] and "Without a receipt ID" not in got["snaps"]["after"]["text"]


@pytest.mark.parametrize("change", ["reworded", "choice_removed", "closed"])
def test_a_question_that_changed_during_a_check_needs_a_fresh_review(live, change):
    question = oauth(live)
    choice = question["choices"][1]["id"]
    current = copy.deepcopy(question)
    if change == "closed":
        current.update(status="dismissed", can_answer=False, dismissal_reason="Duplicate of the GeoIP review.")
    else:
        current.update(revision="rev_000000000002", prompt="Is the ZZ spike a GeoIP failure (reworded)?")
    if change == "choice_removed":
        current["choices"] = [option for option in current["choices"] if option["id"] != choice]
    steps = [host_result(question), *drafted(question, choice), click("confirm"), rpc_error("Host is offline."),
             click("check"), reply(current), snap("changed")]
    if change == "reworded":
        steps += [click("review"), click("confirm")]
    got = session(steps)
    changed = got["snaps"]["changed"]
    clean(changed)
    lead = "Your earlier submission may still have been recorded against the version you reviewed. "
    notice = {
        "reworded": "This question changed since you opened it. Check the prompt and choices, then review and confirm again.",
        "choice_removed": "This question changed and your choice is no longer offered. Choose again, then review and confirm.",
        "closed": "This question is now dismissed and no longer takes answers.",
    }[change]
    assert lead + notice in changed["texts"]
    assert not {"confirm", "submit-anyway", "check"} & set(changed["actions"])
    if change == "closed":
        assert "Answering is closed for this question." in changed["texts"] and "review" not in changed["actions"]
    else:
        assert current["prompt"] in changed["texts"] and changed["fields"]["explanation"] == EXPLANATION
        assert changed["checked"] == ([choice] if change == "reworded" else []) and "review" in changed["actions"]
    if change == "reworded":
        first, again = answer_calls(got)
        assert first["revision"] == question["revision"]
        assert again["revision"] == "rev_000000000002" and again["choice_id"] == choice
    else:
        assert len(answer_calls(got)) == 1


def test_a_late_receipt_from_an_older_attempt_never_settles_the_newer_one(live):
    question = oauth(live)
    first_id = "ans_" + "1" * 24
    got = session([host_result(question), *drafted(question), click("confirm"), advance(120_000),
                   click("submit-anyway"), click("confirm"), snap("retrying"),
                   reply(receipt_for(question, answer_id=first_id), call=0), snap("between"),
                   rpc_error("Host is offline.", call=1), snap("after")])
    between, after = got["snaps"]["between"], got["snaps"]["after"]
    earlier = f"Earlier attempt also recorded ({first_id})."
    assert "Submitting\u2026" in between["text"] and "Answer accepted" not in between["text"]
    assert earlier in between["texts"] and {"back", "confirm"} <= set(between["disabledActions"])
    assert earlier in after["texts"] and UNCONFIRMED in after["texts"] and "Answer accepted" not in after["text"]
    assert {"check", "submit-anyway"} <= set(after["actions"]) and "confirm" not in after["actions"]
    assert len(answer_calls(got)) == 2


def test_a_late_receipt_while_on_the_list_is_shown_and_refreshes_it(live):
    question = oauth(live)
    got = session([host_result(live["list"]), click("open"), reply(question), *drafted(question), click("confirm"),
                   advance(120_000), click("back"), reply(live["list"]), snap("list"),
                   reply(receipt_for(question), call=1), snap("late")])
    late = got["snaps"]["late"]
    assert f"Your earlier answer was saved after all (answer ID {ANSWER_ID})." in late["texts"]  # visible, not only read out
    assert [call["name"] for call in got["calls"]] == ["get_question", "answer_question", "list_questions", "list_questions"]
    assert late["busy"] == "true"


def test_a_failed_negotiation_closes_the_bridge(live):
    init = {**INIT, "protocolVersion": "2025-11-21"}
    got = session([advance(5000), host_result(oauth(live)), {"op": "input", "arguments": {}}, advance(120_000),
                   snap("fatal")], initResult=init)
    fatal = got["snaps"]["fatal"]
    assert "The host did not start this app: it speaks MCP Apps protocol 2025-11-21, and this app needs 2026-01-26." in fatal["texts"]
    assert "Answers so far" not in fatal["text"] and fatal["actions"] == []
    assert got["calls"] == [] and len(got["messages"]) == 1  # only the ui/initialize request was ever sent


@pytest.mark.parametrize("caps", ["omitted", None, {}, {"serverTools": None}])
def test_without_an_advertised_tool_proxy_the_view_is_display_only(live, caps):
    init = {key: value for key, value in INIT.items() if key != "hostCapabilities"}
    if caps != "omitted":
        init["hostCapabilities"] = caps
    got = session([advance(120_000), snap("idle"), host_result(oauth(live)), snap("detail"), advance(120_000)],
                  initResult=init)
    for key in ("idle", "detail"):
        assert DISPLAY_ONLY in got["snaps"][key]["texts"]
        assert not {"status", "open", "review", "back"} & set(got["snaps"][key]["actions"])
    assert got["calls"] == []


def test_a_closed_question_refusal_offers_a_reload(live, words):
    question = oauth(live)
    closed = dict(copy.deepcopy(question), status="dismissed", can_answer=False)
    got = session([host_result(question), *drafted(question), click("confirm"), tool_error(words["closed"]),
                   snap("refused"), click("reload"), reply(closed), snap("reloaded")])
    refused, reloaded = got["snaps"]["refused"], got["snaps"]["reloaded"]
    assert "reload" in refused["actions"] and "confirm" not in refused["actions"]
    assert "This question is now dismissed and no longer takes answers." in reloaded["texts"]
    assert "Answering is closed for this question." in reloaded["texts"] and "confirm" not in reloaded["actions"]


def test_the_explanation_limit_counts_the_text_as_sent(live):
    question = oauth(live)
    spaced = "  ".join(["abcd"] * 400) + "   "  # 2,401 characters typed, 2,398 sent: inner white space is kept
    exact = "a" * 2000 + "   "
    got = session([host_result(question), {"op": "choose", "value": question["choices"][0]["id"]},
                   {"op": "type", "id": "explanation", "value": spaced}, snap("spaced"), click("review"),
                   snap("refused"), {"op": "type", "id": "explanation", "value": exact}, click("review"),
                   click("confirm")])
    spaced_view, refused = got["snaps"]["spaced"], got["snaps"]["refused"]
    assert "2,398 / 2,000 characters" in spaced_view["text"] and "too long: at most 2,000 characters." in spaced_view["text"]
    assert "confirm" not in refused["actions"] and "review" in refused["actions"]
    assert answer_calls(got)[0]["explanation"] == "a" * 2000


def test_one_missing_date_reads_in_the_singular(live):
    snapshot = shown(with_metrics(live, series(("2026-10-01", "5"), ("2026-10-03", "6"), missing_dates="not_loaded")))
    assert "1 missing date is left as a gap." in snapshot["texts"]


@pytest.mark.parametrize("case", ["foreign_receipt", "peer_row", "other_choice_row", "other_revision_row", "own_row"])
def test_check_settles_only_on_the_submission_s_own_row(live, words, case):
    """An answer ID settles a check only on this submission's own row, on the reviewed revision and choice: never the ID
    of a receipt for another choice, and for a signed-in caller never a colleague's row that carries the ID."""
    identity = "oauth" if case in ("foreign_receipt", "peer_row") else "shared_key"
    question = oauth(live, caller_identity_basis=identity)
    first, second = (choice["id"] for choice in question["choices"][:2])
    (gateway_id,) = re.findall(r"ans_[0-9a-f]{24}", words["uncertain"])
    answer_id = ANSWER_ID if case == "foreign_receipt" else gateway_id
    row = _recorded(question, answer_id=answer_id, identity_basis="shared_key",
                    self_reported_name="Bo" if identity == "oauth" else "Ana",
                    **({"choice_id": second} if case in ("foreign_receipt", "other_choice_row") else {}),
                    **({"question_revision": "rev_000000000000"} if case == "other_revision_row" else {}))
    refreshed = dict(copy.deepcopy(question), prior_answers=[row])
    outcome = reply(receipt_for(question, second)) if case == "foreign_receipt" else tool_error(words["uncertain"])
    got = session([host_result(question), *drafted(question, first, name="Ana" if identity == "shared_key" else None),
                   click("confirm"), outcome, snap("uncertain"), click("check"), reply(refreshed), snap("checked")])
    uncertain, checked = got["snaps"]["uncertain"], got["snaps"]["checked"]
    assert UNCONFIRMED in uncertain["texts"]
    assert (answer_id in uncertain["texts"]) is (case != "foreign_receipt")  # a foreign receipt's ID is dropped
    if case == "own_row":
        assert "Answer accepted" in checked["text"] and answer_id in checked["texts"]
        return
    assert "Answer accepted" not in checked["text"] and UNCONFIRMED in checked["texts"]
    assert "confirm" not in checked["actions"] and {"check", "submit-anyway"} <= set(checked["actions"])
    expected = (f"Answer {answer_id} appears among the recorded answers, but not as the answer you reviewed, so this app "
                "cannot confirm it. Review the answers shown above before you submit again.")
    if case == "foreign_receipt":
        expected = ("Without a receipt ID, this app cannot confirm whether your submission arrived. Review the answers "
                    "recorded so far, shown above, before you decide whether to submit again.")
    assert expected in checked["texts"]


def test_a_late_receipt_supersedes_a_list_read_in_flight(live):
    question = oauth(live)
    banner = f"Your earlier answer was saved after all (answer ID {ANSWER_ID})."
    got = session([host_result(live["list"]), click("open"), reply(question), *drafted(question), click("confirm"),
                   advance(120_000), click("back"), reply(receipt_for(question), call=1), snap("late"),
                   reply(live["list"], call=2), snap("old_read"), reply(live["list"], call=3), snap("fresh")])
    assert [call["name"] for call in got["calls"]] == ["get_question", "answer_question", "list_questions", "list_questions"]
    late, old_read, fresh = (got["snaps"][key] for key in ("late", "old_read", "fresh"))
    assert all(banner in snapshot["texts"] for snapshot in (late, old_read, fresh))
    assert old_read["busy"] == "true"  # the read that predates the receipt settles nothing
    assert fresh["busy"] != "true"


LONG = ((EXPLANATION + " ") * 40)[:2000]  # 2,000 characters, single spaces only, no blank at either end
PARITY = {
    "pasted_table": ("edge\tsessions\tshare\tok\tyes, so the GeoIP table refresh is the cause.",
                     "looks like a pasted data table"),
    "split_secret": ("Use token ghp_ABCDEFGHIJKL\nMNOPQRSTUVWX for the API backfill.", "appears to contain a secret or token"),
    "split_email": ("Ask zoe.doe\n  @acme.example for the GeoIP backfill.", "appears to contain an email address"),
    "split_email_after_at": ("Ask zoe@\nacme.example for the GeoIP backfill.", "appears to contain an email address"),
    "padded_limit": ("   " + LONG + " \n ", None),
}


@pytest.mark.parametrize("case", list(PARITY))
def test_the_gateway_screens_exactly_what_the_app_sends(tmp_path, case):
    """The app sends the draft trimmed, its inner tabs and line breaks intact, so the gateway's own screening (pasted
    tables, a secret or an address split over two lines) sees what the user typed; a draft of 2,000 characters
    between blanks is trimmed to fit the tool's input limit and accepted."""
    draft, refusal = PARITY[case]
    assert len(LONG) == 2000 and LONG == LONG.strip() and "  " not in LONG
    with gateway(_three_states(tmp_path)) as gw:
        read = Wire(gw.client, MODERN).call("get_question", {"question_id": QID, "run_evidence": False})
        question = read.message["result"]["structuredContent"]
        got = session([host_result(question), {"op": "choose", "value": question["choices"][0]["id"]},
                       {"op": "type", "id": "explanation", "value": draft},
                       {"op": "type", "id": "respondent-name", "value": "Ana"}, click("review"), click("confirm")])
        (sent,) = answer_calls(got)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(refdesk.server, "emit_answer_line", lambda _record: None)
            result = Wire(gw.client, MODERN).call("answer_question", sent).message["result"]
    if refusal:
        assert result.get("isError") is True, result  # the gateway saw the tabs or the line break
        assert refusal in result["content"][0]["text"]
    else:
        assert not result.get("isError"), result
        assert {key: result["structuredContent"][key] for key in ("question_id", "revision", "choice_id")} == {
            "question_id": QID, "revision": question["revision"], "choice_id": question["choices"][0]["id"]}
    assert sent["explanation"] == draft.strip()
