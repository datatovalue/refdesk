"""The bundled questions MCP App: `ui://refdesk/questions`, served only when questions.yaml has an entry.

One self-contained HTML document (`refdesk/_apps/questions.html`, shipped in the wheel) that MCP Apps hosts render in
a sandboxed iframe (the `io.modelcontextprotocol/ui` extension, SEP-1865, spec 2026-01-26). It talks to the host over
`postMessage` JSON-RPC only: it reads with `list_questions` and `get_question` and records a confirmed answer with
`answer_question`, all through the host's `tools/call`, so it needs no network access of its own. Its declared CSP
domains are all empty and its own `<meta>` CSP sets `connect-src 'none'`; it requests no iframe permission.

The SDK's `Apps` extension serves the resource and advertises the capability. The tools are not registered through
`Apps.tool`: `MCPServer` registers an extension's tools when it is constructed, ahead of every `@mcp.tool`, which would
move list_questions and get_question to the front of tools/list. They stay `@mcp.tool` registrations in their place and
carry the same `_meta.ui.resourceUri` that `Apps.tool` stamps (`app_tool_meta`). Results never depend on whether a
client negotiated MCP Apps: every call returns its full JSON text and structuredContent, and `_meta.ui` lives on the
tool descriptor only, never in a result.

`Scoping` ties the resource and the capability to both read tools, so a caller whose selectors hide either sees
neither. The document itself is one static file for every caller: under `?read_only=true` it still contains the name
of the write tool, but it renders no answer form unless get_question says `can_answer`, and the gateway refuses a
hidden tool by name whatever calls it.
"""

from importlib import resources
from typing import Any

from mcp.server.apps import EXTENSION_ID, Apps, ResourceCsp, ResourcePermissions

QUESTIONS_APP_URI = "ui://refdesk/questions"
# The tools the app reads with. Without both, its resource and the extension capability are hidden (Scoping).
APP_TOOLS = ("list_questions", "get_question")
APP_EXTENSION_ID = EXTENSION_ID


def questions_app_html() -> str:
    """The bundled app document, read from the installed package."""
    return resources.files("refdesk").joinpath("_apps", "questions.html").read_text(encoding="utf-8")


def questions_app() -> Apps:
    """The MCP Apps extension serving `QUESTIONS_APP_URI`: no network origin, no iframe permission, a border."""
    apps = Apps()
    apps.add_html_resource(
        QUESTIONS_APP_URI,
        questions_app_html(),
        name="refdesk-questions",
        title="Refdesk Questions",
        description="Review the data team's questions with their dated evidence and answer the open ones.",
        csp=ResourceCsp(connect_domains=[], resource_domains=[], frame_domains=[], base_uri_domains=[]),
        permissions=ResourcePermissions(),
        prefers_border=True,
    )
    return apps


def app_tool_meta(*, global_entrypoint: bool = False) -> dict[str, Any]:
    """A read tool's `_meta`: the app's `ui.resourceUri` and, with `global_entrypoint`, Claude's opt-in global entry
    point (claude.com/docs/connectors/building/mcp-apps/entry-points): `openai/ui` with a `global` entry, for a tool
    whose inputs are all optional."""
    meta: dict[str, Any] = {"ui": {"resourceUri": QUESTIONS_APP_URI}}
    if global_entrypoint:
        meta["openai/ui"] = {"entrypoints": [{"type": "global"}]}
    return meta
