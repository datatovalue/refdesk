"""The MCP contract both Refdesk servers share: strict tool inputs, one unknown-tool answer, bounded results.

`apply_contract(server)` hardens every registered tool's input schema and installs `contract_middleware`, which runs
before the SDK parses anything:

- `tools/list` lists the visible tools in registration order.
- `tools/call` checks the tool name, then the raw `arguments`, before the SDK's lenient JSON pre-parsing, the tool,
  any cache or any backend runs. Error results, its own and the SDK's, are clipped to `MAX_ERROR_BYTES`, and a
  successful result over `MAX_RESULT_BYTES` becomes a bounded error with the tool's recovery hint. Both are measured
  on the serialized `CallToolResult` the server builds; the JSON-RPC wrapper and the caller's request id come on top.

Middleware that answers without `call_next` owns the whole result, so the error results built here carry the same
per-version envelope the SDK adds to its own (`resultType` and the `serverInfo` stamp on 2026-07-28).

Tools build their results with `tool_result` (one compact JSON text block identical to `structuredContent`), fit
lists with `page`, and continue them with signed cursors (`encode_cursor`, `decode_cursor`) bound to the caller and
the listing by `binding_digest`. Triage lists page over frozen rows kept in a `SnapshotStore`.

The gateway narrows its surface per request with selectors (`parse_selectors`: `?read_only=`, `?toolsets=` and the
`X-MCP-Readonly` / `X-MCP-Toolsets` headers), which `refdesk.auth` resolves into `current_visible_tools`. The
middleware reads that set on every channel: `tools/*` always, and with a `Scoping` also the instructions of
`initialize` and `server/discover`, `prompts/*` and `resources/*`, so nothing a caller sees depends on a tool it
cannot call.
"""

import base64
import dataclasses
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import Annotated, Any, Literal, get_args, get_origin
from urllib.parse import parse_qsl

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError, ToolError
from mcp.server.mcpserver.tools.base import Tool
from mcp.server.mcpserver.utilities.func_metadata import ArgModelBase
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS, SERVER_INFO_META_KEY, CallToolResult, TextContent
from mcp_types import methods as _methods
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import BaseModel, ConfigDict, Field, ValidationError, create_model
from pydantic.json_schema import GenerateJsonSchema

from refdesk.feedback import INPUT_PATTERN_ERRORS
from refdesk.telemetry import current_visible_tools

# Budgets for one serialized tool result (the JSON-RPC `result` object), measured by `result_bytes`. MAX_RESULT_BYTES
# is the budget for a successful tool result; MAX_ERROR_BYTES bounds every error result this module returns or passes
# on. The caller sizes the JSON-RPC wrapper around it, request id included, so it is not counted.
MAX_RESULT_BYTES = 65_536
MAX_ERROR_BYTES = 2_048
OVERSIZE_TEXT = "Response exceeds the 64 KiB limit."

CURSOR_MAX_CHARS = 512
CURSOR_ERROR = "Invalid or expired cursor. Call again without cursor."
Cursor = Annotated[
    str,
    Field(
        max_length=CURSOR_MAX_CHARS,
        pattern=r"^[A-Za-z0-9_.-]*$",
        description="Opaque cursor from a previous result's next_cursor. Omit for the first page.",
    ),
]
_CURSOR_KEY_LABEL = b"refdesk-cursor-v1"
_CURSOR_VERSION = 1
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")

# Frozen triage rows behind open cursors: kept 10 minutes from the first page, at most 32 lists and 8 MiB in all.
SNAPSHOT_TTL_S = 600.0
SNAPSHOT_MAX_ENTRIES = 32
SNAPSHOT_MAX_BYTES = 8 * 1024 * 1024

_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_CLIPPED_MARK = " [truncated]"
_MIN_TEXT_ROOM = len(_CLIPPED_MARK) + 12  # the mark plus one character at its longest escaped form

# Untrusted text that reaches an agent or a terminal: ANSI CSI and OSC escape sequences (each introducer and string
# terminator in its 7-bit or C1 form, mixed as terminals accept them: OSC is ESC ] or 0x9D and ends at BEL, ESC \ or
# 0x9C, the first of them), then the remaining C0 and C1 controls except tab and newline, then bidi controls (Trojan
# Source), then tag characters (invisible instructions; they also drop the subdivision of a tag-sequence flag emoji).
# ZWSP, ZWNJ and ZWJ stay: emoji and Indic text need ZWJ, and triage inserts ZWSP on purpose.
_ANSI_ESCAPE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_BIDI_CONTROL = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_TAG_CHARACTER = re.compile("[\U000e0000-\U000e007f]")


def sanitize_control_and_bidi(text: str) -> str:
    """`text` without terminal escape sequences, control characters (tab and newline stay), bidi controls or tag
    characters. Idempotent: once the controls are gone, nothing left can form a sequence again. Never applied to
    `run_query` cells, which must come back exactly as stored."""
    text = _ANSI_ESCAPE.sub("", text)
    text = _CONTROL.sub("", text)
    text = _BIDI_CONTROL.sub("", text)
    return _TAG_CHARACTER.sub("", text)


class StrictArgModelBase(ArgModelBase):
    """Tool arguments: no unknown keys, no type coercion, and no caller input in validation messages."""

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid", strict=True, hide_input_in_errors=True)


class _NoTitleSchema(GenerateJsonSchema):
    """Drops the titles pydantic generates from model and field names; they repeat the property keys."""

    def field_title_should_be_set(self, schema: Any) -> bool:
        return False

    def generate(self, schema: Any, mode: Any = "validation") -> dict[str, Any]:
        json_schema = super().generate(schema, mode)
        json_schema.pop("title", None)
        return json_schema


def _is_allowed_annotation(annotation: Any) -> bool:
    """`str`, `int`, `bool`, a `Literal` of strings, `list[str]` or `list[dict[str, Any]]`, each optionally
    `Annotated` with constraints. A list of objects carries JSON values unchanged (strict mode never coerces them);
    the tool checks each object's keys and value types itself (run_metric's `filters`).

    No union and no `X | None`: for `str | None` the SDK turns the string "null" into None after validation.
    """
    if get_origin(annotation) is Annotated:
        return _is_allowed_annotation(get_args(annotation)[0])
    if annotation in (str, int, bool):
        return True
    origin = get_origin(annotation)
    if origin is Literal:
        return bool(get_args(annotation)) and all(isinstance(value, str) for value in get_args(annotation))
    if origin is list:
        (item,) = get_args(annotation) or (None,)
        while get_origin(item) is Annotated:
            item = get_args(item)[0]
        return item is str or (get_origin(item) is dict and get_args(item) == (str, Any))
    return False


def harden_tool_input_schema(tool: Tool) -> None:
    """Rebuild `tool`'s argument model on `StrictArgModelBase` and publish its schema as the tool's inputSchema.

    The function signature stays the single source of both the advertised schema and SDK-side validation. Raises
    ValueError for a field without a description or with a type outside `_is_allowed_annotation`.
    """
    loose = tool.fn_metadata.arg_model
    for name, info in loose.model_fields.items():
        if not _is_allowed_annotation(info.annotation):
            raise ValueError(f"Tool {tool.name!r}: argument {name!r} must be str, int, bool, a string Literal or list[str].")
        if not (info.description or "").strip():
            raise ValueError(f"Tool {tool.name!r}: argument {name!r} needs a description.")
    strict = create_model(
        loose.__name__,
        __base__=StrictArgModelBase,
        **{name: (info.annotation, info) for name, info in loose.model_fields.items()},
    )
    schema = strict.model_json_schema(by_alias=True, schema_generator=_NoTitleSchema)
    if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
        raise ValueError(f"Tool {tool.name!r}: inputSchema must be a closed object.")
    if "anyOf" in schema or "oneOf" in schema:
        raise ValueError(f"Tool {tool.name!r}: inputSchema root must not be a union.")
    tool.fn_metadata.arg_model = strict
    tool.parameters = schema


def _untitled(schema: Any) -> Any:
    """`schema` without the titles pydantic derives from model and field names; property names stay."""
    if isinstance(schema, list):
        return [_untitled(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    out: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "title" and isinstance(value, str):
            continue
        if key in ("properties", "$defs") and isinstance(value, dict):
            out[key] = {name: _untitled(item) for name, item in value.items()}
        else:
            out[key] = _untitled(value)
    return out


def result_bytes(result: Mapping[str, Any]) -> int:
    """Bytes of `result` under the largest serializer any transport uses.

    Modern HTTP writes `json.dumps` with ASCII escapes (6 bytes per BMP character, 12 per astral one); legacy HTTP
    and stdio write pydantic's compact UTF-8, which is never longer.
    """
    return len(json.dumps(result, separators=(",", ":"), ensure_ascii=True))


def _finite(value: Any) -> Any:
    """`value` with every NaN and infinity replaced by None, as pydantic serializes them into structuredContent."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {key: _finite(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(item) for item in value]
    return value


def _compact_json(value: Any) -> str:
    """One-line JSON of `value` as a tool result's text block carries it: raw UTF-8, `str()` for types JSON lacks,
    and null for NaN and infinities, so the text parses to exactly the structuredContent the SDK sends."""
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str, allow_nan=False)
    except ValueError:
        return json.dumps(_finite(value), separators=(",", ":"), ensure_ascii=False, default=str)


def tool_result(structured: Mapping[str, Any]) -> CallToolResult:
    """A successful result: one compact JSON text block and `structuredContent`, holding the same object.

    Nothing is dropped: nulls, zeros and false stay as the tool returned them. Optional keys a tool has no value
    for are left out by the tool, never sent as null.
    """
    text = _compact_json(structured)
    return CallToolResult(content=[TextContent(type="text", text=text)], structured_content=json.loads(text))


def value_result_bytes(value: Any) -> int:
    """Bytes `value` adds to a `tool_result` under `result_bytes`: once in structuredContent and once inside the
    escaped text block, where each quote, backslash and newline takes 2 bytes and each non-ASCII character 6 or 12."""
    text = _compact_json(value)
    return result_bytes(json.loads(text)) + len(json.dumps(text)) - 2


def stamp_reserve(server: MCPServer) -> int:
    """Bytes the 2026-07-28 envelope adds to any result of `server`: `resultType` and the `serverInfo` stamp."""
    stamp = server._lowlevel_server.server_info_stamp  # the pinned SDK exposes it only on the low-level server
    return result_bytes({"resultType": "complete", "_meta": {SERVER_INFO_META_KEY: stamp}}) - 1  # braces off, comma on


def estimate_tool_result_bytes(structured: Mapping[str, Any], *, stamp_reserve: int) -> int:
    """`result_bytes` of `tool_result(structured)` on the wire, plus `stamp_reserve` for the 2026-07-28 envelope.

    With `stamp_reserve(server)` the estimate is the exact size on 2026-07-28 and an upper bound on 2025-06-18, so a
    result that fits here fits on every protocol version and transport.
    """
    text = _compact_json(structured)
    wire = {"content": [{"type": "text", "text": text}], "structuredContent": json.loads(text), "isError": False}
    return result_bytes(wire) + stamp_reserve


def _clip_text(text: str, room: int) -> str:
    """The longest prefix of `text`, cut on a character boundary, whose escaped JSON form takes at most `room` bytes."""
    used = 0
    for index, char in enumerate(text):
        used += len(json.dumps(char, ensure_ascii=True)) - 2
        if used > room:
            return text[:index]
    return text


def _error_result(envelope: Mapping[str, Any], text: str) -> dict[str, Any]:
    return {**envelope, "content": [{"type": "text", "text": text}], "isError": True}


def _text_room(envelope: Mapping[str, Any]) -> int:
    """Escaped text bytes an error result with `envelope` can carry within `MAX_ERROR_BYTES`."""
    return MAX_ERROR_BYTES - result_bytes(_error_result(envelope, ""))


def _fit_text(text: str, room: int) -> str | None:
    """Non-empty error text for `room` escaped bytes: `text` whole if it fits, else its longest prefix of at least one
    character with `_CLIPPED_MARK` after it (the mark alone for empty text). None when even that does not fit."""
    if text and _clip_text(text, room) == text:
        return text
    prefix = _clip_text(text, room - len(_CLIPPED_MARK))
    if room < len(_CLIPPED_MARK) or (text and not prefix):
        return None
    return prefix + _CLIPPED_MARK


def clip_error_result(result: dict[str, Any]) -> dict[str, Any]:
    """`result` if it fits `MAX_ERROR_BYTES`, else one non-empty text block clipped to fit.

    `resultType` survives, and so does the `serverInfo` stamp in `_meta` unless not even one character and the
    truncation mark fit beside it. Other `_meta` keys, structured content and non-text blocks are dropped. Text is
    marked when anything of it was cut.
    """
    if result_bytes(result) <= MAX_ERROR_BYTES:
        return result
    text = "\n".join(
        block["text"] for block in result.get("content") or ()
        if isinstance(block, Mapping) and block.get("type") == "text" and isinstance(block.get("text"), str)
    )
    base: dict[str, Any] = {key: result[key] for key in ("resultType",) if key in result}
    meta = result.get("_meta")
    stamp = meta.get(SERVER_INFO_META_KEY) if isinstance(meta, Mapping) else None
    if stamp is not None:
        stamped = {**base, "_meta": {SERVER_INFO_META_KEY: stamp}}
        if (fitted := _fit_text(text, _text_room(stamped))) is not None:
            return _error_result(stamped, fitted)
    # `resultType` alone is a short protocol enum, so `base` always leaves room for marked text.
    return _error_result(base, _fit_text(text, _text_room(base)) or _CLIPPED_MARK)


def _error_envelope(server: MCPServer, version: str, text: str) -> dict[str, Any]:
    """A `tools/call` error result shaped for `version` the way the SDK runner shapes a handler's result: dump the
    model, sieve it through the version's result surface, then add `resultType` and the `serverInfo` stamp on
    2026-era versions."""
    error = CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
    result = _methods.serialize_server_result(
        "tools/call", version, error.model_dump(by_alias=True, mode="json", exclude_none=True)
    )
    if version in MODERN_PROTOCOL_VERSIONS:
        if result.get("resultType") is None:
            result["resultType"] = "complete"
        # The pinned SDK exposes the stamp only on the low-level server.
        result["_meta"] = {SERVER_INFO_META_KEY: server._lowlevel_server.server_info_stamp}
    return result


def _argument_errors(tool: Tool, exc: ValidationError) -> str:
    """Field-level messages for declared arguments; unknown keys only as a count. No caller key or value is echoed,
    and a pattern listed in `INPUT_PATTERN_ERRORS` is described in words instead of quoted."""
    fields = tool.fn_metadata.arg_model.model_fields
    declared = [info.alias or name for name, info in fields.items()]
    problems: list[str] = []
    unknown = 0
    for error in exc.errors(include_input=False, include_url=False):  # `ctx` is read for the pattern only
        loc = error.get("loc") or ()
        if error.get("type") == "extra_forbidden" or not loc or loc[0] not in declared:
            unknown += 1
            continue
        where = ".".join(str(part) for part in loc)
        pattern = (error.get("ctx") or {}).get("pattern") if error.get("type") == "string_pattern_mismatch" else None
        described = INPUT_PATTERN_ERRORS.get(pattern) if isinstance(pattern, str) else None
        message = f"{where} {described}" if described else f"{where}: {error.get('msg', 'invalid value')}"
        if message not in problems:
            problems.append(message)
    if unknown:
        problems.append(
            f"{unknown} unknown argument{'s' if unknown != 1 else ''}. Allowed: {', '.join(declared)}"
            if declared else "No arguments are accepted"
        )
    return "; ".join(problems)


def _only_cursor_errors(tool: Tool, exc: ValidationError) -> bool:
    """True when every validation error is on the tool's own `cursor` argument (wrong type, characters or length):
    the caller gets the cursor restart instruction, not a schema message. Mixed with other errors, the usual
    field-level report applies."""
    if "cursor" not in tool.fn_metadata.arg_model.model_fields:
        return False
    errors = exc.errors(include_input=False, include_url=False, include_context=False)
    return bool(errors) and all(
        tuple(error.get("loc") or ())[:1] == ("cursor",) and error.get("type") != "extra_forbidden" for error in errors
    )


# --- Per-request scoping -------------------------------------------------------------------------------------------

# The gateway's toolsets in the order the invalid-selector answer lists them. Every gateway tool is in exactly one.
GATEWAY_TOOLSETS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "catalog": ("list_tables", "describe_table", "gateway_context"),
    "metrics": ("list_metrics", "get_metric"),
    "concepts": ("get_concept",),
    "query": ("run_query",),
    "metric_query": ("run_metric",),
    "feedback": ("report_feedback",),
})
_READ_ONLY_VALUES = {"true": True, "false": False}
_SELECTOR_HEADERS = {"read_only": "x-mcp-readonly", "toolsets": "x-mcp-toolsets"}  # query key -> header name
_SELECTOR_KEYS = {header: key for key, header in _SELECTOR_HEADERS.items()}
_SELECTOR_HEADER_PREFIX = "x-mcp-"
# Placeholders no prompt or resource is registered under (`apply_contract` checks): a hidden one is answered as the
# SDK answers for these, with the caller's own name put back.
_ABSENT_PROMPT = "refdesk-absent-prompt"
_ABSENT_RESOURCE = "refdesk-absent:resource"
_SCOPED_METHODS = frozenset({
    "initialize", "server/discover", "prompts/list", "prompts/get", "resources/list", "resources/templates/list",
    "resources/read",
})


class SelectorError(ValueError):
    """A selector the gateway cannot apply exactly. Carries nothing the caller sent."""


def invalid_selector_body(toolsets: Iterable[str] = GATEWAY_TOOLSETS) -> dict[str, Any]:
    """The HTTP 400 body for every invalid selector: the allowed values only, never what the caller sent."""
    return {"error": "invalid_selector", "allowed": {"read_only": list(_READ_ONLY_VALUES), "toolsets": list(toolsets)}}


def _query_selectors(query_string: bytes) -> dict[str, str]:
    """`read_only` and `toolsets` from a raw query string; any other key, a repeated key, a field without `=`, an
    empty field or non-ASCII bytes raises SelectorError."""
    if not query_string:
        return {}
    try:
        pairs = parse_qsl(
            bytes(query_string).decode("ascii"), keep_blank_values=True, strict_parsing=True, encoding="utf-8",
            errors="strict", max_num_fields=len(_SELECTOR_HEADERS),  # more fields than selectors cannot be valid
        )
    except ValueError:  # UnicodeDecodeError included
        raise SelectorError() from None
    found: dict[str, str] = {}
    for key, value in pairs:
        if key not in _SELECTOR_HEADERS or key in found:
            raise SelectorError()
        found[key] = value
    return found


def _header_selectors(headers: Iterable[tuple[bytes, bytes]]) -> dict[str, str]:
    """`read_only` and `toolsets` from raw ASGI header pairs, read before anything folds them into a mapping, so a
    repeated header is seen. Any other `x-mcp-*` header, or one sent twice, raises SelectorError."""
    found: dict[str, str] = {}
    for raw_name, raw_value in headers:
        name = bytes(raw_name).decode("latin-1").lower()
        if not name.startswith(_SELECTOR_HEADER_PREFIX):
            continue
        key = _SELECTOR_KEYS.get(name)
        if key is None or key in found:
            raise SelectorError()
        found[key] = bytes(raw_value).decode("latin-1")
    return found


def _read_only_value(value: str) -> bool:
    if value not in _READ_ONLY_VALUES:
        raise SelectorError()
    return _READ_ONLY_VALUES[value]


def _toolset_names(value: str, toolsets: Mapping[str, Collection[str]]) -> frozenset[str]:
    """A comma list of known toolsets, without empty or repeated items (so whitespace is never part of the list)."""
    names = value.split(",")
    if len(set(names)) != len(names) or any(name not in toolsets for name in names):
        raise SelectorError()
    return frozenset(names)


def _agreed(query_value: str | None, header_value: str | None, parse: Callable[[str], Any]) -> Any:
    """The parsed selector from the query, the header or both; None when neither gives it. Both must agree."""
    values = [parse(value) for value in (query_value, header_value) if value is not None]
    if len(values) == 2 and values[0] != values[1]:
        raise SelectorError()
    return values[0] if values else None


def parse_selectors(
    query_string: bytes,
    headers: Iterable[tuple[bytes, bytes]],
    tools: Mapping[str, bool],
    toolsets: Mapping[str, Collection[str]] = GATEWAY_TOOLSETS,
) -> frozenset[str] | None:
    """The tools one request may see, from its selectors; None when it sent none.

    `tools` maps each registered tool to its readOnlyHint. Selectors only narrow: the result is the registered tools
    in the selected `toolsets`, without those whose readOnlyHint is false under `read_only=true`. The query
    (`read_only`, `toolsets`) and the headers (`X-MCP-Readonly`, `X-MCP-Toolsets`, any case) take the same grammar,
    and when both give a selector they must agree (toolsets as sets). Raises SelectorError for any other query key or
    `x-mcp-*` header, a repeated key or header, a value outside the grammar, a mismatch, and an empty result.
    """
    query, header = _query_selectors(query_string), _header_selectors(headers)
    read_only = _agreed(query.get("read_only"), header.get("read_only"), _read_only_value)
    selected = _agreed(query.get("toolsets"), header.get("toolsets"), lambda value: _toolset_names(value, toolsets))
    if read_only is None and selected is None:
        return None
    members = None if selected is None else {tool for name in selected for tool in toolsets[name]}
    visible = frozenset(
        tool for tool, is_read_only in tools.items()
        if (members is None or tool in members) and (is_read_only or not read_only)
    )
    if not visible:
        raise SelectorError()
    return visible


def visible_tools(configured: Collection[str]) -> frozenset[str]:
    """The tools of `configured` this request may see: all of them unless its selectors narrowed the set."""
    tools = frozenset(configured)
    narrowed = current_visible_tools.get()
    return tools if narrowed is None else tools & narrowed


def registered_tools(server: MCPServer) -> dict[str, bool]:
    """Each tool registered on `server`, in registration order, with its readOnlyHint (false when unannotated, so
    `read_only=true` hides a tool that never declared itself read-only)."""
    return {
        tool.name: bool(tool.annotations is not None and tool.annotations.read_only_hint)
        for tool in server._tool_manager.list_tools()  # the pinned SDK lists registered tools only here
    }


@dataclasses.dataclass(frozen=True)
class Scoping:
    """What a server's other channels need from its tools, so a caller whose selectors hide a tool sees nothing that
    depends on it.

    `instructions(visible)` gives the `initialize` and `server/discover` instructions for a narrowed tool set.
    `prompts` maps a prompt name, and `resources` a resource URI or URI template, to the tools it needs; a prompt or
    resource needing a hidden tool is left out of its list and answered as one the server does not have.
    """

    instructions: Callable[[frozenset[str]], str]
    prompts: Mapping[str, Collection[str]] = dataclasses.field(default_factory=dict)
    resources: Mapping[str, Collection[str]] = dataclasses.field(default_factory=dict)


def _resource_key(server: MCPServer, uri: str) -> str | None:
    """The registered URI or URI template that would serve `uri`, chosen as the SDK chooses: a concrete resource
    first, then the first matching template. None when nothing would."""
    manager = server._resource_manager  # the pinned SDK exposes registrations only here
    if any(str(resource.uri) == uri for resource in manager.list_resources()):
        return uri
    for template in manager.list_templates():
        try:
            if template.matches(uri) is not None:
                return template.uri_template
        except ResourceError:  # the SDK answers a URI its template refuses as unknown
            return None
    return None


async def _answer_as_absent(ctx: ServerRequestContext[Any, Any], call_next: CallNext, key: str, absent: str) -> None:
    """Raise exactly what the server answers for `ctx` with `params[key]` replaced by `absent`, a name nothing is
    registered under, with the caller's own value put back into the error. The SDK validates the request and looks
    the name up as for any other, so a hidden prompt or resource reads like one that does not exist, whatever else
    the request carries; nothing registered under the real name runs."""
    value = ctx.params[key]
    try:
        await call_next(dataclasses.replace(ctx, params={**ctx.params, key: absent}))
    except MCPError as exc:  # an unknown resource
        error = exc.error
        if absent not in error.message and error.data != {"uri": absent}:
            raise
        data = {"uri": value} if error.data == {"uri": absent} else error.data
        raise MCPError(code=error.code, message=error.message.replace(absent, value), data=data) from None
    except ValidationError:  # a malformed request: the SDK's answer carries none of its values
        raise
    except ValueError as exc:  # an unknown prompt
        if absent not in str(exc):
            raise
        raise ValueError(str(exc).replace(absent, value)) from None
    raise RuntimeError(f"{absent!r} is registered")  # unreachable: `apply_contract` refuses a server that has it


def contract_middleware(
    server: MCPServer,
    *,
    visible: Callable[[], Collection[str]],
    tool_order: Sequence[str],
    oversize_hints: Mapping[str, str] | None = None,
    scoping: Scoping | None = None,
) -> Callable[[ServerRequestContext[Any, Any], CallNext], Any]:
    """Middleware for `server`: lists `visible()` tools in `tool_order` and screens `tools/call` before dispatch.

    A name outside `visible()`, registered or not, gets the same JSON-RPC INVALID_PARAMS error and no data, before
    its arguments are looked at, so a hidden tool's schema cannot be probed. A successful result over
    `MAX_RESULT_BYTES` is replaced by a bounded error carrying the tool's entry in `oversize_hints`. With `scoping`,
    a caller that sees fewer than all of `tool_order` also gets narrowed instructions and only the prompts and
    resources whose tools it sees.
    """
    hints = dict(oversize_hints or {})
    rank = {name: index for index, name in enumerate(tool_order)}
    everything = frozenset(tool_order)

    async def scoped(ctx: ServerRequestContext[Any, Any], call_next: CallNext, shown: frozenset[str]) -> HandlerResult:
        """`initialize`, `server/discover`, `prompts/*` and `resources/*` for a caller that sees only `shown`."""
        assert scoping is not None

        def allowed(requirements: Mapping[str, Collection[str]], key: Any) -> bool:
            return not isinstance(key, str) or frozenset(requirements.get(key, ())) <= shown

        params = ctx.params if isinstance(ctx.params, Mapping) else {}
        if ctx.method == "prompts/get" and not allowed(scoping.prompts, params.get("name")):
            await _answer_as_absent(ctx, call_next, "name", _ABSENT_PROMPT)
        if ctx.method == "resources/read" and isinstance(uri := params.get("uri"), str):
            if not allowed(scoping.resources, _resource_key(server, uri)):
                await _answer_as_absent(ctx, call_next, "uri", _ABSENT_RESOURCE)

        result = _as_dict(await call_next(ctx))
        if ctx.method in ("initialize", "server/discover"):
            result["instructions"] = scoping.instructions(shown)
        for method, entries, field in (
            ("prompts/list", "prompts", "name"),
            ("resources/list", "resources", "uri"),
            ("resources/templates/list", "resourceTemplates", "uriTemplate"),
        ):
            if ctx.method == method:
                requirements = scoping.prompts if method == "prompts/list" else scoping.resources
                result[entries] = [
                    entry for entry in result.get(entries) or ()
                    if isinstance(entry, Mapping) and allowed(requirements, entry.get(field))
                ]
        return result

    async def middleware(ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        if ctx.method == "tools/list":
            listed = _as_dict(await call_next(ctx))
            shown = visible()
            tools = [tool for tool in listed.get("tools") or () if isinstance(tool, Mapping) and tool.get("name") in shown]
            listed["tools"] = sorted(tools, key=lambda tool: rank.get(tool["name"], len(rank)))
            return listed
        if ctx.method != "tools/call":
            if scoping is not None and ctx.method in _SCOPED_METHODS:
                shown = frozenset(visible())
                if shown != everything:
                    return await scoped(ctx, call_next, shown)
            return await call_next(ctx)

        params = ctx.params if isinstance(ctx.params, Mapping) else {}
        name = params.get("name")
        tool = server._tool_manager.get_tool(name) if isinstance(name, str) and name in visible() else None
        if tool is None:
            shown_name = isinstance(name, str) and _TOOL_NAME.fullmatch(name)
            raise MCPError(code=INVALID_PARAMS, message=f"Unknown tool: {name}" if shown_name else "Unknown tool")

        arguments = params.get("arguments", {})  # an absent key means no arguments; an explicit null does not
        if not isinstance(arguments, dict):
            text = f"Invalid arguments for {name}: arguments must be a JSON object."
            return clip_error_result(_error_envelope(server, ctx.protocol_version, text))
        try:
            tool.fn_metadata.arg_model.model_validate(arguments)
        except ValidationError as exc:
            if _only_cursor_errors(tool, exc):
                text = CURSOR_ERROR
            else:
                text = f"Invalid arguments for {name}: {_argument_errors(tool, exc)}."
            return clip_error_result(_error_envelope(server, ctx.protocol_version, text))

        result = _as_dict(await call_next(ctx))
        if result.get("isError") is True:
            return clip_error_result(result)
        if result_bytes(result) > MAX_RESULT_BYTES:
            return clip_error_result(_error_envelope(server, ctx.protocol_version, oversize_text(hints.get(name))))
        return result

    return middleware


def _as_dict(result: HandlerResult) -> dict[str, Any]:
    """The wire dict of a handler result, as the SDK's runner dumps one."""
    if isinstance(result, BaseModel):
        return result.model_dump(by_alias=True, mode="json", exclude_none=True)
    return dict(result or {})


def apply_contract(
    server: MCPServer, *, oversize_hints: Mapping[str, str] | None = None, scoping: Scoping | None = None,
) -> tuple[str, ...]:
    """Harden every tool registered on `server` and append `contract_middleware` showing the ones each request may
    see (`visible_tools`: all of them unless its selectors narrowed the set); returns their names in registration
    order.

    `oversize_hints` maps a tool to the recovery sentence its oversized results end with; `scoping` narrows the
    other channels with the tools. Raises ValueError for a hint naming no registered tool, for a scoping requirement
    naming no registered tool, prompt or resource, and when the server's `serverInfo` stamp would leave a 2026-07-28
    error result no room for one character and the truncation mark: its name or version is too long to keep in a
    bounded error.
    """
    stamp = server._lowlevel_server.server_info_stamp
    if _text_room({"resultType": "complete", "_meta": {SERVER_INFO_META_KEY: stamp}}) < _MIN_TEXT_ROOM:
        raise ValueError(
            f"The serverInfo stamp takes {result_bytes(stamp)} bytes, leaving error results under {MAX_ERROR_BYTES} "
            "bytes no room for text; shorten the server name or version."
        )
    tools = server._tool_manager.list_tools()
    for tool in tools:
        harden_tool_input_schema(tool)
        if tool.fn_metadata.output_schema is not None:  # read live by tools/list; results validate on the model
            tool.fn_metadata.output_schema = _untitled(tool.fn_metadata.output_schema)
    names = tuple(tool.name for tool in tools)
    if unknown := set(oversize_hints or {}) - set(names):
        raise ValueError(f"oversize_hints name unregistered tools: {', '.join(sorted(unknown))}.")
    if scoping is not None:
        _check_scoping(server, scoping, names)
    server.middleware.append(contract_middleware(
        server, visible=lambda: visible_tools(names), tool_order=names, oversize_hints=oversize_hints, scoping=scoping,
    ))
    return names


def _check_scoping(server: MCPServer, scoping: Scoping, names: Collection[str]) -> None:
    """Refuse requirements that could never apply, and a server with something registered under a placeholder."""
    prompts = {prompt.name for prompt in server._prompt_manager.list_prompts()}
    resources = {str(resource.uri) for resource in server._resource_manager.list_resources()}
    resources |= {template.uri_template for template in server._resource_manager.list_templates()}
    for label, requirements, registered in (("prompt", scoping.prompts, prompts), ("resource", scoping.resources, resources)):
        if unknown := sorted(set(requirements) - registered):
            raise ValueError(f"Scoping names unregistered {label}s: {', '.join(unknown)}.")
        if unknown := sorted({tool for needed in requirements.values() for tool in needed} - set(names)):
            raise ValueError(f"Scoping {label}s need unregistered tools: {', '.join(unknown)}.")
    if _ABSENT_PROMPT in prompts or _resource_key(server, _ABSENT_RESOURCE) is not None:
        raise ValueError("A prompt or resource is registered under a name refdesk reserves.")


# --- Paging --------------------------------------------------------------------------------------------------------

class CursorError(ToolError):
    """A cursor that failed any check. Every failure reads the same, and the cursor itself is never echoed."""

    def __init__(self) -> None:
        super().__init__(CURSOR_ERROR)


class PageTooLarge(ToolError):
    """A page whose first item does not fit the result budget beside the cursor it would carry. The tool returns its
    bounded oversize error on every protocol version: never a page, whose cursor would resume nothing."""

    def __init__(self) -> None:
        super().__init__(OVERSIZE_TEXT)


def oversize_text(hint: str | None) -> str:
    """The error text of an oversized result: the 64 KiB notice, then the tool's recovery sentence when it has one."""
    return f"{OVERSIZE_TEXT} {hint}" if hint else OVERSIZE_TEXT


def error_result(text: str) -> CallToolResult:
    """An error result a tool returns as is: `text` alone, without the SDK's "Error executing tool" prefix."""
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


def cursor_error_result() -> CallToolResult:
    """The one error every cursor failure returns: the restart instruction, never the cursor itself."""
    return error_result(CURSOR_ERROR)


def item_bytes(item: Any, index: int) -> int:
    """Bytes `item` adds as element `index` of a list inside a `tool_result`: its value in both copies, plus the comma
    each copy puts before every element after the first."""
    return value_result_bytes(item) + (2 if index else 0)


def page(
    items: Sequence[Any],
    start: int,
    build: Callable[[list[Any], str | None], dict[str, Any]],
    *,
    make_cursor: Callable[[int], str],
    stamp_reserve: int,
    max_bytes: int = MAX_RESULT_BYTES,
    commit_cursor: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    """The longest whole-item page of `items` from `start` whose `build(page_items, next_cursor)` result fits
    `max_bytes` under `estimate_tool_result_bytes`.

    Sizing is incremental and exact: the empty page is measured once with no cursor and once with the longest cursor
    (`make_cursor(len(items))`), then items are added one at a time, each measured once, until the next would not fit.
    A page touches only the items it holds and the few that might fit beside a shorter cursor, never the unread rest.

    Empty `items` give `build([], None)`: an empty list, no cursor. The last page carries no cursor; any other carries
    `make_cursor(end)`. `make_cursor` must have no side effects: it also sizes pages it does not return. Only for a
    returned page that fits and needs a continuation is `commit_cursor(end)` called, once, so a caller can store
    what that cursor resumes from. A `start` past the items raises CursorError. When not even the first item fits
    beside the cursor it needs, PageTooLarge is raised and nothing is committed: a page is never empty, never cut
    inside an item, and never over the budget, so no protocol version receives a cursor that resumes nothing.
    """
    if not items:
        if start:
            raise CursorError()
        return build([], None)
    count = len(items)
    if not 0 <= start < count:
        raise CursorError()

    def size(result: Mapping[str, Any]) -> int:
        return estimate_tool_result_bytes(result, stamp_reserve=stamp_reserve)

    costs: list[int] = []  # costs[i]: the bytes items[start + i] adds to the page

    def cost(index: int) -> int:
        while len(costs) <= index - start:
            costs.append(item_bytes(items[start + len(costs)], len(costs)))
        return costs[index - start]

    last_page_header = size(build([], None))
    used, end = 0, start
    # Walk while the items still fit without a cursor: a last page needs none, so this is the looser bound.
    while end < count and last_page_header + used + cost(end) <= max_bytes:
        used, end = used + cost(end), end + 1
    if end == count:
        return build(list(items[start:]), None)

    # A continuation page: give back the walked items that do not fit beside the longest cursor any page can carry.
    continuation_header = size(build([], make_cursor(count)))
    while end > start and continuation_header + used > max_bytes:
        end -= 1
        used -= cost(end)
    end = max(end, start + 1)  # never an empty page
    used = sum(cost(index) for index in range(start, end))
    # A cursor with fewer offset digits than the longest can leave room for one more item.
    while end + 1 < count and size(build([], make_cursor(end + 1))) + used + cost(end) <= max_bytes:
        used, end = used + cost(end), end + 1

    def built(stop: int) -> dict[str, Any]:
        return build(list(items[start:stop]), make_cursor(stop) if stop < count else None)

    result = built(end)
    fits = size(result) <= max_bytes
    while not fits and end > start + 1:  # exact sizing makes this unreachable; it guards the arithmetic
        end -= 1
        result = built(end)
        fits = size(result) <= max_bytes
    if not fits:  # the first item alone is too large
        raise PageTooLarge()
    if end < count and commit_cursor is not None:
        commit_cursor(end)
    return result


def key_digest(key: str) -> str:
    """A fixed-size stand-in for a listing's unique sort key, so a cursor stays short for any identifier length."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def list_position(items: Sequence[Any], end: int, key: Callable[[Any], str]) -> dict[str, Any]:
    """The cursor position after `items[:end]`: the offset and the digest of the last item's key."""
    return {"o": end, "k": key_digest(key(items[end - 1]))}


def resume_offset(items: Sequence[Any], position: Any, key: Callable[[Any], str]) -> int:
    """Where a listing continues after `position` from `list_position`.

    Gateway listings are recomputed on every call, so the last item seen is matched by key: at the cursor's offset
    when nothing moved, else wherever it is now. A last item that is gone, or a malformed position, raises
    CursorError.
    """
    if not isinstance(position, dict) or set(position) != {"o", "k"}:
        raise CursorError()
    offset, digest = position["o"], position["k"]
    if type(offset) is not int or offset < 1 or not isinstance(digest, str):
        raise CursorError()
    if offset <= len(items) and key_digest(key(items[offset - 1])) == digest:
        return offset
    for index, item in enumerate(items):
        if key_digest(key(item)) == digest:
            return index + 1
    raise CursorError()


def listing_revision(value: Any) -> str:
    """SHA-256 hex over canonical JSON of the listing metadata a cursor must not outlive."""
    material = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def binding_digest(
    *,
    client: str,
    actor: str,
    groups: Collection[str],
    visible_tools: Collection[str],
    config_digest: str,
    listing_revision: str,
    tool: str,
    params: Mapping[str, Any],
) -> str:
    """SHA-256 hex binding a cursor to who asked (client and actor apart), what they may see, the policy and listing
    versions, the tool and its other arguments. A cursor resumes only where every one of these is unchanged."""
    material = [
        client, actor, sorted(set(groups)), sorted(set(visible_tools)), config_digest, listing_revision, tool,
        dict(params),
    ]
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class CursorSigner:
    """The HMAC-SHA256 key that makes cursors unforgeable. Instances that share a secret accept each other's cursors;
    a new secret invalidates every open cursor."""

    def __init__(self, key: bytes):
        self._key = key

    @classmethod
    def from_secret(cls, secret: bytes) -> "CursorSigner":
        """Derive the cursor key from deployment secret material: HMAC-SHA256(secret, "refdesk-cursor-v1")."""
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("A cursor secret must be non-empty bytes.")
        return cls(hmac.new(secret, _CURSOR_KEY_LABEL, hashlib.sha256).digest())

    @classmethod
    def ephemeral(cls) -> "CursorSigner":
        """A key for this process only: its cursors work nowhere else and end with it."""
        return cls.from_secret(secrets.token_bytes(32))

    def sign(self, payload: bytes) -> bytes:
        return hmac.new(self._key, payload, hashlib.sha256).digest()


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    if not _BASE64URL.fullmatch(text):
        raise CursorError()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encode_cursor(signer: CursorSigner, *, tool: str, binding: str, position: Any) -> str:
    """`base64url(payload) "." base64url(HMAC)` over compact JSON `{"v", "t", "b", "p"}`, at most 512 characters."""
    payload = json.dumps(
        {"v": _CURSOR_VERSION, "t": tool, "b": binding, "p": position}, sort_keys=True, separators=(",", ":"),
    ).encode("ascii")
    cursor = f"{_b64encode(payload)}.{_b64encode(signer.sign(payload))}"
    if len(cursor) > CURSOR_MAX_CHARS:
        raise ValueError(f"A cursor for {tool} would take {len(cursor)} characters; the limit is {CURSOR_MAX_CHARS}.")
    return cursor


def _open_cursor(signer: CursorSigner, cursor: str, tool: str) -> dict[str, Any]:
    """The payload of `cursor` once its MAC, version and tool check out; CursorError otherwise."""
    try:
        if not isinstance(cursor, str) or len(cursor) > CURSOR_MAX_CHARS:
            raise CursorError()
        body, dot, mac = cursor.partition(".")
        if not dot:
            raise CursorError()
        payload = _b64decode(body)
        if not hmac.compare_digest(_b64decode(mac), signer.sign(payload)):
            raise CursorError()
        data = json.loads(payload)
    except (ValueError, TypeError):  # bad base64 or JSON
        raise CursorError() from None
    if (
        not isinstance(data, dict) or set(data) != {"v", "t", "b", "p"} or data["v"] != _CURSOR_VERSION
        or data["t"] != tool or not isinstance(data["b"], str) or not data["b"].isascii()
    ):
        raise CursorError()
    return data


def verify_cursor(signer: CursorSigner, cursor: str, *, tool: str) -> None:
    """Raise CursorError unless `cursor` is well formed, signed by `signer`, current and issued for `tool`.

    Needs no listing, so a malformed or forged cursor fails before any backend call; `decode_cursor` then checks
    the binding, which the listing's revision is part of.
    """
    _open_cursor(signer, cursor, tool)


def decode_cursor(signer: CursorSigner, cursor: str, *, tool: str, binding: str) -> Any:
    """The position inside `cursor` once its MAC, version, tool and binding all check out; CursorError otherwise."""
    data = _open_cursor(signer, cursor, tool)
    if not binding.isascii() or not hmac.compare_digest(data["b"], binding):
        raise CursorError()
    return data["p"]


class SnapshotStore:
    """Frozen rows of multi-page triage results, so every page of one listing reads the same rows.

    A snapshot expires `ttl_s` after it was stored (by `clock`, monotonic), and the store keeps at most
    `max_entries` snapshots and `max_bytes` of their compact JSON, evicting the least recently read first. One lock
    covers lookup, expiry, recency and eviction.
    """

    def __init__(
        self,
        *,
        ttl_s: float = SNAPSHOT_TTL_S,
        max_entries: int = SNAPSHOT_MAX_ENTRIES,
        max_bytes: int = SNAPSHOT_MAX_BYTES,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.ttl_s, self.max_entries, self.max_bytes, self._clock = ttl_s, max_entries, max_bytes, clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, int, tuple[Any, ...]]] = OrderedDict()  # LRU order, oldest first
        self._bytes = 0

    @staticmethod
    def new_id() -> str:
        """A fresh snapshot id, drawn before anything is stored, so a cursor can be sized and signed first."""
        return secrets.token_hex(8)

    def put(self, rows: Sequence[Any], *, snapshot_id: str | None = None) -> str | None:
        """Store `rows` under `snapshot_id` (a `new_id()` when omitted) and return the id; None, storing and evicting
        nothing, when they alone exceed `max_bytes`."""
        frozen = tuple(rows)
        size = len(_compact_json(frozen).encode("utf-8"))
        if size > self.max_bytes:
            return None
        snapshot_id = snapshot_id or self.new_id()
        with self._lock:
            now = self._clock()
            if snapshot_id in self._entries:
                self._drop(snapshot_id)
            for expired in [key for key, (expires_at, _, _) in self._entries.items() if expires_at <= now]:
                self._drop(expired)
            while self._entries and (len(self._entries) >= self.max_entries or self._bytes + size > self.max_bytes):
                self._drop(next(iter(self._entries)))
            self._entries[snapshot_id] = (now + self.ttl_s, size, frozen)
            self._bytes += size
        return snapshot_id

    def get(self, snapshot_id: str) -> tuple[Any, ...] | None:
        """The rows of a live snapshot, marked most recently read; None when unknown, evicted or expired."""
        with self._lock:
            entry = self._entries.get(snapshot_id)
            if entry is None:
                return None
            if entry[0] <= self._clock():
                self._drop(snapshot_id)
                return None
            self._entries.move_to_end(snapshot_id)
            return entry[2]

    def stats(self) -> tuple[int, int]:
        """(snapshots, bytes) held now."""
        with self._lock:
            return len(self._entries), self._bytes

    def _drop(self, snapshot_id: str) -> None:
        """Caller holds `_lock`."""
        _, size, _ = self._entries.pop(snapshot_id)
        self._bytes -= size
