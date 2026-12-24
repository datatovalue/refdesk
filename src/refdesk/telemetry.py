"""Zero-write-IAM structured JSON stdout telemetry (Cloud Logging -> BigQuery Sink).

Preserves the strict least-privilege invariant: the Cloud Run service account NEVER holds
bigquery.dataEditor on any dataset. Instead, every event is written as a single JSON line
to stdout; Cloud Logging sinks filter by `jsonPayload.logger="refdesk"` and
`jsonPayload.event` into partitioned BigQuery tables (`mcp_telemetry` and `mcp_feedback`).
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import sys
import time
import uuid
from typing import Any, Callable

from refdesk.config import TelemetryConfig

LOGGER_NAME = "refdesk"
MAX_BODY = 64 * 1024

current_rid: contextvars.ContextVar[str] = contextvars.ContextVar("current_rid", default="")
current_trace_id: contextvars.ContextVar[str] = contextvars.ContextVar("current_trace_id", default="")
current_session_id: contextvars.ContextVar[str] = contextvars.ContextVar("current_session_id", default="")
current_client: contextvars.ContextVar[str] = contextvars.ContextVar("current_client", default="unknown")
current_actor_id: contextvars.ContextVar[str] = contextvars.ContextVar("current_actor_id", default="")
current_actor_groups: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar("current_actor_groups", default=())
# A verified OAuth email, set only when `feedback.requester_identity` or `questions.requester_identity` is "email";
# read only by report_feedback and answer_question, each under its own setting.
current_requester_email: contextvars.ContextVar[str] = contextvars.ContextVar("current_requester_email", default="")
# The gateway tools this request may see and call, as narrowed by its selectors (`refdesk.auth`); None when it sent
# none, which leaves every configured tool visible. Read it through `tool_visible`.
current_visible_tools: contextvars.ContextVar[frozenset[str] | None] = contextvars.ContextVar(
    "current_visible_tools", default=None
)


def tool_visible(name: str) -> bool:
    """Whether this request may see tool `name`: always when it sent no selector, else when its selectors kept it.

    Only says the selectors did not hide the tool; whether the server registered it is the caller's to check.
    """
    visible = current_visible_tools.get()
    return visible is None or name in visible

log = logging.getLogger(LOGGER_NAME)
_telemetry_enabled: bool = True


class JsonLineFormatter(logging.Formatter):
    """Formats every record as one JSON object with `severity` so Cloud Run parses it as jsonPayload."""

    def format(self, record: logging.LogRecord) -> str:
        msg = record.getMessage()
        try:
            payload = json.loads(msg) if record.name == LOGGER_NAME and msg.startswith("{") else None
        except Exception:
            payload = None
        if not isinstance(payload, dict):
            payload = {"message": msg}
        payload["severity"] = record.levelname
        payload.setdefault("logger", record.name)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)[-4000:]
        return json.dumps(payload, default=str)


def configure_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLineFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers = [handler]
        lg.propagate = False


def set_telemetry_enabled(enabled: bool) -> None:
    global _telemetry_enabled
    _telemetry_enabled = enabled


def is_telemetry_enabled() -> bool:
    return _telemetry_enabled


def pseudonymize_actor(raw_actor: str | None, cfg: TelemetryConfig) -> str:
    text = (raw_actor or "").strip()
    if not text or cfg.actor_id_mode == "none":
        return ""
    if cfg.actor_id_mode == "raw":
        return text[:64]
    if not cfg.actor_hash_salt or cfg.actor_hash_salt == "refdesk-default":
        raise ValueError("REFDESK_ACTOR_HASH_SALT must be configured to a non-default secret when actor_id_mode='hashed'.")
    digest = hashlib.sha256(f"{cfg.actor_hash_salt}:{text.lower()}".encode("utf-8")).hexdigest()[:16]
    return f"a_{digest}"


def safe_log(
    build: Callable[[], dict[str, Any]],
    level: int = logging.INFO,
    *,
    enabled: bool | None = None,
    attach_context: bool = True,
) -> None:
    """Best-effort structured JSON emission; omits None values so BQ sink schema never flips types.

    `enabled` is the owning gateway's `telemetry.enabled`; None falls back to the process-wide
    `set_telemetry_enabled` setting. Explicit feedback events are emitted either way.
    `attach_context=False` emits the event exactly as built: no ambient `rid`, `trace_id` or `mcp_session_id`.
    `requester_email` is emitted on feedback events only.
    """
    try:
        raw = build()
        on = _telemetry_enabled if enabled is None else enabled
        is_feedback = raw.get("event") == "feedback"
        if not on and not is_feedback:
            return
        # Keep empty-string placeholders on feedback events so BigQuery's Cloud Logging sink creates
        # all optional STRING columns on event #1 instead of dropping a later report during schema evolution.
        cleaned = {
            k: v for k, v in raw.items()
            if v is not None and (is_feedback or (v != "" and k != "requester_email"))
        }
        if attach_context:
            rid = current_rid.get()
            if rid and not cleaned.get("rid"):
                cleaned["rid"] = rid
            trace = current_trace_id.get()
            if trace and not cleaned.get("trace_id"):
                cleaned["trace_id"] = trace
            sess = current_session_id.get()
            if sess and not cleaned.get("mcp_session_id"):
                cleaned["mcp_session_id"] = sess
        log.log(level, json.dumps(cleaned, default=str))
    except Exception:
        pass


def _method(value: Any) -> str | None:
    return value[:80] if isinstance(value, str) else "invalid_method"


def rpc_summary(body: bytes, truncated: bool = False) -> dict[str, Any]:
    """Extract JSON-RPC method, tool name, and OTel traceparent without logging arbitrary arguments."""
    if truncated:
        return {"rpc": "unparsed_large_body"}
    if not body:
        return {"rpc": None}
    try:
        msg = json.loads(body)
    except Exception:
        return {"rpc": "unparseable"}
    if isinstance(msg, list):
        return {
            "rpc": "batch",
            "rpc_methods": [_method(m.get("method")) if isinstance(m, dict) else "invalid_entry" for m in msg][:10],
        }
    if not isinstance(msg, dict):
        return {"rpc": "unparseable"}

    method = _method(msg.get("method")) if "method" in msg else None
    out: dict[str, Any] = {
        "rpc": method or ("response" if "result" in msg or "error" in msg else None),
        "rpc_has_id": "id" in msg,
    }
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    if isinstance(meta.get("traceparent"), str):
        out["traceparent"] = meta["traceparent"][:128]
    if out["rpc"] == "tools/call":
        tool = params.get("name")
        out["tool"] = tool[:80] if isinstance(tool, str) else None
    if out["rpc"] == "initialize":
        info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        out["client_info"] = str(info.get("name", ""))[:60]
        out["protocol"] = str(params.get("protocolVersion", ""))[:20]
    return out


class RequestLog:
    """ASGI middleware: assigns `rid`, propagates trace/session ContextVars, logs request lifecycle."""

    def __init__(self, app, telemetry_enabled: bool | None = None):
        self.app = app
        self.telemetry_enabled = telemetry_enabled  # None: the process-wide setting

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") == "/health":
            return await self.app(scope, receive, send)

        start = time.monotonic()
        rid = uuid.uuid4().hex[:12]
        body = bytearray()
        state: dict[str, Any] = {"truncated": False, "disconnected": False, "status": None, "resp_bytes": 0, "done": False}
        try:
            headers = {bytes(k).decode("latin-1").lower(): bytes(v).decode("latin-1") for k, v in scope.get("headers", [])}
        except Exception:
            headers = {}

        cloud_trace = headers.get("x-cloud-trace-context", "").split("/", 1)[0][:128]
        session_id = headers.get("mcp-session-id", "")[:128]

        tok_rid = current_rid.set(rid)
        tok_trace = current_trace_id.set(cloud_trace)
        tok_sess = current_session_id.set(session_id)

        async def receive_wrapper():
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if len(body) + len(chunk) <= MAX_BODY:
                    body.extend(chunk)
                else:
                    state["truncated"] = True
                if not message.get("more_body", False) and not state.get("received"):
                    state["received"] = True
                    summary = rpc_summary(bytes(body), state["truncated"])
                    if summary.get("traceparent") and not current_trace_id.get():
                        current_trace_id.set(summary["traceparent"])
                    safe_log(
                        lambda: {
                            "event": "request_received",
                            "client": current_client.get(),
                            "actor_id": current_actor_id.get(),
                            "actor_groups": list(current_actor_groups.get()),
                            "http": scope.get("method"),
                            **{k: v for k, v in summary.items() if k != "traceparent"},
                            "accept": headers.get("accept", "")[:80],
                        },
                        enabled=self.telemetry_enabled,
                    )
            elif message["type"] == "http.disconnect":
                state["disconnected"] = True
            return message

        async def send_wrapper(message):
            await send(message)
            try:
                if message["type"] == "http.response.start":
                    state["status"] = message.get("status")
                    state["content_type"] = next(
                        (
                            bytes(v).decode("latin-1")[:40]
                            for k, v in message.get("headers", [])
                            if bytes(k).lower() == b"content-type"
                        ),
                        None,
                    )
                elif message["type"] == "http.response.body":
                    state["resp_bytes"] += len(message.get("body", b""))
                    if not message.get("more_body", False):
                        state["done"] = True
            except Exception:
                pass

        outcome = "ok"
        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except BaseException as exc:
            outcome = type(exc).__name__
            raise
        finally:
            summary = rpc_summary(bytes(body), state["truncated"])
            safe_log(
                lambda: {
                    "event": "request",
                    "client": current_client.get(),
                    "actor_id": current_actor_id.get(),
                    "actor_groups": list(current_actor_groups.get()),
                    "http": scope.get("method"),
                    "path": scope.get("path"),
                    **{k: v for k, v in summary.items() if k != "traceparent"},
                    "status": state["status"],
                    "content_type": state.get("content_type"),
                    "resp_bytes": state["resp_bytes"],
                    "complete": state["done"],
                    "client_disconnected": state["disconnected"],
                    "outcome": outcome,
                    "mcp_protocol": headers.get("mcp-protocol-version", "")[:20],
                    "mcp_method": headers.get("mcp-method", "")[:80],
                    "duration_ms": int((time.monotonic() - start) * 1000),
                },
                enabled=self.telemetry_enabled,
            )
            current_rid.reset(tok_rid)
            current_trace_id.reset(tok_trace)
            current_session_id.reset(tok_sess)
