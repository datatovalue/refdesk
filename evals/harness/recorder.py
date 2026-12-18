"""ASGI request admission and per-call telemetry capture."""
from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from contextvars import ContextVar
from dataclasses import asdict

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from evals.harness.trace import ToolCall
from evals.warehouse.client import HarnessFault, current_call_id
from refdesk.telemetry import LOGGER_NAME, JsonLineFormatter

current_trial_id: ContextVar[str] = ContextVar("eval_trial_id", default="")
current_turn: ContextVar[int] = ContextVar("eval_turn", default=0)


class TrialRecorder(logging.Handler):
    def __init__(self, trial_id: str, budget: int):
        super().__init__()
        if budget < 0:
            raise ValueError("tool-call budget must be nonnegative")
        self.setFormatter(JsonLineFormatter())
        self.trial_id = trial_id
        self.budget = budget
        self.turn = 1
        self.started = time.monotonic()
        self.calls: list[ToolCall] = []
        self.faults: list[dict] = []
        self.over_budget = False
        self.join_events = True
        self._events: dict[str, list[dict]] = {}
        self._admission_lock = threading.Lock()
        self._seq = self._inflight = 0
        self._sealed = False
        self._idle = asyncio.Event()
        self._idle.set()

    def set_turn(self, index: int) -> None:
        with self._admission_lock:
            self.turn = index

    def admit(self) -> int | None:
        with self._admission_lock:
            if self._sealed:
                return None
            self._inflight += 1
            self._idle.clear()
            return self.turn

    def release_call(self) -> None:
        with self._admission_lock:
            self._inflight -= 1
            if not self._inflight:
                self._idle.set()

    def reserve(self) -> tuple[int, bool]:
        with self._admission_lock:
            self._seq += 1
            if self._seq > self.budget:
                self.over_budget = True
            return self._seq, self._seq <= self.budget

    def seal(self) -> None:
        """Close admission while allowing admitted HTTP requests to complete."""
        with self._admission_lock:
            self._sealed = True

    async def drain(self) -> None:
        await self._idle.wait()

    def emit(self, record: logging.LogRecord) -> None:
        call_id = current_call_id.get()
        if current_trial_id.get() != self.trial_id or not call_id or record.name != LOGGER_NAME:
            return
        payload = json.loads(self.format(record))
        if "event" in payload:
            with self._admission_lock:
                self._events.setdefault(call_id, []).append(payload)

    def fault(self, fault: HarnessFault) -> None:
        self.record_fault({"trial_id": self.trial_id, **asdict(fault)})

    def record_fault(self, fault: dict) -> None:
        with self._admission_lock:
            self.faults.append(fault)

    def collected_calls(self) -> list[ToolCall]:
        with self._admission_lock:
            if not self._sealed or self._inflight:
                raise RuntimeError("seal and drain the trial before collecting calls")
            for call in self.calls:
                call.events = list(self._events.get(call.call_id, ()))
                call.events.extend({"event": "harness_fault", **f} for f in self.faults if f.get("call_id") == call.call_id)
            return sorted(self.calls, key=lambda call: call.seq)


def tool_result(message: dict) -> tuple[object, bool]:
    result = message.get("result")
    if not isinstance(result, dict):
        return message.get("error"), "error" in message
    if "structuredContent" in result:
        return result["structuredContent"], bool(result.get("isError"))
    content = result.get("content", [])
    if len(content) == 1 and content[0].get("type") == "text":
        value = content[0].get("text", "")
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            pass
        return value, bool(result.get("isError"))
    return content, bool(result.get("isError"))


class RecorderMiddleware:
    def __init__(self, app, recorder: TrialRecorder, server: str):
        self.app = app
        self.recorder = recorder
        self.server = server

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        turn = self.recorder.admit()
        if turn is None:
            await Response(status_code=410)(scope, receive, send)
            return
        trial_token = current_trial_id.set(self.recorder.trial_id)
        turn_token = current_turn.set(turn)
        try:
            await self._request(scope, receive, send, turn)
        finally:
            current_turn.reset(turn_token)
            current_trial_id.reset(trial_token)
            self.recorder.release_call()

    async def _request(self, scope, receive, send, turn: int) -> None:
        if scope["method"] != "POST":
            await self.app(scope, receive, send)
            return
        body = await Request(scope, receive).body()
        try:
            message = json.loads(body)
        except (ValueError, UnicodeError):
            message = None
        if isinstance(message, list):
            await JSONResponse({"error": "JSON-RPC batches are disabled"}, status_code=400)(scope, receive, send)
            return

        consumed = False

        async def replay():
            nonlocal consumed
            if consumed:
                return await receive()
            consumed = True
            return {"type": "http.request", "body": body, "more_body": False}

        method = message.get("method") if isinstance(message, dict) else None
        if method in ("tools/call", "resources/read", "prompts/get"):
            await self._call(scope, replay, send, message, turn, method)
        else:
            await self.app(scope, replay, send)

    async def _call(self, scope, receive, send, message: dict, turn: int, method: str) -> None:
        state = self.recorder
        seq, allowed = state.reserve()
        call_id = f"{state.trial_id}:{seq}"
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        is_tool = method == "tools/call"
        if is_tool:
            name, arguments = params.get("name"), params.get("arguments")
            name = name if isinstance(name, str) else ""
            if name.startswith(("resource:", "prompt:")):
                name = "tool:" + name
        else:
            prefix, field = ("resource", "uri") if method == "resources/read" else ("prompt", "name")
            target = params.get(field)
            name = f"{prefix}:{target if isinstance(target, str) else ''}"
            arguments = params
        started = time.monotonic()
        token = current_call_id.set(call_id if state.join_events else "")
        chunks = []

        async def capture(response):
            if response["type"] == "http.response.body":
                chunks.append(response.get("body", b""))
            await send(response)

        result, is_error = None, True
        try:
            if allowed:
                await self.app(scope, receive, capture)
            else:
                reply = {"jsonrpc": "2.0", "id": message.get("id")}
                if is_tool:
                    reply["result"] = {
                        "isError": True, "content": [{"type": "text", "text": "eval budget exhausted"}],
                    }
                else:
                    reply["error"] = {"code": -32000, "message": "eval budget exhausted"}
                await JSONResponse(reply)(scope, receive, capture)
            raw = b"".join(chunks)
            if raw:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    is_error = "result" not in parsed
                    if is_tool:
                        result, tool_error = tool_result(parsed)
                        is_error |= tool_error
                    else:
                        result = parsed.get("error" if is_error else "result")
        except (ValueError, UnicodeError):
            state.record_fault({"code": "invalid_tool_response", "call_id": call_id})
        finally:
            current_call_id.reset(token)
            call = ToolCall(
                seq, turn, self.server, name,
                arguments if isinstance(arguments, dict) else {}, result, is_error,
                int((started - state.started) * 1000), int((time.monotonic() - started) * 1000),
                call_id=call_id,
            )
            with state._admission_lock:
                state.calls.append(call)
