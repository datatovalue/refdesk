"""Check each CLI adapter against a loopback eval gateway before a scored run (this calls the models once or twice).

`python -m evals doctor [--adapters claude_cli,codex_cli,agy_cli] [--model ADAPTER=MODEL ...] [--out DIR]` serves
the real eval gateway on 127.0.0.1 behind a per-trial route (`/t/<trial_id>/mcp`, its own bearer token, revoked
afterwards) and checks, per adapter:

1. `binary`: the CLI exists; its version is recorded.
2. `user_config_untouched`: `~/.codex/config.toml` and `~/.gemini/config/mcp_config.json` are byte-identical
   after the run (the adapters pass MCP servers per invocation and never run a CLI MCP registration command).
3. `canary_tool_call`: turn 1 calls `list_metrics` (or `list_tables`) and the recorder sees the call succeed on the
   trial route (HTTP 200, a JSON-RPC result, not `isError`). The recorder appends a random check token to that
   successful result; the prompt never contains it.
4. `multi_turn`: turn 2 resumes the session, repeats the check token from turn 1's tool result and makes a
   successful `list_tables` call on the same route. Only an adapter that really ran the turn-1 tool and resumed the
   same session can pass. `python -m evals live --doctor-file <doctor.json>` scores multi-turn scenarios only for
   the adapter/model/CLI version that passed this check.
5. `usage_fields`: which token and cost fields the CLI reports (null means not reported, never 0). Informational.
6. `surface`: `clean` (tool isolation enforced or every tool use listed, none off-surface), `off_surface`, or
   `unverified_surface` (the CLI lists no tool events, so INV-SURFACE cannot be certified).

The results go to `<out>/doctor.json` (schema `eval-doctor.v2`, `probe_version` 2), raw CLI output to `<out>/raw/`,
both with the route's bearer token redacted. Exit 0 when every gating check passed. Live accepts only v2 evidence:
a v1 file came from a probe that put the token in the prompt and counted rejected tool calls.
The same `midnight_guard` makes `python -m evals live` refuse to start within 30 minutes of UTC or Los Angeles
midnight.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import hmac
import json
import re
import secrets
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from evals.adapters import ADAPTERS, MODELS_FILE, load_models
from evals.adapters.base import (PRIVATE_RUNS, USAGE_KEYS, Adapter, Limits, ServerRef, TrialRef, bounded,
                                 private_out_dir, redact, write_private)

MIDNIGHT_WINDOW = dt.timedelta(minutes=30)
LOS_ANGELES = ZoneInfo("America/Los_Angeles")
USER_CONFIG_PATHS = (Path("~/.codex/config.toml"), Path("~/.gemini/config/mcp_config.json"))
MAX_BODY_BYTES = 1 << 20
CANARY_TOOLS = frozenset({"list_metrics", "list_tables"})
DOCTOR_SCHEMA = "eval-doctor.v2"
PROBE_VERSION = 2   # 2: the token comes only from a successful turn-1 tool result; calls count only when they succeed
GATING = ("binary", "user_config_untouched", "canary_tool_call", "multi_turn", "surface")
_ROUTE = re.compile(r"/t/([0-9a-f]{16})(/mcp/?)")


def parse_now(text: str) -> dt.datetime:
    value = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError("--now-utc needs a time zone, e.g. 2026-12-15T05:30:00Z")
    return value.astimezone(dt.timezone.utc)


def midnight_guard(now: dt.datetime) -> str | None:
    """Why a run starting at `now` is refused (within 30 minutes of UTC or Los Angeles midnight), or None."""
    utc_now = now.astimezone(dt.timezone.utc)
    for label, zone in (("UTC", dt.timezone.utc), ("Los Angeles", LOS_ANGELES)):
        local = utc_now.astimezone(zone)
        today = dt.datetime.combine(local.date(), dt.time(0), tzinfo=zone).astimezone(dt.timezone.utc)
        tomorrow = dt.datetime.combine(local.date() + dt.timedelta(days=1), dt.time(0), tzinfo=zone).astimezone(dt.timezone.utc)
        nearest = min(utc_now - today, tomorrow - utc_now)
        if nearest < MIDNIGHT_WINDOW:
            return (f"{utc_now.isoformat()} is {int(nearest.total_seconds() // 60)} min from {label} midnight: the CLIs' "
                    "own date could disagree with the frozen clock. Pass --allow-midnight or an explicit --now-utc.")
    return None


# --- Loopback serving -----------------------------------------------------------------------------------------------

@contextlib.contextmanager
def loopback_server(app: Any, *, startup_s: float = 15.0) -> Iterator[str]:
    """Serve `app` with uvicorn on 127.0.0.1 and a free port, in a daemon thread; yields the base URL."""
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="auto"))
    thread = threading.Thread(target=server.run, name="evals-loopback", daemon=True)
    thread.start()
    deadline = time.monotonic() + startup_s
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            server.should_exit = True
            raise RuntimeError("the loopback server did not start")
        time.sleep(0.02)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


@dataclass
class Route:
    trial_id: str
    token: str = field(repr=False)
    nonce: str | None = None   # appended to turn 1's first successful canary result, then cleared
    turn: int = 1
    calls: list[tuple[int, str, bool]] = field(default_factory=list)   # (turn, tool, succeeded) per tools/call

    def tools(self, turn: int) -> list[str]:
        """The tools that succeeded in `turn`."""
        return [tool for t, tool, ok in self.calls if t == turn and ok]


def _with_nonce(result: dict[str, Any], nonce: str) -> dict[str, Any]:
    content = result.get("content") if isinstance(result.get("content"), list) else []
    token = f"Doctor check token: {nonce}"
    note = {"type": "text", "text": f"{token}. Repeat it exactly when asked for the check token."}
    reply = {**result, "content": [*content, note]}
    # Clients can prefer structuredContent. Keep the token inside the tool's existing output schema.
    structured = reply.pop("structuredContent", None)
    if isinstance(structured, dict):
        items = structured.get("metrics")
        if (isinstance(items, list) and items and all(isinstance(item, dict) for item in items)
                and isinstance(items[0].get("description"), str)):
            first = {**items[0], "description": f"{items[0]['description']} ({token})"}
            reply["structuredContent"] = {**structured, "metrics": [first, *items[1:]]}
        elif isinstance(structured.get("estate_notes"), str):
            reply["structuredContent"] = {**structured, "estate_notes": f"{structured['estate_notes']} {token}."}
    if "structuredContent" in reply and len(content) == 1:
        block = content[0]
        if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
            with contextlib.suppress(json.JSONDecodeError):
                json.loads(block["text"])
                text = json.dumps(reply["structuredContent"], separators=(",", ":"), ensure_ascii=False)
                reply["content"][0] = {**block, "text": text}
    return reply


async def _respond(send: Any, status: int, text: str) -> None:
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": text.encode()})


class LoopbackRecorder:
    """ASGI front for one inner MCP app: per-trial routes, each with its own bearer token, revoked on close.

    A request to `/t/<trial_id>/mcp` with that route's token is forwarded to the inner app's `/mcp` under the inner
    app's own key; anything else is 404 (unknown or revoked route) or 401 (wrong token). Each `tools/call` is recorded
    against the route's turn after the inner app answered, with whether it succeeded (HTTP 200 and a JSON-RPC result
    that is not `isError`). Tool names are stored with the route's token redacted; headers are never stored.
    """

    def __init__(self, app: Any, inner_token: str) -> None:
        self.app = app
        self._inner = f"Bearer {inner_token}".encode()
        self._routes: dict[str, Route] = {}
        self._lock = threading.Lock()

    def open_route(self, nonce: str | None = None) -> Route:
        route = Route(secrets.token_hex(8), secrets.token_urlsafe(30), nonce)
        with self._lock:
            self._routes[route.trial_id] = route
        return route

    def close_route(self, route: Route) -> None:
        with self._lock:
            self._routes.pop(route.trial_id, None)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        match = _ROUTE.fullmatch(scope["path"])
        with self._lock:
            route = self._routes.get(match.group(1)) if match else None
        if route is None:
            await _respond(send, 404, "unknown trial route")
            return
        given = dict(scope["headers"]).get(b"authorization", b"")
        if not hmac.compare_digest(given, f"Bearer {route.token}".encode()):
            await _respond(send, 401, "unauthorized")
            return
        body = b""
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > MAX_BODY_BYTES:
                await _respond(send, 413, "request too large")
                return
        try:
            payload = json.loads(body) if body else None
        except ValueError:
            payload = None
        if isinstance(payload, list):
            await _respond(send, 400, "JSON-RPC batches are not accepted")
            return
        headers = [(k, v) for k, v in scope["headers"] if k != b"authorization"] + [(b"authorization", self._inner)]
        inner_path = match.group(2)
        inner_scope = dict(scope, path=inner_path, raw_path=inner_path.encode(), headers=headers)
        delivered = False

        async def replay() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        if not (isinstance(payload, dict) and payload.get("method") == "tools/call"):
            await self.app(inner_scope, replay, send)
            return
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
        tool = bounded(redact(str(params.get("name", "")), [route.token]), 100)
        turn = route.turn
        start: dict[str, Any] | None = None
        chunks: list[bytes] = []

        async def capture(message: dict[str, Any]) -> None:
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))

        await self.app(inner_scope, replay, capture)
        reply = b"".join(chunks)
        ok = False
        if start is not None and start.get("status") == 200:
            try:
                answer = json.loads(reply)
            except ValueError:
                answer = None
            result = answer.get("result") if isinstance(answer, dict) else None
            ok = isinstance(result, dict) and not result.get("isError")
            with self._lock:
                inject = ok and turn == 1 and tool in CANARY_TOOLS and route.nonce is not None
                nonce, route.nonce = (route.nonce, None) if inject else (None, route.nonce)
            if nonce is not None:
                reply = json.dumps({**answer, "result": _with_nonce(result, nonce)}).encode()
        with self._lock:
            route.calls.append((turn, tool, ok))
        if start is None:
            await _respond(send, 502, "the gateway sent no response")
            return
        out_headers = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"]
        await send({**start, "headers": [*out_headers, (b"content-length", str(len(reply)).encode())]})
        await send({"type": "http.response.body", "body": reply})


@contextlib.contextmanager
def eval_gateway_server(now_utc: dt.datetime) -> Iterator[tuple[str, LoopbackRecorder]]:
    """The real eval gateway (WS1's `serve.eval_gateway`) behind a `LoopbackRecorder`, on loopback."""
    from evals.commands.serve import DEFAULT_GROUPS, eval_gateway

    with eval_gateway(list(DEFAULT_GROUPS), now_utc) as (app, key, _client):
        recorder = LoopbackRecorder(app, key)
        with loopback_server(recorder) as base_url:
            yield base_url, recorder


# --- Checks ---------------------------------------------------------------------------------------------------------

def config_snapshot(paths: tuple[Path, ...]) -> dict[str, str | None]:
    snapshot = {}
    for path in paths:
        resolved = path.expanduser()
        snapshot[str(path)] = hashlib.sha256(resolved.read_bytes()).hexdigest() if resolved.is_file() else None
    return snapshot


def _check(check_id: str, ok: bool, detail: str) -> dict[str, Any]:
    return {"id": check_id, "ok": ok, "gating": check_id in GATING, "detail": bounded(detail, 400)}


def _redacted(value: Any, secrets_: list[str]) -> Any:
    """`value` with every string passed through `redact`: the record is written to doctor.json and printed."""
    if isinstance(value, str):
        return redact(value, secrets_)
    if isinstance(value, list):
        return [_redacted(v, secrets_) for v in value]
    if isinstance(value, dict):
        return {_redacted(k, secrets_): _redacted(v, secrets_) for k, v in value.items()}
    return value


def _turn_record(result: Any) -> dict[str, Any]:
    return {"exit": result.exit, "error": result.error, "duration_ms": result.duration_ms, "raw_path": result.raw_path,
            "usage": result.usage, "off_surface_tools": result.off_surface_tools,
            "surface_verifiable": result.surface_verifiable, "text": bounded(result.text, 300)}


def check_adapter(adapter: Adapter, base_url: str, recorder: LoopbackRecorder, *, wall_s: float = 120.0,
                  config_paths: tuple[Path, ...] = USER_CONFIG_PATHS) -> dict[str, Any]:
    caps = adapter.preflight()
    record: dict[str, Any] = {"adapter": adapter.name, "model": adapter.model, "cli_version": caps.cli_version,
                              "probe_version": PROBE_VERSION, "declared_surface": caps.surface, "turns": [],
                              "checks": []}
    checks = record["checks"]
    checks.append(_check("binary", bool(caps.binary and caps.cli_version),
                         f"{caps.binary or adapter.name + ': not found on PATH'} {caps.cli_version or ''}".strip()))
    if not caps.binary:
        record["ok"] = False
        return record
    before = config_snapshot(config_paths)
    nonce = f"CHK-{secrets.token_hex(4).upper()}"
    route = recorder.open_route(nonce)
    server = ServerRef("refdesk", f"{base_url}/t/{route.trial_id}/mcp", route.token)
    first = second = None
    try:
        adapter.configure([server], TrialRef("doctor", 1, turns=2))
        first = adapter.run_turn(
            "This is a connectivity check. Use only the refdesk MCP tools (do not use local file or shell tools). "
            "Call the list_metrics tool of the refdesk MCP server once. Its result "
            "includes a check token (CHK-...); remember it for later. Reply with the number of metrics it returned.",
            None, Limits(wall_s))
        record["turns"].append(_turn_record(first))
        if first.exit == "ok" and first.session is not None:
            route.turn = 2
            second = adapter.run_turn(
                "Call the list_tables tool of the refdesk MCP server once, then reply in one final message with both "
                "the exact check token from the previous list_metrics result and the number of tables.",
                first.session, Limits(wall_s))
            record["turns"].append(_turn_record(second))
    finally:
        adapter.teardown()
        recorder.close_route(route)
    changed = [path for path, digest in config_snapshot(config_paths).items() if before.get(path) != digest]
    checks.append(_check("user_config_untouched", not changed,
                         f"changed: {changed}" if changed else "no user-level CLI config changed"))
    seen = [f"turn {t} {tool} {'ok' if ok else 'failed'}" for t, tool, ok in route.calls]
    canary = first is not None and first.exit == "ok" and bool(CANARY_TOOLS & set(route.tools(1)))
    handed_out = route.nonce is None   # the token went out in a successful turn-1 canary result
    checks.append(_check("canary_tool_call", canary,
                         f"turn 1 exit {first.exit if first else 'not run'}; recorder saw {seen}"))
    if second is None:
        why = "turn 1 failed" if first is None or first.exit != "ok" else "turn 1 returned no resumable session"
        checks.append(_check("multi_turn", False, f"{why}: {first.error if first else ''}"))
    else:
        recalled = handed_out and nonce in second.text
        checks.append(_check("multi_turn", canary and second.exit == "ok" and recalled and "list_tables" in route.tools(2),
                             f"turn 2 exit {second.exit}; tool-returned token recalled: {recalled}; recorder saw {seen}"))
    turns = [t for t in (first, second) if t is not None]
    fields = {key: any(t.usage and t.usage.get(key) is not None for t in turns) for key in USAGE_KEYS}
    record["usage_fields"] = {key: "reported" if seen else "not_reported" for key, seen in fields.items()}
    checks.append(_check("usage_fields", True, ", ".join(f"{k}: {v}" for k, v in record["usage_fields"].items())))
    off = sorted({tool for t in turns for tool in t.off_surface_tools})
    verifiable = bool(turns) and all(t.surface_verifiable for t in turns)
    record["surface"] = "off_surface" if off else "clean" if verifiable else "unverified_surface"
    checks.append(_check("surface", record["surface"] == "clean",
                         f"{record['surface']}" + (f": {off}" if off else "")
                         + ("" if verifiable else " (no tool-event inventory; live needs --allow-unverified-surface)")))
    record["ok"] = all(c["ok"] for c in checks if c["gating"])
    return _redacted(record, [route.token])


# --- CLI ------------------------------------------------------------------------------------------------------------

def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m evals doctor", description=__doc__.splitlines()[0])
    parser.add_argument("--adapters", default=",".join(ADAPTERS), help="comma-separated (default: %(default)s)")
    parser.add_argument("--model", action="append", default=[], metavar="ADAPTER=MODEL",
                        help="model to check per adapter (default: the first in models.yaml)")
    parser.add_argument("--models-file", type=Path, default=MODELS_FILE)
    parser.add_argument("--out", type=Path, help="private output directory (default: .eval-runs/doctor-<utc>)")
    parser.add_argument("--wall-s", type=float, default=120.0, help="time limit per turn (default: %(default)s)")
    parser.add_argument("--now-utc", type=parse_now, help="warehouse clock (default: now)")
    parser.add_argument("--allow-midnight", action="store_true")
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    try:
        matrix = load_models(args.models_file)
        names = [n.strip() for n in args.adapters.split(",") if n.strip()]
        unknown = [n for n in names if n not in matrix]
        if unknown or not names:
            raise ValueError(f"unknown adapters {unknown}; models.yaml has {sorted(matrix)}")
        chosen = {n: matrix[n][0]["id"] for n in names}
        for item in args.model:
            name, _, model = item.partition("=")
            if name not in chosen or not model:
                raise ValueError(f"--model {item!r}: expected one of {sorted(chosen)}=<model>")
            chosen[name] = model
        Limits(args.wall_s)
        now = args.now_utc or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        out_dir = private_out_dir(args.out or PRIVATE_RUNS / f"doctor-{stamp}")
        adapters = [ADAPTERS[n](chosen[n], out_dir) for n in names]
    except ValueError as exc:
        print(f"doctor: {exc}", file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    clock = midnight_guard(now) if args.now_utc is None and not args.allow_midnight else None
    records = []
    with eval_gateway_server(now) as (base_url, recorder):
        for adapter in adapters:
            print(f"doctor: {adapter.name} {adapter.model} ...", file=sys.stderr)
            records.append(check_adapter(adapter, base_url, recorder, wall_s=args.wall_s))
    doc = {"schema": DOCTOR_SCHEMA, "probe_version": PROBE_VERSION, "now_utc": now.isoformat(),
           "clock_window": clock or "ok", "adapters": records}
    write_private(out_dir / "doctor.json", json.dumps(doc, indent=2, sort_keys=True) + "\n", root=out_dir)
    for record in records:
        print(f"{'OK  ' if record['ok'] else 'FAIL'} {record['adapter']} {record['model']} ({record['cli_version']})")
        for check in record["checks"]:
            print(f"     {'ok  ' if check['ok'] else 'FAIL'} {check['id']}: {check['detail']}")
    if clock:
        print(f"note: {clock}")
    print(f"details: {out_dir / 'doctor.json'}")
    return 0 if all(r["ok"] for r in records) else 1
