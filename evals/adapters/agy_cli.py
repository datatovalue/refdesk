"""`agy` (Antigravity) in print mode, with the trial's MCP servers as an ephemeral workspace plugin.

The plugin lives in the trial's empty working directory, never in `~/.gemini/config/mcp_config.json`:
`<cwd>/.agents/plugins/refdesk-eval/plugin.json` and `.../mcp_config.json` (`mcpServers.<name>.url` and an
`Authorization` header). Each turn runs `agy -p <prompt> --model <model> --output-format stream-json
--disable-slash-commands --dangerously-skip-permissions --print-timeout <N>s` in that directory.
The CLI's own MCP registration command is never run. Turn 2+ passes `--conversation <conversation_id>`
from turn 1's output in the same directory; without a conversation id a multi-turn trial is an adapter error.
`duration_seconds` and `num_turns` from the output are kept as the turn's CLI metadata.

Surface: agy keeps its built-in tools. A complete `stream-json` stream has init and result events, with tool names
in the tool step updates. Flat output can also verify the surface if it carries an identifiable `tool_calls` list
or legacy tool events. The live runner treats an unverified trial as unscorable unless configured to accept it.
"""
from __future__ import annotations

import json
import math
from typing import Any

from evals.adapters.base import (CLIAdapter, Limits, ProcResult, Session, TurnResult, check_prompt, json_documents,
                                 usage_dict, write_private)

PLUGIN = "refdesk-eval"
OUTPUT_FORMATS = ("json", "stream-json")
NAME_KEYS = ("name", "tool_name", "tool")
REF_KEYS = ("tool_use_id", "tool_call_id", "call_id", "id")
OK_STATUSES = frozenset({"success", "completed", "complete", "ok", "done"})
TIMEOUT_STATUSES = frozenset({"timeout", "timed_out", "deadline_exceeded"})


class AgyCLIAdapter(CLIAdapter):
    name = "agy_cli"
    default_binary = "agy"
    surface = "extra_tools_possible"
    reports_usage = supports_resume = True

    def __init__(self, model: str, out_dir: Any, *, output_format: str = "stream-json", **kwargs: Any) -> None:
        super().__init__(model, out_dir, **kwargs)
        if output_format not in OUTPUT_FORMATS:
            raise ValueError(f"output_format must be one of {OUTPUT_FORMATS}")
        self.output_format = output_format
        self.surface = "extra_tools_possible" if output_format == "stream-json" else "unverified_surface"

    def _write_config(self) -> None:
        plugin = self.workdir / ".agents" / "plugins" / PLUGIN
        plugin.mkdir(parents=True, mode=0o700)
        write_private(plugin / "plugin.json", json.dumps(
            {"name": PLUGIN, "version": "0.1.0", "description": "Ephemeral Refdesk eval MCP server"}), root=self._root)
        servers = {s.name: {"url": s.url, "headers": {"Authorization": f"Bearer {s.bearer_token}"}} for s in self._servers}
        write_private(plugin / "mcp_config.json", json.dumps({"mcpServers": servers}), root=self._root)

    def _argv(self, prompt: str, session: Session | None, limits: Limits, turn: int) -> list[str]:
        check_prompt(prompt)
        # agy's own limit ends the turn a little before the process group is killed.
        print_timeout = max(1, int(limits.wall_s) - 5)
        argv = [self.binary, "-p", prompt, "--model", self.model, "--output-format", self.output_format,
                "--disable-slash-commands", "--dangerously-skip-permissions", "--print-timeout", f"{print_timeout}s"]
        if session is not None:
            argv += ["--conversation", session.id]
        return argv

    def _parse(self, proc: ProcResult, session: Session | None, turn: int) -> TurnResult:
        assert self._trial is not None
        docs = [d for d in json_documents(proc.stdout) if isinstance(d, dict)]
        final = None
        for doc in reversed(docs):
            payload = doc.get("result") if doc.get("event") == "result" else doc
            if isinstance(payload, dict) and "response" in payload:
                final = payload
                break
        inventory, off_surface = self._tool_inventory(docs, final)
        if final is None:
            return TurnResult(exit="adapter_error", off_surface_tools=off_surface, surface_verifiable=inventory,
                              error=f"no response in agy output (rc={proc.returncode}): {self._stderr_tail(proc)}")
        raw = final.get("usage") if isinstance(final.get("usage"), dict) else {}
        usage = usage_dict(input_tokens=raw.get("input_tokens"), output_tokens=raw.get("output_tokens"),
                           thinking_tokens=raw.get("thinking_tokens"), cache_read_tokens=raw.get("cache_read_tokens"),
                           total_tokens=raw.get("total_tokens"))   # agy reports its own total; never derived
        text = final.get("response") if isinstance(final.get("response"), str) else ""
        base = dict(text=text, usage=usage, off_surface_tools=off_surface, surface_verifiable=inventory,
                    cli_metadata=_metadata(final))
        status = str(final.get("status") or "").lower()
        if status in TIMEOUT_STATUSES:
            return TurnResult(exit="timeout", error=f"agy status {status}", **base)
        if proc.returncode != 0 or (status and status not in OK_STATUSES):
            return TurnResult(exit="adapter_error",
                              error=f"agy status {status or 'unknown'} (rc={proc.returncode}): {self._stderr_tail(proc)}",
                              **base)
        if self._trial.turns == 1:
            return TurnResult(exit="ok", **base)
        conversation = str(final.get("conversation_id") or "") or None
        if session is None:
            if conversation is None:
                return TurnResult(exit="adapter_error", error="missing_session_id: agy printed no conversation_id",
                                  **base)
            return TurnResult(exit="ok", session=Session(conversation, turn), **base)
        if conversation is not None and conversation != session.id:
            return TurnResult(exit="adapter_error", error="session_mismatch: agy continued a different conversation",
                              **base)
        return TurnResult(exit="ok", session=Session(session.id, turn), **base)

    def _tool_inventory(self, docs: list[dict[str, Any]], final: dict[str, Any] | None) -> tuple[bool, list[str]]:
        """(whether the output lists every tool event identifiably, the identified tools not on the trial's servers)."""
        if any(d.get("event") in ("init", "step_update", "result") for d in docs):
            return self._stream_tool_inventory(docs, final)

        listed = final is not None and isinstance(final.get("tool_calls"), list)
        events: list[Any] = list(final["tool_calls"]) if listed else []
        events += [d for d in docs if d is not final and "tool" in str(d.get("type") or "").lower()]
        if not listed and not events:
            return False, []   # no inventory at all: the turn may still have used tools
        named = [e for e in events if isinstance(e, dict) and _tool_name(e)]
        named_ids = {str(e[key]) for e in named for key in REF_KEYS if e.get(key) is not None}
        identified = all(isinstance(e, dict) and (_tool_name(e) or any(
            e.get(key) is not None and str(e[key]) in named_ids for key in REF_KEYS)) for e in events)
        names, prefixes = {s.name for s in self._servers}, self._mcp_prefixes()
        foreign = []
        for event in named:
            tool = _tool_name(event)
            server = event.get("server") or event.get("mcp_server")
            if server in names or tool.startswith(prefixes):
                continue
            foreign.append(f"{server}.{tool}" if server else tool)
        return identified, foreign

    def _stream_tool_inventory(self, docs: list[dict[str, Any]], final: dict[str, Any] | None) -> tuple[bool, list[str]]:
        has_init = any(d.get("event") == "init" and isinstance(d.get("init"), dict) for d in docs)
        has_result = final is not None and any(d.get("event") == "result" and d.get("result") is final for d in docs)
        identified = has_init and has_result
        # A bare name can refer to a server from the user's global config.
        allowed_servers = {f"{PLUGIN}_{s.name}" for s in self._servers}
        foreign = []
        for doc in docs:
            step = doc.get("step_update")
            if doc.get("event") != "step_update" or not isinstance(step, dict) or step.get("step_type") != "tool":
                continue
            tool = step.get("tool_name")
            if not isinstance(tool, str) or not tool.strip():
                identified = False
                continue
            if tool == "call_mcp_tool":
                info = step.get("tool_info")
                params = info.get("parameters") if isinstance(info, dict) else None
                if isinstance(params, dict):
                    server = params.get("ServerName") or params.get("server_name")
                    if isinstance(server, str) and server in allowed_servers:
                        continue
                    name = params.get("ToolName") or params.get("tool_name")
                    if isinstance(server, str) and server and isinstance(name, str) and name:
                        tool = f"mcp:{server}.{name}"
            foreign.append(tool)
        return identified, foreign


def _tool_name(event: dict[str, Any]) -> str:
    return next((event[key] for key in NAME_KEYS if isinstance(event.get(key), str) and event[key].strip()), "")


def _metadata(final: dict[str, Any]) -> dict[str, Any]:
    """`duration_seconds` and `num_turns` from agy's final object, when present and sane."""
    meta: dict[str, Any] = {}
    seconds, turns = final.get("duration_seconds"), final.get("num_turns")
    if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) and math.isfinite(seconds) and seconds >= 0:
        meta["duration_seconds"] = float(seconds)
    if isinstance(turns, int) and not isinstance(turns, bool) and 0 <= turns <= 10_000:
        meta["num_turns"] = turns
    return meta
