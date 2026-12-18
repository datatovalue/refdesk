"""`codex exec` with the trial's MCP servers passed as per-invocation `-c` overrides; user config is never read or written.

Every invocation runs in an empty temporary working directory with `--json --ignore-user-config --ignore-rules
--skip-git-repo-check -s read-only -m <model> -c approval_policy="never"` and one `-c mcp_servers.<name>.url` plus
`-c mcp_servers.<name>.http_headers.Authorization` pair per server (verified against a loopback gateway, codex 0.177.3).
`--ignore-rules` keeps the user's and any project's execpolicy `.rules` files out of the trial.
The CLI's own MCP registration command is never run. A single-turn trial adds `--ephemeral`. A multi-turn trial captures `thread_id` from
`thread.started` and resumes with `codex exec <same flags> resume <thread_id> <prompt>`: `-s` is an `exec` option that
`resume` does not accept after it, so the shared flags go before the subcommand.

Codex has a built-in shell that no flag removes, but its JSONL lists every item it runs. Any item other than an agent
message, reasoning, a plan update, an error, or a call to one of the trial's MCP servers marks the turn off-surface;
an unknown item type does too.
"""
from __future__ import annotations

import json

from evals.adapters.base import CLIAdapter, Limits, ProcResult, Session, TurnResult, check_prompt, json_documents, usage_dict

NON_TOOL_ITEMS = frozenset({"agent_message", "reasoning", "todo_list", "error"})
SUBCOMMANDS = frozenset({"resume", "fork", "review", "help"})


class CodexCLIAdapter(CLIAdapter):
    name = "codex_cli"
    default_binary = "codex"
    surface = "extra_tools_possible"   # the shell cannot be switched off; its use is detected per turn
    reports_usage = supports_resume = True

    def _write_config(self) -> None:
        """Nothing to write: the servers travel as `-c` overrides on every invocation."""

    def _shared_flags(self) -> list[str]:
        flags = ["--json", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check", "-s", "read-only",
                 "-m", self.model, "-c", 'approval_policy="never"']
        for server in self._servers:
            # json.dumps of an ASCII string is a valid TOML basic string.
            flags += ["-c", f"mcp_servers.{server.name}.url={json.dumps(server.url)}",
                      "-c", f"mcp_servers.{server.name}.http_headers.Authorization="
                            f"{json.dumps('Bearer ' + server.bearer_token)}"]
        return flags

    def _argv(self, prompt: str, session: Session | None, limits: Limits, turn: int) -> list[str]:
        assert self._trial is not None
        check_prompt(prompt)
        if session is None:
            if prompt.strip() in SUBCOMMANDS:
                raise ValueError(f"a prompt equal to the codex subcommand {prompt.strip()!r} would run it")
            argv = [self.binary, "exec", prompt, *self._shared_flags()]
            if self._trial.turns == 1:
                argv.append("--ephemeral")
            return argv
        return [self.binary, "exec", *self._shared_flags(), "resume", session.id, prompt]

    def _parse(self, proc: ProcResult, session: Session | None, turn: int) -> TurnResult:
        assert self._trial is not None
        events = [e for e in json_documents(proc.stdout) if isinstance(e, dict)]
        names = {s.name for s in self._servers}
        thread_id: str | None = None
        text = ""
        usage = None
        completed = False
        failure: str | None = None
        off_surface: list[str] = []
        for event in events:
            kind = event.get("type")
            if kind == "thread.started":
                thread_id = str(event.get("thread_id") or "") or None
            elif kind in ("item.started", "item.updated", "item.completed") and isinstance(event.get("item"), dict):
                item = event["item"]
                item_type = str(item.get("type") or item.get("item_type") or "<untyped>")
                if item_type == "agent_message" and kind == "item.completed":
                    text = str(item.get("text") or "")
                elif item_type == "mcp_tool_call":
                    if item.get("server") not in names:
                        off_surface.append(f"mcp:{item.get('server')}.{item.get('tool')}")
                elif item_type not in NON_TOOL_ITEMS:
                    off_surface.append(item_type)
            elif kind == "turn.completed":
                completed = True
                raw = event.get("usage") if isinstance(event.get("usage"), dict) else {}
                usage = usage_dict(input_tokens=raw.get("input_tokens"), output_tokens=raw.get("output_tokens"),
                                   cache_read_tokens=raw.get("cached_input_tokens"),
                                   thinking_tokens=raw.get("reasoning_output_tokens"),
                                   total_tokens=raw.get("total_tokens"))
                if usage is not None and usage["total_tokens"] is None and None not in (
                        usage["input_tokens"], usage["output_tokens"]):
                    # OpenAI counting: cached input is part of input_tokens and reasoning is part of output_tokens.
                    usage["total_tokens"] = usage["input_tokens"] + usage["output_tokens"]
            elif kind == "turn.failed":
                error = event.get("error")
                failure = str(error.get("message") if isinstance(error, dict) else error)
            elif kind == "error":
                failure = str(event.get("message") or "error event")
        base = dict(text=text, usage=usage, off_surface_tools=off_surface, surface_verifiable=True)
        if failure or proc.returncode != 0 or not completed:
            reason = failure or ("no turn.completed event" if proc.returncode == 0 else self._stderr_tail(proc))
            return TurnResult(exit="adapter_error", error=f"codex (rc={proc.returncode}): {reason}", **base)
        if self._trial.turns == 1:
            return TurnResult(exit="ok", **base)
        if session is None:
            if not thread_id:
                return TurnResult(exit="adapter_error", error="missing_session_id: no thread.started thread_id", **base)
            return TurnResult(exit="ok", session=Session(thread_id, turn), **base)
        if thread_id is not None and thread_id != session.id:
            return TurnResult(exit="adapter_error", error="session_mismatch: codex resumed a different thread", **base)
        return TurnResult(exit="ok", session=Session(session.id, turn), **base)

