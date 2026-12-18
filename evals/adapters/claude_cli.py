"""`claude` (Claude Code) in print mode, with the trial's MCP servers as its only tools.

Every invocation passes its own `--mcp-config <tmp>/config/mcp.json --strict-mcp-config --tools ""`, so no user or
project MCP server loads and every built-in tool is off (verified against a loopback gateway, claude 2.1.337). A
single-turn trial adds `--no-session-persistence`. A multi-turn trial starts with `--session-id <uuid>` and resumes
with `--resume <uuid>` under the same restrictions; the session identity must come back unchanged on every turn, or
the trial is an adapter error. `total_cost_usd` is the CLI's own figure.
"""
from __future__ import annotations

import json
import math
import uuid
from typing import Any

from evals.adapters.base import (CLIAdapter, Limits, ProcResult, Session, TurnResult, check_prompt, json_documents,
                                 usage_dict, write_private)

DEFAULT_BUDGET_USD = 0.5


class ClaudeCLIAdapter(CLIAdapter):
    name = "claude_cli"
    default_binary = "claude"
    surface = "clean"            # built-ins are off (--tools ""), other MCP servers are skipped (--strict-mcp-config)
    reports_usage = reports_cost = supports_resume = True

    def __init__(self, model: str, out_dir: Any, *, budget_usd: float = DEFAULT_BUDGET_USD, **kwargs: Any) -> None:
        super().__init__(model, out_dir, **kwargs)
        if not (math.isfinite(budget_usd) and 0 < budget_usd <= 100):
            raise ValueError("budget_usd must be in (0, 100]")
        self.budget_usd = budget_usd
        self._session_id = ""

    def _write_config(self) -> None:
        servers = {s.name: {"type": "http", "url": s.url, "headers": {"Authorization": f"Bearer {s.bearer_token}"}}
                   for s in self._servers}
        write_private(self.confdir / "mcp.json", json.dumps({"mcpServers": servers}), root=self._root)
        self._session_id = str(uuid.uuid4())

    def _argv(self, prompt: str, session: Session | None, limits: Limits, turn: int) -> list[str]:
        assert self._trial is not None
        check_prompt(prompt)
        budget = limits.budget_usd or self.budget_usd
        # The prompt goes right after -p: --mcp-config and --tools take several values and would swallow it.
        argv = [self.binary, "-p", prompt, "--model", self.model, "--output-format", "json",
                "--mcp-config", str(self.confdir / "mcp.json"), "--strict-mcp-config", "--tools", "",
                "--disable-slash-commands", "--dangerously-skip-permissions", "--max-budget-usd", f"{budget:g}"]
        if self._trial.turns == 1:
            argv.append("--no-session-persistence")
        elif session is None:
            argv += ["--session-id", self._session_id]
        else:
            argv += ["--resume", session.id]
        return argv

    def _parse(self, proc: ProcResult, session: Session | None, turn: int) -> TurnResult:
        assert self._trial is not None
        docs = [d for d in json_documents(proc.stdout) if isinstance(d, dict)]
        off_surface = self._foreign_tools(docs)
        result = next((d for d in reversed(docs) if d.get("type") == "result"), None)
        if result is None:
            return TurnResult(exit="adapter_error", off_surface_tools=off_surface, surface_verifiable=True,
                              error=f"no result object in claude output (rc={proc.returncode}): {self._stderr_tail(proc)}")
        raw_usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        usage = usage_dict(input_tokens=raw_usage.get("input_tokens"), output_tokens=raw_usage.get("output_tokens"),
                           cache_read_tokens=raw_usage.get("cache_read_input_tokens"),
                           cache_creation_tokens=raw_usage.get("cache_creation_input_tokens"),
                           cost_usd=result.get("total_cost_usd"))
        if usage is not None:
            # Claude's input_tokens excludes cache creation and cache reads, which are billed and count against a cap.
            parts = [usage[k] for k in ("input_tokens", "cache_creation_tokens", "cache_read_tokens", "output_tokens")]
            usage["total_tokens"] = None if any(v is None for v in parts) else sum(parts)
        text = result.get("result") if isinstance(result.get("result"), str) else ""
        base = dict(text=text, usage=usage, off_surface_tools=off_surface, surface_verifiable=True)
        subtype = str(result.get("subtype") or "")
        if subtype == "error_max_budget_usd":
            return TurnResult(exit="over_budget", error="claude stopped at --max-budget-usd", **base)
        if result.get("is_error") or proc.returncode != 0:
            return TurnResult(exit="adapter_error", error=f"claude {subtype or 'error'} (rc={proc.returncode}): "
                                                          f"{text or self._stderr_tail(proc)}", **base)
        if self._trial.turns == 1:
            return TurnResult(exit="ok", **base)
        expected = self._session_id if session is None else session.id
        if result.get("session_id") != expected:
            return TurnResult(exit="adapter_error", error="session_mismatch: claude did not continue the trial's session",
                              **base)
        return TurnResult(exit="ok", session=Session(expected, turn), **base)

    def _foreign_tools(self, docs: list[dict[str, Any]]) -> list[str]:
        """Tool uses (stream or verbose output) and permission denials naming anything but the trial's MCP servers."""
        names: list[str] = []
        for doc in docs:
            message = doc.get("message") if doc.get("type") == "assistant" else None
            content = message.get("content") if isinstance(message, dict) else None
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") in ("tool_use", "server_tool_use"):
                    names.append(str(block.get("name", "")))
            denials = doc.get("permission_denials") if doc.get("type") == "result" else None
            for denial in denials if isinstance(denials, list) else []:
                if isinstance(denial, dict):
                    names.append(str(denial.get("tool_name", "")))
        prefixes = self._mcp_prefixes()
        return [name or "<unnamed>" for name in names if not name.startswith(prefixes)]
