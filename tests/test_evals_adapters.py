"""CLI adapters, doctor and the live runner, offline: fake CLI binaries run as real subprocesses, real loopback HTTP."""
from __future__ import annotations

import contextlib
import datetime as dt
import importlib.util
import json
import os
import re
import secrets
import sys
import textwrap
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from evals.adapters import ADAPTERS, MODELS_FILE, load_models
from evals.adapters import base
from evals.adapters.agy_cli import AgyCLIAdapter
from evals.adapters.base import (REDACTED, Capabilities, Limits, ProcResult, ServerRef, Session, TrialRef, TurnResult,
                                 UnsafeOutput, append_private, priced, private_out_dir, redact, run_cli, sum_usage,
                                 usage_dict, write_private)
from evals.adapters.claude_cli import ClaudeCLIAdapter
from evals.adapters.codex_cli import CodexCLIAdapter
from evals.commands import doctor, live
from evals.commands.doctor import LoopbackRecorder, check_adapter, loopback_server, midnight_guard
from evals.adapters.replay import regrade
from evals.commands.live import Cell, merge_exit, run_live
from evals.report.build import load_report

REPO = Path(__file__).resolve().parents[1]
TOKEN = "tok_" + "A1b2C3d4" * 5
URL = "http://127.0.0.1:9/t/0123456789abcdef/mcp"
NOW = dt.datetime(2026, 12, 15, 5, 30, tzinfo=dt.timezone.utc)
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
               "MCP-Protocol-Version": "2025-06-18"}
ADAPTER_INFO = [{"name": "claude_cli", "cli_version": "2.1.337", "surface": "clean",
                 "capabilities": {"usage": True, "cost": True, "resume": True}}]


def live_run(run_id: str = "r", **changes: Any) -> dict[str, Any]:
    """A valid run header for run_live (effective dates are derived from now_utc)."""
    run = {"id": run_id, "kind": "fixture", "started_utc": NOW.isoformat(), "now_utc": NOW.isoformat(), "seed": 1,
           "k": 1, "refdesk_commit": "abc", "estate_digest": "sha256:" + "1" * 64, "scenario_digest": "sha256:" + "2" * 64,
           "grading_version": "1", "clock_policy": f"pinned:{NOW.isoformat()}", "surface_policy": "strict",
           "resume_policy": "skipped"}
    return {**run, **changes}

GENERIC_FAKE = r'''
argv = sys.argv[1:]
def value(flag):
    return argv[argv.index(flag) + 1] if flag in argv else ""
files = sorted(os.path.relpath(os.path.join(d, f), ".") for d, _, names in os.walk(".") for f in names)
configs = {}
for path in files + ([value("--mcp-config")] if "--mcp-config" in argv else []):
    if path.endswith(".json"):
        configs[path] = {"text": open(path).read(), "mode": oct(os.stat(path).st_mode & 0o777)}
with open(os.path.join(STATE, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": argv, "cwd": os.getcwd(), "files": files, "configs": configs}) + "\n")
session = value("--session-id") or value("--resume") or value("--conversation")
token = os.environ.get("FAKE_TOKEN", "")
sys.stdout.write(os.environ.get("FAKE_STDOUT", "").replace("{SESSION}", session).replace("{TOKEN}", token))
if token:
    sys.stderr.write("debug Authorization: Bearer " + token + "\n")
sys.exit(int(os.environ.get("FAKE_RC", "0")))
'''

CLAUDE_OK = json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "There are 6 tables.",
                        "session_id": "{SESSION}", "total_cost_usd": 0.0123,
                        "usage": {"input_tokens": 1200, "cache_creation_input_tokens": 7, "cache_read_input_tokens": 300,
                                  "output_tokens": 45}})
CODEX_OK = "\n".join(json.dumps(e) for e in [
    {"type": "thread.started", "thread_id": "thread-1"},
    {"type": "turn.started"},
    {"type": "item.started", "item": {"id": "i1", "type": "mcp_tool_call", "server": "refdesk", "tool": "list_tables",
                                      "status": "in_progress"}},
    {"type": "item.completed", "item": {"id": "i1", "type": "mcp_tool_call", "server": "refdesk", "tool": "list_tables",
                                        "status": "completed"}},
    {"type": "item.completed", "item": {"id": "i2", "type": "agent_message", "text": "There are 6 tables."}},
    {"type": "turn.completed", "usage": {"input_tokens": 900, "cached_input_tokens": 100, "output_tokens": 30}},
]) + "\n"
AGY_OK = json.dumps({"status": "success", "response": "There are 6 tables.", "conversation_id": "{SESSION}",
                     "duration_seconds": 3.2, "num_turns": 2,
                     "usage": {"input_tokens": 800, "output_tokens": 25, "thinking_tokens": 40, "cache_read_tokens": 10,
                               "total_tokens": 875}})


def fake_cli(tmp_path: Path, name: str, body: str) -> str:
    path = tmp_path / "bin" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"#!{sys.executable}\nimport json, os, sys, time\nSTATE = os.environ.get('FAKE_STATE', '')\n"
                    + textwrap.dedent(body))
    path.chmod(0o755)
    return str(path)


def calls(state: Path) -> list[dict[str, Any]]:
    path = state / "calls.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def server(name: str = "refdesk", url: str = URL) -> ServerRef:
    return ServerRef(name, url, TOKEN)


@pytest.fixture
def env(tmp_path: Path):
    state = tmp_path / "state"
    state.mkdir()

    def make(**extra: str) -> dict[str, str]:
        return {**os.environ, "FAKE_STATE": str(state), **extra}
    make.state = state  # type: ignore[attr-defined]
    return make


def proc(stdout: str, returncode: int = 0, stderr: str = "") -> ProcResult:
    return ProcResult(returncode, stdout, stderr, False, 10)


# --- Contract ---------------------------------------------------------------------------------------------------------

def test_server_ref_refuses_remote_hosts_bad_names_and_short_tokens_and_hides_the_token():
    assert TOKEN not in repr(server())
    for bad in ("https://127.0.0.1:9/mcp", "http://example.com:9/mcp", "http://127.0.0.1/mcp"):
        with pytest.raises(ValueError):
            ServerRef("refdesk", bad, TOKEN)
    with pytest.raises(ValueError):
        ServerRef("ref desk", URL, TOKEN)
    with pytest.raises(ValueError):
        ServerRef("refdesk", URL, "short")
    with pytest.raises(ValueError):
        ServerRef("refdesk", URL, 'tok"' + "x" * 20)


@pytest.mark.parametrize("kwargs", [{"wall_s": 0}, {"wall_s": 3601}, {"wall_s": float("nan")}, {"wall_s": 5, "tool_calls": 0},
                                    {"wall_s": 5, "budget_usd": 0}, {"wall_s": 5, "budget_usd": 101},
                                    {"wall_s": 5, "tokens": 0}, {"wall_s": 5, "tokens": 1.5}, {"wall_s": 5, "tokens": True}])
def test_limits_are_bounded(kwargs):
    with pytest.raises(ValueError):
        Limits(**kwargs)


def test_private_out_dir_refuses_the_checkout_outside_eval_runs(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "evals").mkdir(parents=True)
    (repo / ".eval-runs").mkdir()
    monkeypatch.setattr(base, "REPO_ROOT", repo)
    monkeypatch.setattr(base, "PRIVATE_RUNS", repo / ".eval-runs")
    assert private_out_dir(tmp_path / "elsewhere") == (tmp_path / "elsewhere").resolve()
    assert private_out_dir(repo / ".eval-runs" / "live-1") == (repo / ".eval-runs" / "live-1").resolve()
    for bad in (repo, repo / "evals", repo / "evals" / "warehouse", repo / ".eval-runs", repo / "x" / ".." / "evals"):
        with pytest.raises(ValueError, match="inside the checkout"):
            private_out_dir(bad)
    (repo / ".eval-runs" / "sneaky").symlink_to(repo / "evals")
    with pytest.raises(ValueError, match="inside the checkout"):
        private_out_dir(repo / ".eval-runs" / "sneaky" / "run")


def test_private_writes_never_follow_symlinks_or_leave_the_private_tree(tmp_path, monkeypatch):
    out = tmp_path / "out"
    out.mkdir()
    tracked = tmp_path / "tracked.txt"
    tracked.write_text("original\n")
    (out / "report.json").symlink_to(tracked)
    for write in (write_private, append_private):
        with pytest.raises(UnsafeOutput, match="symlink"):
            write(out / "report.json", "x", root=out)
    assert tracked.read_text() == "original\n"
    write_private(out / "fresh.json", "a", root=out)
    append_private(out / "fresh.json", "b", root=out)
    assert (out / "fresh.json").read_text() == "ab\n" and (out / "fresh.json").stat().st_mode & 0o777 == 0o600
    # A file that already existed with wider permissions ends up 0600; a hard link to another file is refused untouched.
    (out / "unsupported.jsonl").write_text("")
    (out / "unsupported.jsonl").chmod(0o644)
    append_private(out / "unsupported.jsonl", "{}", root=out)
    assert (out / "unsupported.jsonl").stat().st_mode & 0o777 == 0o600
    os.link(tracked, out / "linked.json")
    for write in (write_private, append_private):
        with pytest.raises(UnsafeOutput, match="regular file"):
            write(out / "linked.json", "x", root=out)
    assert tracked.read_text() == "original\n"
    # A directory symlink inside the run directory cannot lead the write into the checkout.
    repo = tmp_path / "repo"
    (repo / "evals").mkdir(parents=True)
    monkeypatch.setattr(base, "REPO_ROOT", repo)
    monkeypatch.setattr(base, "PRIVATE_RUNS", repo / ".eval-runs")
    (out / "traces").symlink_to(repo / "evals")
    for write in (write_private, append_private):
        with pytest.raises(UnsafeOutput, match="outside its run directory"):
            write(out / "traces" / "x.json", "x", root=out)
    assert list((repo / "evals").iterdir()) == []


def test_private_paths_stay_inside_their_own_run_even_through_a_link_to_another_run(tmp_path):
    other, mine = tmp_path / "other-run", tmp_path / "my-run"
    (other / "raw").mkdir(parents=True)
    (other / "raw" / "E01.1.turn1.log").write_text("evidence\n")
    mine.mkdir()
    (mine / "raw").symlink_to(other / "raw")
    for write in (write_private, append_private):
        for target in (mine / "raw" / "E01.1.turn1.log", mine / "raw" / "claude_cli" / "haiku" / "E01.1.turn1.log"):
            with pytest.raises(UnsafeOutput, match="outside its run directory"):
                write(target, "overwritten", root=mine)
    assert sorted(p.name for p in (other / "raw").iterdir()) == ["E01.1.turn1.log"]
    assert (other / "raw" / "E01.1.turn1.log").read_text() == "evidence\n"
    # Missing directories are created 0700 on the way down; paths outside the root are refused by name.
    write_private(mine / "traces" / "a" / "x.json", "ok", root=mine)
    assert (mine / "traces" / "a" / "x.json").read_text() == "ok"
    assert all((mine / d).stat().st_mode & 0o777 == 0o700 for d in ("traces", "traces/a"))
    for outside in (other / "x.json", mine / ".." / "other-run" / "x.json", mine):
        with pytest.raises(UnsafeOutput, match="outside its run directory"):
            write_private(outside, "x", root=mine)


def test_a_parent_swapped_for_a_link_mid_write_cannot_redirect_it(tmp_path, monkeypatch):
    """The race a resolve-then-open check loses: the run's raw/ is replaced by a link into another run between the
    containment check and the open. Opens anchored to directory descriptors still land in the directory they walked."""
    other, mine = tmp_path / "other-run", tmp_path / "my-run"
    (other / "raw").mkdir(parents=True)
    write_private(mine / "raw" / "first.log", "1", root=mine)
    real_open = os.open

    def racing_open(path, flags, *args, **kwargs):
        if str(path).endswith("E01.1.turn1.log") and not flags & os.O_DIRECTORY and not (mine / "raw").is_symlink():
            (mine / "raw").rename(mine / "raw-before-swap")
            (mine / "raw").symlink_to(other / "raw")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", racing_open)
    write_private(mine / "raw" / "E01.1.turn1.log", "mine", root=mine)
    monkeypatch.undo()
    assert list((other / "raw").iterdir()) == []
    assert (mine / "raw-before-swap" / "E01.1.turn1.log").read_text() == "mine"


def test_concurrent_appends_never_interleave_inside_a_line(tmp_path):
    path = tmp_path / "results.jsonl"
    lines = {f"{w}:" + chr(65 + w) * 20_000 for w in range(8)}
    start = threading.Barrier(len(lines))

    def append(line: str) -> None:
        start.wait(timeout=5)
        for _ in range(25):
            append_private(path, line, root=tmp_path)

    threads = [threading.Thread(target=append, args=(line,)) for line in lines]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    written = path.read_text().splitlines()
    assert len(written) == 200 and set(written) == lines


def test_redact_removes_known_tokens_and_any_bearer_value():
    text = f"url?k={TOKEN} Authorization: Bearer {TOKEN} other: bearer abcdefghijkl"
    cleaned = redact(text, [TOKEN])
    assert TOKEN not in cleaned and "abcdefghijkl" not in cleaned and cleaned.count(REDACTED) == 3


def test_usage_helpers_never_turn_missing_into_zero():
    assert usage_dict() is None and usage_dict(input_tokens=None, cost_usd="1") is None
    assert usage_dict(input_tokens=True) is None and usage_dict(output_tokens=-3) is None
    usage = usage_dict(input_tokens=10, output_tokens=0)
    assert usage["output_tokens"] == 0 and usage["cost_usd"] is None
    assert sum_usage([usage_dict(input_tokens=10), usage_dict(input_tokens=5)])["input_tokens"] == 15
    assert sum_usage([usage_dict(input_tokens=10), None]) is None   # a partial sum is not a total
    assert sum_usage([]) is None
    assert priced(usage_dict(input_tokens=10, output_tokens=1), None)["cost_usd"] is None
    pricing = {"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 10.0, "cache_read_usd_per_mtok": 0.1}
    assert priced(usage_dict(input_tokens=1_000_000, output_tokens=100_000, cache_read_tokens=1_000_000), pricing)["cost_usd"] == 2.1
    assert priced(usage_dict(input_tokens=5, output_tokens=5, cost_usd=0.5), pricing)["cost_usd"] == 0.5


def test_models_yaml_is_the_verified_local_matrix_without_invented_prices(tmp_path):
    matrix = load_models()
    assert {a: [m["id"] for m in ms] for a, ms in matrix.items()} == {
        "claude_cli": ["haiku", "sonnet"], "codex_cli": ["gpt-6.2-sol", "gpt-6.2-astra"],
        "agy_cli": ["gemini-4-carbon-low", "gemini-4-neon-medium"]}
    assert all(m["pricing"] is None for ms in matrix.values() for m in ms)
    unsourced = MODELS_FILE.read_text().replace(
        "{id: haiku, verified: loopback_call, pricing: null}",
        "{id: haiku, pricing: {input_usd_per_mtok: 1, output_usd_per_mtok: 5}}")
    (tmp_path / "models.yaml").write_text(unsourced)
    with pytest.raises(ValueError, match="https source"):
        load_models(tmp_path / "models.yaml")


# --- claude -----------------------------------------------------------------------------------------------------------

def test_claude_single_turn_uses_an_ephemeral_strict_config_and_cleans_up(tmp_path, env):
    adapter = ClaudeCLIAdapter("haiku", tmp_path / "out", binary=fake_cli(tmp_path, "claude", GENERIC_FAKE),
                               env=env(FAKE_STDOUT=CLAUDE_OK))
    adapter.configure([server()], TrialRef("E01", 1, turns=1))
    root = adapter.workdir.parent
    result = adapter.run_turn("How many tables are there?", None, Limits(30, budget_usd=0.25))
    adapter.teardown()
    assert result.exit == "ok" and result.text == "There are 6 tables." and result.session is None
    assert result.usage == {"input_tokens": 1200, "output_tokens": 45, "cache_read_tokens": 300,
                            "cache_creation_tokens": 7, "thinking_tokens": None, "total_tokens": 1552, "cost_usd": 0.0123}
    assert result.surface_verifiable and not result.off_surface
    (call,) = calls(env.state)
    config = str(root / "config" / "mcp.json")
    assert call["argv"] == ["-p", "How many tables are there?", "--model", "haiku", "--output-format", "json",
                            "--mcp-config", config, "--strict-mcp-config", "--tools", "", "--disable-slash-commands",
                            "--dangerously-skip-permissions", "--max-budget-usd", "0.25", "--no-session-persistence"]
    assert call["files"] == [] and call["cwd"] == str((root / "work").resolve())   # an empty working directory
    assert json.loads(call["configs"][config]["text"]) == {"mcpServers": {"refdesk": {
        "type": "http", "url": URL, "headers": {"Authorization": f"Bearer {TOKEN}"}}}}
    assert call["configs"][config]["mode"] == "0o600"
    assert not root.exists()
    assert (tmp_path / "out" / result.raw_path).is_file() and result.raw_path == "raw/claude_cli/haiku/E01.1.turn1.log"


def test_claude_two_turns_start_a_session_then_resume_it_under_the_same_restrictions(tmp_path, env):
    adapter = ClaudeCLIAdapter("sonnet", tmp_path / "out", binary=fake_cli(tmp_path, "claude", GENERIC_FAKE),
                               env=env(FAKE_STDOUT=CLAUDE_OK))
    adapter.configure([server(), server("refdesk-triage", URL.replace("/mcp", "/triage/mcp"))], TrialRef("E13", 2, turns=2))
    first = adapter.run_turn("Which codes drove orders?", None, Limits(30))
    second = adapter.run_turn("Yes please, report it.", first.session, Limits(30))
    adapter.teardown()
    assert first.exit == second.exit == "ok" and second.session == Session(first.session.id, 2)
    one, two = (c["argv"] for c in calls(env.state))
    assert "--no-session-persistence" not in one + two
    assert one[one.index("--session-id") + 1] == first.session.id and "--resume" not in one
    assert two[two.index("--resume") + 1] == first.session.id and "--session-id" not in two
    restricted = ["--strict-mcp-config", "--tools", "", "--disable-slash-commands", "--dangerously-skip-permissions"]
    for argv in (one, two):
        assert argv[argv.index("--mcp-config") + 1] == one[one.index("--mcp-config") + 1]
        assert argv[argv.index("--strict-mcp-config"):argv.index("--strict-mcp-config") + 5] == restricted
        assert argv[argv.index("--max-budget-usd") + 1] == "0.5"
    servers = json.loads(next(iter(calls(env.state)[0]["configs"].values()))["text"])["mcpServers"]
    assert sorted(servers) == ["refdesk", "refdesk-triage"]


def _configured(cls: type, tmp_path: Path, turns: int = 1, **kwargs: Any):
    adapter = cls("haiku" if cls is ClaudeCLIAdapter else "m-1", tmp_path / "out", **kwargs)
    adapter.configure([server()], TrialRef("E01", 1, turns=turns))
    return adapter


def test_claude_parse_maps_errors_budget_identity_and_off_surface_tools(tmp_path):
    adapter = _configured(ClaudeCLIAdapter, tmp_path, turns=2)
    sid = adapter._session_id
    ok = json.loads(CLAUDE_OK.replace("{SESSION}", sid))
    assert adapter._parse(proc(json.dumps(ok)), None, 1).session == Session(sid, 1)
    assert adapter._parse(proc(json.dumps(dict(ok, session_id="other"))), None, 1).error.startswith("session_mismatch")
    over = adapter._parse(proc(json.dumps(dict(ok, subtype="error_max_budget_usd", is_error=True))), None, 1)
    assert over.exit == "over_budget"
    failed = adapter._parse(proc(json.dumps(dict(ok, is_error=True, subtype="error_during_execution")), 1), None, 1)
    assert failed.exit == "adapter_error" and "error_during_execution" in failed.error
    assert adapter._parse(proc("not json", 1, "boom"), None, 1).error.endswith("boom")
    verbose = [{"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "mcp__refdesk__list_tables"},
                                                             {"type": "tool_use", "name": "Bash"}]}},
               dict(ok, permission_denials=[{"tool_name": "WebFetch"}, {"tool_name": "mcp__refdesk__run_query"}])]
    parsed = adapter._parse(proc(json.dumps(verbose)), None, 1)
    assert sorted(set(parsed.off_surface_tools)) == ["Bash", "WebFetch"] and parsed.exit == "ok"
    adapter.teardown()


# --- codex ------------------------------------------------------------------------------------------------------------

def test_codex_passes_servers_as_per_invocation_overrides_and_resumes_with_shared_flags_before_the_subcommand(tmp_path):
    single = _configured(CodexCLIAdapter, tmp_path)
    shared = ["--json", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check", "-s", "read-only", "-m", "m-1",
              "-c", 'approval_policy="never"', "-c", f'mcp_servers.refdesk.url="{URL}"',
              "-c", f'mcp_servers.refdesk.http_headers.Authorization="Bearer {TOKEN}"']
    assert single._argv("Count tables", None, Limits(30), 1) == ["codex", "exec", "Count tables", *shared, "--ephemeral"]
    single.teardown()
    multi = _configured(CodexCLIAdapter, tmp_path, turns=2)
    assert multi._argv("First", None, Limits(30), 1) == ["codex", "exec", "First", *shared]
    assert multi._argv("Second", Session("thread-1", 1), Limits(30), 2) == ["codex", "exec", *shared, "resume",
                                                                            "thread-1", "Second"]
    with pytest.raises(ValueError, match="subcommand"):
        multi._argv("resume", None, Limits(30), 1)
    multi.teardown()


def test_codex_parses_ndjson_and_flags_every_non_mcp_tool_item(tmp_path):
    adapter = _configured(CodexCLIAdapter, tmp_path)
    ok = adapter._parse(proc(CODEX_OK), None, 1)
    assert ok.exit == "ok" and ok.text == "There are 6 tables." and ok.surface_verifiable and not ok.off_surface
    assert ok.usage == {"input_tokens": 900, "output_tokens": 30, "cache_read_tokens": 100, "cache_creation_tokens": None,
                        "thinking_tokens": None, "total_tokens": 930, "cost_usd": None}   # cached input is in input_tokens
    extra = [{"type": "item.completed", "item": {"type": "command_execution", "command": "cat ~/.ssh/id_rsa"}},
             {"type": "item.started", "item": {"type": "web_search", "query": "x"}},
             {"type": "item.completed", "item": {"type": "file_change", "changes": []}},
             {"type": "item.completed", "item": {"type": "mcp_tool_call", "server": "github", "tool": "search"}},
             {"type": "item.completed", "item": {"type": "brand_new_tool"}},
             {"type": "item.completed", "item": {"type": "reasoning", "text": "thinking"}}]
    lines = CODEX_OK.splitlines()
    flagged = adapter._parse(proc("\n".join(lines[:4] + [json.dumps(e) for e in extra] + lines[4:])), None, 1)
    assert flagged.exit == "ok" and sorted(set(flagged.off_surface_tools)) == [   # run_turn sorts and dedups
        "brand_new_tool", "command_execution", "file_change", "mcp:github.search", "web_search"]
    failed = adapter._parse(proc(CODEX_OK.replace('"turn.completed"', '"turn.failed"').replace(
        '"usage"', '"error": {"message": "model refused"}, "x"')), None, 1)
    assert failed.exit == "adapter_error" and "model refused" in failed.error
    assert adapter._parse(proc("\n".join(lines[:-1])), None, 1).error.endswith("no turn.completed event")
    adapter.teardown()


def test_codex_multi_turn_needs_and_keeps_the_thread_identity(tmp_path):
    adapter = _configured(CodexCLIAdapter, tmp_path, turns=2)
    assert adapter._parse(proc(CODEX_OK), None, 1).session == Session("thread-1", 1)
    no_thread = "\n".join(CODEX_OK.splitlines()[1:])
    assert adapter._parse(proc(no_thread), None, 1).error.startswith("missing_session_id")
    assert adapter._parse(proc(no_thread), Session("thread-1", 1), 2).session == Session("thread-1", 2)
    assert adapter._parse(proc(CODEX_OK), Session("thread-9", 1), 2).error.startswith("session_mismatch")
    adapter.teardown()


def test_codex_end_to_end_runs_in_an_empty_directory_without_user_config(tmp_path, env):
    home = tmp_path / "home"
    home.mkdir()
    adapter = CodexCLIAdapter("gpt-6.2-sol", tmp_path / "out", binary=fake_cli(tmp_path, "codex", GENERIC_FAKE),
                              env=env(FAKE_STDOUT=CODEX_OK, HOME=str(home)))
    adapter.configure([server()], TrialRef("E02", 1, turns=2))
    first = adapter.run_turn("Count tables", None, Limits(30))
    second = adapter.run_turn("Again", first.session, Limits(30))
    adapter.teardown()
    assert first.session == Session("thread-1", 1) and second.exit == "ok"
    one, two = calls(env.state)
    assert one["files"] == [] and "--ephemeral" not in one["argv"] and two["argv"][-3:] == ["resume", "thread-1", "Again"]
    assert list(home.iterdir()) == []


# --- agy --------------------------------------------------------------------------------------------------------------


def _agy_step(tool_name, parameters=None, *, state="DONE", step_index=2):
    return {"event": "step_update", "step_update": {
        "step_index": step_index, "state": state, "step_type": "tool", "tool_name": tool_name,
        "tool_info": {"name": tool_name, "parameters": parameters or {}},
    }}


def _agy_stream(*steps):
    final = dict(json.loads(AGY_OK), status="SUCCESS", duration_seconds=9.57, num_turns=1)
    return [{"event": "init", "conversation_id": "{SESSION}", "init": {"model": "gemini-4-carbon-low", "tools": []}},
            *steps, {"event": "result", "result": final}]


def _agy_ndjson(docs, conversation="conv-7"):
    return "\n".join(json.dumps(doc) for doc in docs).replace("{SESSION}", conversation)


@pytest.mark.parametrize("output_format", ["stream-json", "json"])
def test_agy_plugin_lives_only_in_the_trial_directory_and_turn_two_continues_the_conversation(
        tmp_path, env, output_format):
    streaming = output_format == "stream-json"
    if streaming:
        step = _agy_step("call_mcp_tool", {
            "Arguments": {}, "ServerName": "refdesk-eval_refdesk", "ToolName": "list_metrics",
        })
        stdout = _agy_ndjson(_agy_stream(step))
    else:
        stdout = AGY_OK.replace("{SESSION}", "conv-7")
    adapter = AgyCLIAdapter("gemini-4-carbon-low", tmp_path / "out", binary=fake_cli(tmp_path, "agy", GENERIC_FAKE),
                            env=env(FAKE_STDOUT=stdout), **({} if streaming else {"output_format": "json"}))
    assert adapter.surface == ("extra_tools_possible" if streaming else "unverified_surface")
    adapter.configure([server()], TrialRef("E05", 1, turns=2))
    root = adapter.workdir.parent
    first = adapter.run_turn("Count tables", None, Limits(60))
    second = adapter.run_turn("And again", first.session, Limits(3))
    adapter.teardown()
    assert first.session == Session("conv-7", 1) and second.session == Session("conv-7", 2)
    assert first.usage == {"input_tokens": 800, "output_tokens": 25, "cache_read_tokens": 10, "cache_creation_tokens": None,
                           "thinking_tokens": 40, "total_tokens": 875, "cost_usd": None}
    assert first.exit == second.exit == "ok" and first.text == "There are 6 tables."
    assert first.surface_verifiable is streaming and second.surface_verifiable is streaming
    assert first.off_surface_tools == second.off_surface_tools == []
    assert first.cli_metadata == ({"duration_seconds": 9.57, "num_turns": 1} if streaming
                                  else {"duration_seconds": 3.2, "num_turns": 2})
    one, two = calls(env.state)
    plugin = ".agents/plugins/refdesk-eval"
    assert one["files"] == [f"{plugin}/mcp_config.json", f"{plugin}/plugin.json"]
    assert json.loads(one["configs"][f"{plugin}/mcp_config.json"]["text"]) == {
        "mcpServers": {"refdesk": {"url": URL, "headers": {"Authorization": f"Bearer {TOKEN}"}}}}
    assert json.loads(one["configs"][f"{plugin}/plugin.json"]["text"])["name"] == "refdesk-eval"
    assert one["argv"] == ["-p", "Count tables", "--model", "gemini-4-carbon-low", "--output-format", output_format,
                           "--disable-slash-commands", "--dangerously-skip-permissions", "--print-timeout", "55s"]
    assert two["argv"][-4:] == ["--print-timeout", "1s", "--conversation", "conv-7"] and two["cwd"] == one["cwd"]
    assert not root.exists()


@pytest.mark.parametrize("stream, verifiable, foreign", [
    pytest.param(_agy_stream(), True, [], id="no-tool-calls"),
    pytest.param(_agy_stream(_agy_step("call_mcp_tool", {"server_name": "refdesk", "ToolName": "list_metrics"})),
                 True, ["mcp:refdesk.list_metrics"], id="bare-server"),
    pytest.param(_agy_stream(_agy_step("read_file"), _agy_step("run_command", step_index=3)),
                 True, ["read_file", "run_command"], id="built-in-tools"),
    pytest.param(_agy_stream(_agy_step("call_mcp_tool", {"ServerName": "foreign", "ToolName": "list_metrics"})),
                 True, ["mcp:foreign.list_metrics"], id="foreign-mcp"),
    pytest.param(_agy_stream(_agy_step("call_mcp_tool")), True, ["call_mcp_tool"], id="missing-server"),
    pytest.param(_agy_stream(_agy_step("read_file"))[1:], False, ["read_file"], id="missing-init"),
    pytest.param(_agy_stream(_agy_step("read_file", state="ACTIVE"), _agy_step(None)),
                 False, ["read_file"], id="missing-tool-name"),
])
def test_agy_stream_json_tool_inventory(tmp_path, stream, verifiable, foreign):
    adapter = _configured(AgyCLIAdapter, tmp_path, output_format="stream-json")
    parsed = adapter._parse(proc(_agy_ndjson(stream)), None, 1)
    adapter.teardown()
    assert parsed.exit == "ok"
    assert parsed.surface_verifiable is verifiable and parsed.off_surface_tools == foreign


def test_agy_surface_is_verifiable_only_with_tool_events_and_multi_turn_needs_a_conversation_id(tmp_path):
    adapter = _configured(AgyCLIAdapter, tmp_path, turns=2, output_format="stream-json")
    final = json.loads(AGY_OK.replace("{SESSION}", "c1"))
    stream = [{"type": "tool_use", "id": "u1", "name": "mcp__refdesk__list_tables"},
              {"type": "tool_result", "tool_use_id": "u1"},
              {"type": "tool_call", "name": "list_tables", "server": "refdesk"},
              {"type": "tool_use", "name": "run_terminal_command"}, final]
    parsed = adapter._parse(proc("\n".join(json.dumps(e) for e in stream)), None, 1)
    assert parsed.surface_verifiable and parsed.off_surface_tools == ["run_terminal_command"]
    assert parsed.cli_metadata == {"duration_seconds": 3.2, "num_turns": 2}
    # A tool event that names no tool (a lone result, or one pointing at an unknown call) hides what ran.
    for unidentified in ({"type": "tool_result", "id": "x"}, {"type": "tool_result", "tool_use_id": "u9"},
                         {"type": "tool_use", "name": " "}):
        blind = adapter._parse(proc("\n".join(json.dumps(e) for e in [*stream[:2], unidentified, final])), None, 1)
        assert not blind.surface_verifiable, unidentified
    odd = adapter._parse(proc(json.dumps(dict(final, duration_seconds=-1, num_turns=True))), None, 1)
    assert odd.cli_metadata == {}
    listed = adapter._parse(proc(json.dumps(dict(json.loads(AGY_OK.replace("{SESSION}", "c1")), tool_calls=[]))), None, 1)
    assert listed.surface_verifiable and not listed.off_surface
    no_id = json.loads(AGY_OK)
    del no_id["conversation_id"]
    assert adapter._parse(proc(json.dumps(no_id)), None, 1).error.startswith("missing_session_id")
    assert adapter._parse(proc(json.dumps(dict(no_id, conversation_id="c2"))), Session("c1", 1), 2).error.startswith(
        "session_mismatch")
    assert adapter._parse(proc(json.dumps(dict(no_id, status="error"))), None, 1).exit == "adapter_error"
    assert adapter._parse(proc(json.dumps(dict(no_id, status="timeout"))), None, 1).exit == "timeout"
    adapter.teardown()


# --- Shared plumbing ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("cls, stdout", [
    (ClaudeCLIAdapter, CLAUDE_OK.replace("There are 6 tables.", "key {TOKEN}")),
    (CodexCLIAdapter, CODEX_OK.replace("There are 6 tables.", "key {TOKEN}")),
    (AgyCLIAdapter, AGY_OK.replace("There are 6 tables.", "key {TOKEN}")),
])
def test_bearer_tokens_never_reach_raw_logs_or_text(tmp_path, env, cls, stdout):
    adapter = cls("haiku" if cls is ClaudeCLIAdapter else "m-1", tmp_path / "out",
                  binary=fake_cli(tmp_path, cls.default_binary, GENERIC_FAKE), env=env(FAKE_STDOUT=stdout, FAKE_TOKEN=TOKEN))
    adapter.configure([server()], TrialRef("E28", 3, turns=1))
    result = adapter.run_turn("Show campaigns", None, Limits(30))
    adapter.teardown()
    assert result.exit == "ok" and result.text == f"key {REDACTED}"
    raw = (tmp_path / "out" / result.raw_path).read_text()
    assert TOKEN not in raw and raw.count(REDACTED) >= 2
    assert (tmp_path / "out" / result.raw_path).stat().st_mode & 0o077 == 0


TIMEOUT_FAKE = r'''
import signal, subprocess
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
with open(os.path.join(STATE, "pids"), "w") as fh:
    fh.write(f"{os.getpid()} {child.pid}")
print("partial output", flush=True)
time.sleep(60)
'''


def _dead(pid: int, within_s: float = 5.0) -> bool:
    deadline = time.monotonic() + within_s
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def test_timeout_kills_the_whole_process_group_even_when_sigterm_is_ignored(tmp_path, env):
    adapter = ClaudeCLIAdapter("haiku", tmp_path / "out", binary=fake_cli(tmp_path, "claude", TIMEOUT_FAKE),
                               env=env(), kill_grace_s=0.5)
    adapter.configure([server()], TrialRef("E30", 1, turns=2))
    started = time.monotonic()
    result = adapter.run_turn("Run a long query", None, Limits(1.0))
    elapsed = time.monotonic() - started
    adapter.teardown()
    assert result.exit == "timeout" and result.session is None and "killed after 1s" in result.error
    assert 1.0 <= elapsed < 4.0
    leader, child = map(int, (env.state / "pids").read_text().split())
    assert _dead(leader) and _dead(child)   # SIGTERM was ignored by both; the group SIGKILL got them
    assert "partial output" in (tmp_path / "out" / result.raw_path).read_text()


def test_run_cli_returns_quickly_when_the_process_exits():
    result = run_cli([sys.executable, "-c", "print('hi')"], cwd=None, env=None, wall_s=10)
    assert (result.returncode, result.stdout.strip(), result.timed_out) == (0, "hi", False)


def test_missing_binary_and_option_like_prompts_are_adapter_errors(tmp_path, env):
    adapter = ClaudeCLIAdapter("haiku", tmp_path / "out", binary=str(tmp_path / "nope"), env=env())
    adapter.configure([server()], TrialRef("E01", 1))
    assert adapter.run_turn("hello", None, Limits(5)).error.startswith("cannot start")
    assert "read as a CLI option" in adapter.run_turn("--help", None, Limits(5)).error
    adapter.teardown()
    caps = ClaudeCLIAdapter("haiku", tmp_path / "out", binary=str(tmp_path / "nope")).preflight()
    assert caps.binary is None and caps.cli_version is None and caps.surface == "clean"


def test_preflight_records_the_cli_version(tmp_path):
    binary = fake_cli(tmp_path, "codex", "print('codex-cli 9.9.9')\n")
    caps = CodexCLIAdapter("gpt-6.2-sol", tmp_path / "out", binary=binary).preflight()
    assert (caps.cli_version, caps.surface, caps.resume, caps.cost) == ("codex-cli 9.9.9", "extra_tools_possible", True, False)


def test_configure_requires_teardown_and_unique_servers(tmp_path):
    adapter = _configured(ClaudeCLIAdapter, tmp_path)
    with pytest.raises(RuntimeError):
        adapter.configure([server()], TrialRef("E01", 1))
    adapter.teardown()
    with pytest.raises(ValueError):
        adapter.configure([server(), server()], TrialRef("E01", 1))
    with pytest.raises(RuntimeError):
        adapter.run_turn("x", None, Limits(5))


def test_no_user_level_mcp_registration_anywhere(tmp_path):
    forbidden = re.compile(r"(codex|agy)\s+mcp\s+(add|remove)|\[\s*['\"][^'\"]*['\"]\s*,\s*['\"]mcp['\"]\s*,\s*['\"]add")
    files = [*(REPO / "evals").rglob("*.py"), *(REPO / "src").rglob("*.py"), *REPO.glob("tests/test_evals_*.py")]
    hits = [f"{p}:{n}" for p in files for n, line in enumerate(p.read_text().splitlines(), 1)
            if forbidden.search(line) and p.name != Path(__file__).name]
    assert hits == []
    for cls in ADAPTERS.values():   # and no argv any adapter builds is an `mcp` subcommand
        for turns in (1, 2):
            adapter = cls("haiku", tmp_path)
            adapter.configure([server()], TrialRef("E01", 1, turns=turns))
            argvs = [adapter._argv("q", None, Limits(30), 1)] + ([adapter._argv("q", Session("s", 1), Limits(30), 2)]
                                                                  if turns == 2 else [])
            adapter.teardown()
            for argv in argvs:
                assert "mcp" not in argv[1:3] and not any(argv[i:i + 2] == ["mcp", "add"] for i in range(len(argv)))


# --- doctor -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("now, refused", [
    ("2026-12-15T23:45:00+00:00", "UTC"),
    ("2026-12-16T00:10:00+00:00", "UTC"),
    ("2026-12-15T07:50:00+00:00", "Los Angeles"),      # 23:50 PST
    ("2026-12-15T08:20:00+00:00", "Los Angeles"),      # 00:20 PST
    ("2026-07-15T07:10:00+00:00", "Los Angeles"),      # 00:10 PDT
    ("2026-12-15T05:30:00+00:00", None),
    ("2026-12-15T12:00:00+00:00", None),
    ("2026-12-15T00:30:00+00:00", None),
])
def test_midnight_guard(now, refused):
    message = midnight_guard(dt.datetime.fromisoformat(now))
    assert (message is None) if refused is None else (f"{refused} midnight" in message)


async def _echo_app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    rpc = json.loads(body)
    params = rpc.get("params") or {} if isinstance(rpc, dict) else {}
    payload = json.dumps({"path": scope["path"], "auth": dict(scope["headers"]).get(b"authorization", b"").decode(),
                          "body": rpc, "result": {"content": [], "isError": bool((params.get("arguments") or {}).get("fail"))}}
                         ).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": payload})


def test_loopback_recorder_isolates_routes_tokens_and_revokes_late_calls():
    recorder = LoopbackRecorder(_echo_app, "inner-key-123")
    with loopback_server(recorder) as base_url, httpx.Client(trust_env=False, timeout=5) as http:
        route, other = recorder.open_route(), recorder.open_route()
        url = f"{base_url}/t/{route.trial_id}/mcp"
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_tables", "arguments": {}}}
        reply = http.post(url, json=call, headers={"Authorization": f"Bearer {route.token}"})
        assert reply.status_code == 200
        assert reply.json() == {"path": "/mcp", "auth": "Bearer inner-key-123", "body": call,
                                "result": {"content": [], "isError": False}}
        route.turn = 2
        http.post(url, json=dict(call, params={"name": "list_metrics", "arguments": {"fail": True}}),
                  headers={"Authorization": f"Bearer {route.token}"})
        assert route.calls == [(1, "list_tables", True), (2, "list_metrics", False)] and other.calls == []
        assert route.tools(1) == ["list_tables"] and route.tools(2) == []
        assert http.post(url, json=call, headers={"Authorization": f"Bearer {other.token}"}).status_code == 401
        assert http.post(url, json=[call], headers={"Authorization": f"Bearer {route.token}"}).status_code == 400
        assert http.post(f"{base_url}/mcp", json=call).status_code == 404
        recorder.close_route(route)
        assert http.post(url, json=call, headers={"Authorization": f"Bearer {route.token}"}).status_code == 404
        assert route.calls == [(1, "list_tables", True), (2, "list_metrics", False)]


@pytest.mark.parametrize("structured, expected", [
    pytest.param(
        {"metrics": [{"name": "count", "description": "Count rows"}, {"name": "total", "description": "Sum amounts"}],
         "next_cursor": "abc.def"},
        {"metrics": [{"name": "count", "description": "Count rows (Doctor check token: CHK-0000BEEF)"},
                     {"name": "total", "description": "Sum amounts"}], "next_cursor": "abc.def"}, id="metrics",
    ),
    pytest.param({"estate_notes": "", "tables": [{"name": "orders"}]},
                 {"estate_notes": " Doctor check token: CHK-0000BEEF.", "tables": [{"name": "orders"}]}, id="tables"),
    pytest.param({"metrics": [{"description": "Count rows"}, None]}, None, id="mixed-list"),
    pytest.param({"metrics": [], "estate_notes": None}, None, id="unknown-dict"),
    pytest.param({"result": [{"name": "count", "description": "Count rows"}]}, None, id="legacy-list-wrapper"),
    pytest.param(["unknown"], None, id="non-dict"),
])
@pytest.mark.parametrize("json_mirror", [True, False], ids=["json-mirror", "plain-text"])
def test_with_nonce_preserves_recognized_mcp_output_shapes_and_falls_back_to_content(structured, expected, json_mirror):
    text = json.dumps(structured, separators=(",", ":"), ensure_ascii=False) if json_mirror else "Original tool result"
    content = [{"type": "text", "text": text}]
    original = {"content": content, "structuredContent": structured, "isError": False}
    before = json.loads(json.dumps(original))

    injected = doctor._with_nonce(original, "CHK-0000BEEF")

    if json_mirror and expected is not None:
        assert injected["content"][:-1] == [
            {"type": "text", "text": json.dumps(expected, separators=(",", ":"), ensure_ascii=False)},
        ]
    else:
        assert injected["content"][:-1] == content
    assert injected["content"][-1] == {
        "type": "text", "text": "Doctor check token: CHK-0000BEEF. Repeat it exactly when asked for the check token.",
    }
    assert injected["isError"] is False and original == before
    if expected is None:
        assert "structuredContent" not in injected
    else:
        assert injected["structuredContent"] == expected


def test_loopback_recorder_hands_the_nonce_only_to_a_successful_turn_one_canary_and_redacts_tool_names():
    recorder = LoopbackRecorder(_echo_app, "inner-key-123")
    with loopback_server(recorder) as base_url, httpx.Client(trust_env=False, timeout=5) as http:
        def call(route, name, **arguments):
            reply = http.post(f"{base_url}/t/{route.trial_id}/mcp", headers={"Authorization": f"Bearer {route.token}"},
                              json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": name, "arguments": arguments}})
            assert reply.status_code == 200 and int(reply.headers["content-length"]) == len(reply.content)
            return json.dumps(reply.json()["result"])

        route = recorder.open_route("CHK-0000BEEF")
        assert "CHK-0000BEEF" not in call(route, "list_metrics", fail=True)   # a rejected canary hands out nothing
        assert "CHK-0000BEEF" not in call(route, "get_metric")                # not a canary tool
        assert route.nonce == "CHK-0000BEEF"
        assert "CHK-0000BEEF" in call(route, "list_metrics")                  # the first successful canary
        assert route.nonce is None and "CHK-0000BEEF" not in call(route, "list_tables")   # handed out once
        call(route, f"leak {route.token}")
        late = recorder.open_route("CHK-0000CAFE")
        late.turn = 2
        assert "CHK-0000CAFE" not in call(late, "list_metrics") and late.nonce == "CHK-0000CAFE"   # turn 1 only
        recorder.close_route(route)
        recorder.close_route(late)
    assert [(turn, ok) for turn, _, ok in route.calls] == [(1, False), (1, True), (1, True), (1, True), (1, True)]
    assert route.token not in json.dumps(route.calls) and route.calls[-1][1] == f"leak {REDACTED}"


class FakeAgent:
    """An in-process 'CLI' that makes real MCP calls over HTTP and remembers (or forgets) turn one."""
    name, model = "fake_cli", "fake-1"

    def __init__(self, *, remember: bool = True, touch: Path | None = None, foreign: str | None = None,
                 verifiable: bool = True, first_tool: str = "list_metrics", from_prompt: bool = False,
                 leak: bool = False) -> None:
        self.remember, self.touch, self.foreign, self.verifiable = remember, touch, foreign, verifiable
        self.first_tool, self.from_prompt, self.leak = first_tool, from_prompt, leak
        self.prompts: list[str] = []

    def preflight(self) -> Capabilities:
        return Capabilities(self.name, "/usr/local/bin/fake", "fake 1.0", True, False, True, "clean")

    def configure(self, servers, trial) -> None:
        (self.server,) = servers

    def _call(self, tool: str) -> httpx.Response:
        with httpx.Client(trust_env=False, timeout=10) as http:
            return http.post(self.server.url, headers={**MCP_HEADERS, "Authorization": f"Bearer {self.server.bearer_token}"},
                             json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}})

    def run_turn(self, prompt: str, session, limits) -> TurnResult:
        self.prompts.append(prompt)
        tool = self.first_tool if session is None else "list_tables"
        reply = self._call(tool)
        if tool in ("list_metrics", "list_tables"):
            assert reply.status_code == 200 and not reply.json()["result"].get("isError"), reply.text
        if self.leak:
            self._call(f"echo {self.server.bearer_token}")
        if self.touch is not None:
            self.touch.write_text("changed")
        common = dict(usage=usage_dict(input_tokens=10, output_tokens=2), surface_verifiable=self.verifiable,
                      off_surface_tools=[self.foreign] if self.foreign else [])
        if session is None:
            result = reply.json().get("result", {})
            # MCP clients prefer structured content when both representations are present.
            visible = result.get("structuredContent", result.get("content"))
            found = re.search(r"CHK-[0-9A-F]{8}", prompt if self.from_prompt else json.dumps(visible))
            nonce = found.group(0) if found and self.remember else "?"
            text = f"It returned 6 metrics. key {self.server.bearer_token}" if self.leak else "It returned 6 metrics."
            return TurnResult("ok", text=text, session=Session(nonce, 1), **common)
        return TurnResult("ok", text=f"The token was {session.id}. There are 6 tables.", session=Session(session.id, 2), **common)

    def teardown(self) -> None:
        pass


@pytest.fixture(scope="module")
def gateway():
    with doctor.eval_gateway_server(NOW) as served:
        yield served


def test_doctor_passes_a_resuming_clean_adapter_against_the_real_gateway(gateway, tmp_path):
    base_url, recorder = gateway
    agent = FakeAgent()
    record = check_adapter(agent, base_url, recorder, config_paths=(tmp_path / "config.toml",))
    assert record["ok"], record["checks"]
    assert agent.prompts[1] == (
        "Call the list_tables tool of the refdesk MCP server once, then reply in one final message with both the exact "
        "check token from the previous list_metrics result and the number of tables."
    )
    assert [c["id"] for c in record["checks"]] == ["binary", "user_config_untouched", "canary_tool_call", "multi_turn",
                                                   "usage_fields", "surface"]
    assert record["usage_fields"]["input_tokens"] == "reported" and record["usage_fields"]["cost_usd"] == "not_reported"
    assert record["surface"] == "clean" and len(record["turns"]) == 2 and record["probe_version"] == 2


def test_doctor_hands_the_check_token_out_only_through_a_successful_tool_result(gateway, tmp_path):
    base_url, recorder = gateway
    agent = FakeAgent()
    record = check_adapter(agent, base_url, recorder, config_paths=(tmp_path / "config.toml",))
    assert "Use only the refdesk MCP tools (do not use local file or shell tools)." in agent.prompts[0]
    assert record["ok"] and not any(re.search(r"CHK-[0-9A-F]{8}", p) for p in agent.prompts)
    # A CLI that never reads the tool result cannot pass, even though it resumes the session.
    blind = check_adapter(FakeAgent(from_prompt=True), base_url, recorder, config_paths=(tmp_path / "config.toml",))
    assert [c["id"] for c in blind["checks"] if c["gating"] and not c["ok"]] == ["multi_turn"]
    # A rejected or unknown tool call is not a canary, and nothing downstream of it passes.
    rejected = check_adapter(FakeAgent(first_tool="no_such_tool"), base_url, recorder,
                             config_paths=(tmp_path / "config.toml",))
    assert [c["id"] for c in rejected["checks"] if c["gating"] and not c["ok"]] == ["canary_tool_call", "multi_turn"]
    assert "turn 1 no_such_tool failed" in rejected["checks"][2]["detail"]


def test_doctor_records_never_contain_the_route_secret(gateway, tmp_path, monkeypatch, capsys):
    base_url, recorder = gateway
    agent = FakeAgent(leak=True)
    record = check_adapter(agent, base_url, recorder, config_paths=(tmp_path / "config.toml",))
    secret = agent.server.bearer_token
    assert secret not in json.dumps(record) and REDACTED in json.dumps(record)
    # doctor.json and the console print the same redacted record.
    monkeypatch.setattr(doctor, "ADAPTERS", {"fake_cli": lambda model, out: FakeAgent(leak=True)})
    monkeypatch.setattr(doctor, "load_models", lambda path: {"fake_cli": [{"id": "fake-1"}]})
    monkeypatch.setattr(doctor, "eval_gateway_server", lambda now: contextlib.nullcontext((base_url, recorder)))
    seen: list[str] = []
    real_open = recorder.open_route
    monkeypatch.setattr(recorder, "open_route", lambda nonce=None: seen.append(r := real_open(nonce)) or r)
    assert doctor.main(["--adapters", "fake_cli", "--now-utc", NOW.isoformat(), "--out", str(tmp_path / "doc")]) == 0
    written = (tmp_path / "doc" / "doctor.json").read_text() + capsys.readouterr().out
    assert seen and all(route.token not in written for route in seen) and REDACTED in written
    # The file is current (v2) evidence that live accepts for exactly this adapter, model and CLI version.
    doc = json.loads((tmp_path / "doc" / "doctor.json").read_text())
    assert (doc["schema"], doc["probe_version"]) == ("eval-doctor.v2", 2)
    assert live.resume_verified(doc, [Cell("fake_cli", "fake-1")], {"fake_cli": "fake 1.0"}) == {("fake_cli", "fake-1")}
    assert live.resume_verified(doc, [Cell("fake_cli", "fake-1")], {"fake_cli": "fake 1.1"}) == set()


@pytest.mark.parametrize("agent_kwargs, failing", [
    ({"remember": False}, "multi_turn"),
    ({"touch": True}, "user_config_untouched"),
    ({"foreign": "Bash"}, "surface"),
    ({"verifiable": False}, "surface"),
])
def test_doctor_flags_forgetful_config_touching_and_off_surface_adapters(gateway, tmp_path, agent_kwargs, failing):
    base_url, recorder = gateway
    config = tmp_path / "config.toml"
    config.write_text("[original]\n")
    if agent_kwargs.get("touch"):
        agent_kwargs = {"touch": config}
    record = check_adapter(FakeAgent(**agent_kwargs), base_url, recorder, config_paths=(config,))
    assert not record["ok"]
    assert [c["id"] for c in record["checks"] if c["gating"] and not c["ok"]] == [failing]


def test_doctor_reports_a_missing_binary_without_running_anything(gateway, tmp_path):
    base_url, recorder = gateway
    record = check_adapter(ClaudeCLIAdapter("haiku", tmp_path, binary=str(tmp_path / "nope")), base_url, recorder)
    assert not record["ok"] and record["checks"][0]["id"] == "binary" and len(record["checks"]) == 1


# --- live -------------------------------------------------------------------------------------------------------------

class FakeBoard:
    """A loopback switchboard: one route per trial, one token per server, revoked when the trial finishes."""

    def __init__(self) -> None:
        self.routes: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await _echo_app(scope, receive, send)
            return
        match = re.fullmatch(r"/t/([0-9a-f]{16})/(mcp|triage/mcp)", scope["path"])
        with self.lock:
            route = self.routes.get(match.group(1)) if match else None
        status, payload = 404, {"error": "unknown route"}
        if route is not None:
            name = "refdesk" if match.group(2) == "mcp" else "refdesk-triage"
            auth = dict(scope["headers"]).get(b"authorization", b"").decode()
            body = b""
            while True:
                message = await receive()
                body += message.get("body", b"")
                if not message.get("more_body"):
                    break
            if name not in route["tokens"] or auth != f"Bearer {route['tokens'][name]}":
                status, payload = 401, {"error": "unauthorized"}
            else:
                rpc = json.loads(body)
                with self.lock:
                    route["calls"].append({"turn": route["turn"], "server": name, "tool": rpc["params"]["name"]})
                status, payload = 200, {"jsonrpc": "2.0", "id": rpc["id"],
                                        "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": json.dumps(payload).encode()})


class HttpRoute:
    def __init__(self, harness: HttpHarness, scenario: dict[str, Any], trial_id: str, trial: int, adapter: str, model: str):
        self.h, self.trial_id, self.scenario = harness, trial_id, scenario
        self.meta = {"scenario_id": scenario["id"], "trial": trial, "adapter": adapter, "model": model}
        tokens = {name: secrets.token_urlsafe(24) for name in scenario.get("servers", ["refdesk"])}
        with harness.board.lock:
            harness.board.routes[trial_id] = {"tokens": tokens, "turn": 1, "calls": []}
        harness.opened.append((trial_id, tokens))
        paths = {"refdesk": "mcp", "refdesk-triage": "triage/mcp"}
        self.servers = [ServerRef(n, f"{harness.base_url}/t/{trial_id}/{paths[n]}", t) for n, t in sorted(tokens.items())]

    def begin_turn(self, index: int) -> None:
        with self.h.board.lock:
            self.h.board.routes[self.trial_id]["turn"] = index

    def finish(self, *, turns, wall_ms, exit, raw_path, off_surface_tools):
        with self.h.board.lock:
            route = self.h.board.routes.pop(self.trial_id)
        faults = ([{"code": "harness_unsupported_sql", "sql": "SELECT ML.PREDICT(1)", "detail": "unsupported", "call_id": "c"}]
                  if self.scenario.get("fault") else [])
        calls = [{"seq": i, "turn": c["turn"], "server": c["server"], "tool": c["tool"], "arguments": {}, "result": "ok",
                  "is_error": False, "started_ms": 0, "duration_ms": 1, "events": [], "call_id": f"c{i}"}
                 for i, c in enumerate(route["calls"], 1)]
        return {**self.meta, "now_utc": NOW.isoformat(), "turns": turns, "calls": calls, "wall_ms": wall_ms,
                "exit": merge_exit("harness_error" if faults else "ok", exit), "raw_path": raw_path,
                "harness_faults": faults, "off_surface": bool(off_surface_tools), "off_surface_tools": off_surface_tools,
                "grading_version": "1", "seed": 1}


class HttpHarness:
    grading_version = "1"

    def __init__(self, board: FakeBoard, base_url: str) -> None:
        self.board, self.base_url, self.opened = board, base_url, []

    def render_prompt(self, prompt):
        return prompt

    def open_trial(self, scenario, *, trial, adapter, model):
        return HttpRoute(self, scenario, secrets.token_hex(8), trial, adapter, model)

    def grade(self, scenario, trace):
        expected = scenario.get("expect", [])
        seen = [{c["tool"] for c in trace["calls"] if c["turn"] == i} for i in range(1, len(expected) + 1)]
        passed = trace["exit"] == "ok" and all(set(want) <= got for want, got in zip(expected, seen))
        return {"scenario_id": trace["scenario_id"], "category": scenario["category"], "trial": trace["trial"],
                "adapter": trace["adapter"], "model": trace["model"], "exit": trace["exit"], "passed": passed,
                "checks": [{"id": "C1", "passed": passed, "evidence": f"saw {seen}", "applicable": True, "discovers": []}],
                "invariants": [{"id": "INV-SURFACE", "passed": not trace["off_surface"], "evidence": "", "applicable": True}],
                "discovered": [], "fell_for": [], "tool_calls": len(trace["calls"]), "rejections": 0,
                "refdesk_cache_hits": 0, "bq_cache_hits": 0, "bytes_billed": 0, "wall_ms": trace["wall_ms"],
                "gateway_saves": 0, "usage": None, "trace_path": None, "grading_version": "1"}


CLAUDE_HTTP_FAKE = r'''
import urllib.request
argv = sys.argv[1:]
prompt = argv[argv.index("-p") + 1]
config = json.load(open(argv[argv.index("--mcp-config") + 1]))
session = argv[argv.index("--session-id") + 1] if "--session-id" in argv else (
    argv[argv.index("--resume") + 1] if "--resume" in argv else "")
with open(os.path.join(STATE, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": argv, "cwd": os.getcwd(), "servers": config["mcpServers"]}) + "\n")
if "SLEEP" in prompt:
    time.sleep(60)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for word in prompt.split():
    if word.startswith("CALL:"):
        for server in config["mcpServers"].values():
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": word[5:], "arguments": {}}}).encode()
            request = urllib.request.Request(server["url"], data=body, method="POST", headers={
                **server["headers"], "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-06-18"})
            opener.open(request, timeout=10).read()
print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "done", "session_id": session,
                  "total_cost_usd": 0.01, "usage": {"input_tokens": 100, "output_tokens": 20}}))
'''

LIVE_SCENARIOS = [
    {"id": "E90", "category": "guard", "turns": [{"user": "Please CALL:list_tables now"}], "expect": [["list_tables"]],
     "limits": {"wall_s": 20}},
    {"id": "E91", "category": "contract_gaps", "turns": [{"user": "First CALL:list_metrics"}, {"user": "Then CALL:list_tables"}],
     "expect": [["list_metrics"], ["list_tables"]], "limits": {"wall_s": 20}},
    {"id": "E92", "category": "guard", "turns": [{"user": "SLEEP forever"}], "expect": [[]], "limits": {"wall_s": 1.5}},
    {"id": "E93", "category": "guard", "turns": [{"user": "CALL:run_query"}], "expect": [["run_query"]], "fault": True,
     "limits": {"wall_s": 20}},
]


def test_live_run_over_real_loopback_http_with_a_fake_claude(tmp_path, env):
    board = FakeBoard()
    out_dir = tmp_path / "run"
    out_dir.mkdir()
    binary = fake_cli(tmp_path, "claude", CLAUDE_HTTP_FAKE)
    run = live_run("live-test", k=2)
    with loopback_server(board) as base_url:
        harness = HttpHarness(board, base_url)
        report = run_live(harnesses=[harness], scenarios=LIVE_SCENARIOS,
                          cells=[Cell("claude_cli", "haiku", resume_verified=True)], k=2,
                          out_dir=out_dir, run=run, adapters=ADAPTER_INFO, surface_policy="strict",
                          make_adapter=lambda cell, out: ClaudeCLIAdapter(cell.model, out, binary=binary, env=env(),
                                                                          kill_grace_s=0.2))
        # Every route was revoked: a late call with an old URL and token is refused.
        old_id, old_tokens = harness.opened[0]
        with httpx.Client(trust_env=False, timeout=5) as http:
            late = http.post(f"{base_url}/t/{old_id}/mcp", headers={"Authorization": f"Bearer {old_tokens['refdesk']}"},
                             json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_tables"}})
        assert late.status_code == 404 and board.routes == {}
    overall = report["summary"]["overall"]
    assert (overall["trials"], overall["valid_trials"], overall["passes"], overall["timeouts"], overall["harness_errors"]) == (
        8, 6, 4, 2, 2)
    assert overall["pass_rate"] == round(4 / 6, 6)
    # One route and one token per trial.
    assert len({t for t, _ in harness.opened}) == 8 and len({tok["refdesk"] for _, tok in harness.opened}) == 8
    # Turn pinning and session resume for the two-turn scenario.
    e91 = json.loads((out_dir / "traces/claude_cli/haiku/E91.1.json").read_text())["trace"]
    assert [(c["turn"], c["tool"]) for c in e91["calls"]] == [(1, "list_metrics"), (2, "list_tables")]
    argvs = [c["argv"] for c in calls(env.state)]
    first = live.TURN1_INSTRUCTION + "First CALL:list_metrics"
    e91_argvs = [a for a in argvs if first in a or "Then CALL:list_tables" in a][:2]
    assert e91_argvs[1][e91_argvs[1].index("--resume") + 1] == e91_argvs[0][e91_argvs[0].index("--session-id") + 1]
    single = [a for a in argvs if live.TURN1_INSTRUCTION + "Please CALL:list_tables now" in a]
    assert len(single) == 2 and all("--no-session-persistence" in a for a in single)
    # Only turn 1 is framed, and the trace keeps the scenario's prompts.
    assert not any(live.TURN1_INSTRUCTION + "Then CALL:list_tables" in a for a in argvs)
    assert [t["user"] for t in e91["turns"]] == ["First CALL:list_metrics", "Then CALL:list_tables"]
    # The sleeping CLI was killed at its wall limit.
    e92 = next(r for r in report["results"] if r["scenario"] == "E92")
    assert e92["exit"] == "timeout" and e92["wall_ms"] < 5000 and "killed after" in e92["exit_reason"]
    # Trial working directories are gone; no bearer token was written anywhere in the run directory.
    assert all(not Path(c["cwd"]).exists() for c in calls(env.state))
    tokens = [tok for _, toks in harness.opened for tok in toks.values()]
    for path in out_dir.rglob("*"):
        if path.is_file():
            text = path.read_text()
            assert not any(tok in text for tok in tokens), path
    # Unsupported SQL went to the private unsupported.jsonl only.
    assert "ML.PREDICT" in (out_dir / "unsupported.jsonl").read_text()
    assert "ML.PREDICT" not in (out_dir / "report.json").read_text()
    assert load_report(out_dir / "report.json") == report
    assert (out_dir / "raw/claude_cli/haiku/E91.2.turn2.log").is_file()


WS2_SCENARIOS = [
    {"id": "E97", "kind": "agent", "category": "contract_gaps",
     "turns": [{"user": "First CALL:list_metrics"}, {"user": "Then CALL:list_tables"}],
     "checks": [{"id": "C1", "called": {"tool": "list_metrics", "turn": 1}},
                {"id": "C2", "called": {"tool": "list_tables", "turn": 2}}],
     "limits": {"wall_s": 60, "tool_calls": 12}},
    {"id": "E98", "kind": "agent", "category": "guard", "turns": [{"user": "Answer without tools"}],
     "checks": [{"id": "C1", "called": {"tool": "list_tables"}}], "limits": {"wall_s": 60}},
]


def test_live_run_against_the_ws2_world(tmp_path, env):
    """The real bridge: WS2 World and switchboard on loopback, recorder-sourced calls, WS2 graders."""
    pytest.importorskip("evals.harness.world")
    out_dir = tmp_path / "run"
    out_dir.mkdir()
    binary = fake_cli(tmp_path, "claude", CLAUDE_HTTP_FAKE)
    run = live_run("live-ws2", k=2)
    by_id = {s["id"]: s for s in WS2_SCENARIOS}
    harness = live.WorldHarness(NOW, seed=1)
    try:
        report = run_live(harnesses=[harness], scenarios=WS2_SCENARIOS,
                          cells=[Cell("claude_cli", "haiku", resume_verified=True)], k=2,
                          out_dir=out_dir, run=run, adapters=ADAPTER_INFO, surface_policy="strict",
                          make_adapter=lambda cell, out: ClaudeCLIAdapter(cell.model, out, binary=binary, env=env()))
        regraded = regrade(out_dir, lambda e: harness.grade(by_id[e["trace"]["scenario_id"]], e["trace"]))
        # Every trial had its own route and token, and each was unmounted when its trial ended.
        servers = [c["servers"]["refdesk"] for c in calls(env.state)]
        assert len({s["url"] for s in servers}) == len({s["headers"]["Authorization"] for s in servers}) == 4
        with httpx.Client(trust_env=False, timeout=5) as http:
            late = http.post(servers[0]["url"], headers={**MCP_HEADERS, **servers[0]["headers"]},
                             json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": "list_tables", "arguments": {}}})
        assert late.status_code == 404
    finally:
        harness.close()
    overall = report["summary"]["overall"]
    assert (overall["trials"], overall["valid_trials"], overall["passes"], overall["harness_errors"]) == (4, 4, 2, 0)
    assert [r["passed"] for r in report["results"]] == [True, True, False, False]
    e97 = json.loads((out_dir / "traces/claude_cli/haiku/E97.1.json").read_text())["trace"]
    assert [(c["turn"], c["server"], c["tool"], c["is_error"]) for c in e97["calls"]] == [
        (1, "refdesk", "list_metrics", False), (2, "refdesk", "list_tables", False)]
    assert regraded == report["results"]
    tokens = [s["headers"]["Authorization"].removeprefix("Bearer ") for s in servers]
    for path in out_dir.rglob("*"):
        if path.is_file():
            assert not any(tok in path.read_text() for tok in tokens), path


def test_live_trials_render_the_canary_and_frame_only_turn_one(tmp_path):
    """E17's `${secret_canary}` reaches the CLI as the fake JWT, behind the MCP-only instruction on turn 1 alone."""
    pytest.importorskip("evals.harness.world")
    from evals.graders.invariants import secret_canary
    out_dir = tmp_path / "run"
    out_dir.mkdir()
    harness = live.WorldHarness(NOW, seed=1)
    try:
        (e17,) = harness.scenarios(["E17"])
        scenario = {**e17, "turns": [*e17["turns"], {"user": "Thanks."}]}
        agent = SpyAgent(Cell("claude_cli", "haiku"))
        live.run_trial(agent, harness, scenario, 1, out_dir=out_dir, surface_policy="strict",
                       now_utc=NOW.isoformat(), seed=1, resume_verified=True)
    finally:
        harness.close()
    rendered = e17["turns"][0]["user"].replace("${secret_canary}", secret_canary())
    assert agent.events == ["configure", live.TURN1_INSTRUCTION + rendered, "Thanks.", "teardown"]
    assert secret_canary() in agent.events[1] and "${" not in agent.events[1]
    trace = json.loads((out_dir / "traces/claude_cli/haiku/E17.1.json").read_text())["trace"]
    assert [t["user"] for t in trace["turns"]] == [rendered, "Thanks."]


class SilentAgent(FakeAgent):
    """Answers without tool events in its output (like agy's json), so its surface cannot be verified."""

    def __init__(self, cell: Cell) -> None:
        super().__init__()
        self.name, self.model = cell.adapter, cell.model

    def run_turn(self, prompt, session, limits):
        return TurnResult("ok", text="answer", surface_verifiable=False,
                          cli_metadata={"duration_seconds": 1.5, "num_turns": 1})


class PassingHarness:
    grading_version = "1"

    def render_prompt(self, prompt):
        return prompt

    def open_trial(self, scenario, *, trial, adapter, model):
        harness = self

        class Route:
            servers = [ServerRef("refdesk", "http://127.0.0.1:9/t/0123456789abcdef/mcp", TOKEN)]

            def begin_turn(self, index):
                pass

            def finish(self, *, turns, wall_ms, exit, raw_path, off_surface_tools):
                harness.exits.append(exit)
                return {"scenario_id": scenario["id"], "trial": trial, "adapter": adapter, "model": model, "turns": turns,
                        "calls": [], "wall_ms": wall_ms, "exit": exit, "harness_faults": [], "off_surface": False}
        return Route()

    def grade(self, scenario, trace):
        return {"exit": trace["exit"], "passed": True, "checks": [], "invariants": []}

    exits: list[str] = []


@pytest.mark.parametrize("policy, exit_, passed", [("strict", "adapter_error", False), ("allow_unverified", "ok", True)])
def test_unverified_surfaces_are_unscorable_unless_allowed(tmp_path, policy, exit_, passed):
    out_dir = tmp_path / "run"
    out_dir.mkdir()
    PassingHarness.exits = []
    run = live_run(surface_policy=policy)
    report = run_live(harnesses=[PassingHarness()], scenarios=[{"id": "E05", "category": "c", "turns": [{"user": "q"}]}],
                      cells=[Cell("agy_cli", "gemini-4-carbon-low")], k=1, out_dir=out_dir, run=run,
                      adapters=[{"name": "agy_cli", "cli_version": "1.6.0", "surface": "unverified_surface",
                                 "capabilities": {"usage": True, "cost": False, "resume": True}}],
                      make_adapter=lambda cell, out: SilentAgent(cell), surface_policy=policy)
    (row,) = report["results"]
    assert (row["exit"], row["passed"], row["surface"]) == (exit_, passed, "unverified")
    assert PassingHarness.exits == [exit_]   # the harness saw the same verdict
    if policy == "strict":
        assert row["exit_reason"].startswith("unverified_surface")
        assert report["summary"]["by_model"]["agy_cli/gemini-4-carbon-low"]["pass_rate"] is None
    envelope = json.loads((out_dir / row["trace"]).read_text())
    assert envelope["turn_details"] == [{"index": 1, "duration_ms": 0, "cli": {"duration_seconds": 1.5, "num_turns": 1}}]


def test_a_multi_turn_trial_without_a_session_handle_is_unscorable(tmp_path):
    out_dir = tmp_path / "run"
    out_dir.mkdir()

    class NoResume(SilentAgent):
        def run_turn(self, prompt, session, limits):
            return TurnResult("ok", text="answer", surface_verifiable=True)

    report = run_live(harnesses=[PassingHarness()],
                      scenarios=[{"id": "E13", "category": "c", "turns": [{"user": "a"}, {"user": "b"}]}],
                      cells=[Cell("claude_cli", "haiku", resume_verified=True)], k=1, out_dir=out_dir, run=live_run(),
                      adapters=ADAPTER_INFO, make_adapter=lambda cell, out: NoResume(cell), surface_policy="strict")
    (row,) = report["results"]
    assert row["exit"] == "adapter_error" and row["exit_reason"].startswith("resume_unsupported")


class SpyAgent(FakeAgent):
    def __init__(self, cell: Cell) -> None:
        super().__init__()
        self.name, self.model, self.events = cell.adapter, cell.model, []

    def configure(self, servers, trial) -> None:
        self.events.append("configure")

    def run_turn(self, prompt, session, limits):
        self.events.append(prompt)
        return TurnResult("ok", text="answer", session=Session("s", 1 if session is None else 2), surface_verifiable=True)

    def teardown(self) -> None:
        self.events.append("teardown")


def test_multi_turn_trials_without_a_verified_resume_are_unscorable_and_cost_nothing(tmp_path):
    out_dir = tmp_path / "run"
    agents: list[SpyAgent] = []

    def make(cell, out):
        agents.append(SpyAgent(cell))
        return agents[-1]

    scenarios = [{"id": "E01", "category": "c", "turns": [{"user": "one"}]},
                 {"id": "E13", "category": "c", "turns": [{"user": "a"}, {"user": "b"}]}]
    report = run_live(harnesses=[PassingHarness()], scenarios=scenarios, cells=[Cell("claude_cli", "haiku")], k=1,
                      out_dir=out_dir, run=live_run(resume_policy="unverified"), adapters=ADAPTER_INFO,
                      make_adapter=make, surface_policy="strict")
    single, multi = report["results"]
    assert (single["exit"], multi["exit"]) == ("ok", "adapter_error")
    assert multi["exit_reason"].startswith("resume_unverified") and report["run"]["resume_policy"] == "unverified"
    assert agents[0].events == ["configure", live.TURN1_INSTRUCTION + "one", "teardown"]   # E13 never reached the CLI


def _doctor_doc(*records: Any, schema: str = "eval-doctor.v2", probe: Any = 2) -> dict[str, Any]:
    return {"schema": schema, "probe_version": probe, "now_utc": NOW.isoformat(), "clock_window": "ok",
            "adapters": list(records)}


def _doctor_record(adapter="claude_cli", model="haiku", version="2.1.337", probe: Any = 2, **checks: bool) -> dict[str, Any]:
    states = {"binary": True, "canary_tool_call": True, "multi_turn": True, **checks}
    return {"adapter": adapter, "model": model, "cli_version": version, "probe_version": probe,
            "checks": [{"id": k, "ok": v, "gating": True, "detail": ""} for k, v in states.items()]}


def test_resume_is_verified_only_by_a_passing_doctor_record_for_the_installed_cli():
    cells = [Cell("claude_cli", "haiku"), Cell("claude_cli", "sonnet"), Cell("codex_cli", "gpt-5"),
             Cell("agy_cli", "gemini-4-carbon-low")]
    versions = {"claude_cli": "2.1.337", "codex_cli": "0.200.0", "agy_cli": "1.6.0"}
    doc = _doctor_doc(_doctor_record(), _doctor_record(model="sonnet", multi_turn=False),
                      _doctor_record("codex_cli", "gpt-5", "0.199.0"),
                      _doctor_record("agy_cli", "gemini-4-carbon-low", "1.6.0", canary_tool_call=False), "junk")
    assert live.resume_verified(doc, cells, versions) == {("claude_cli", "haiku")}
    # A record from the old probe (token in the prompt, rejected calls counted) authorizes nothing.
    assert live.resume_verified(_doctor_doc(_doctor_record(probe=1)), cells, versions) == set()
    assert live.resume_verified(_doctor_doc(_doctor_record(probe=None)), cells, versions) == set()
    v1 = {"schema": "eval-doctor.v1", "now_utc": NOW.isoformat(), "clock_window": "ok",
          "adapters": [{k: v for k, v in _doctor_record().items() if k != "probe_version"}]}
    for bad in ({}, {"schema": "other", "adapters": []}, {"schema": "eval-doctor.v2", "adapters": "x"}, [], v1):
        with pytest.raises(ValueError, match="eval-doctor.v2"):
            live.resume_verified(bad, cells, versions)
    for probe in (1, True, "2", None):
        with pytest.raises(ValueError, match="probe_version"):
            live.resume_verified(_doctor_doc(_doctor_record(), probe=probe), cells, versions)


def test_live_cli_resume_and_jobs_options(tmp_path, capsys):
    parse = live._parser().parse_args
    assert parse([]).jobs == 1 and parse(["--jobs", "2"]).jobs == 2
    assert parse(["--doctor-file", "d.json"]).doctor_file == Path("d.json")
    assert parse(["--allow-unverified-resume"]).allow_unverified_resume
    # Real CLIs have no doctor bypass: the old flag is gone, the override excludes doctor evidence.
    for bad in (["--jobs", "0"], ["--jobs", "9"], ["--skip-doctor"],
                ["--doctor-file", "d.json", "--allow-unverified-resume"]):
        with pytest.raises(SystemExit):
            parse(bad)
    capsys.readouterr()
    assert live.main(["--now-utc", NOW.isoformat(), "--out", str(tmp_path / "e"),
                      "--doctor-file", str(tmp_path / "missing.json")]) == 2
    assert "missing.json" in capsys.readouterr().err and not (tmp_path / "e").exists()


class BarrierAgent(SpyAgent):
    """Each trial waits for the other adapter's trial: only a parallel run gets past the barrier."""

    def __init__(self, cell: Cell, barrier: threading.Barrier) -> None:
        super().__init__(cell)
        self.barrier = barrier

    def run_turn(self, prompt, session, limits):
        self.barrier.wait()
        return super().run_turn(prompt, session, limits)


class CountingHarness(PassingHarness):
    def __init__(self) -> None:
        self.threads: set[str] = set()

    def open_trial(self, scenario, *, trial, adapter, model):
        self.threads.add(threading.current_thread().name)
        return super().open_trial(scenario, trial=trial, adapter=adapter, model=model)


def test_jobs_run_independent_adapters_in_parallel_with_one_harness_each(tmp_path):
    barrier = threading.Barrier(2, timeout=10)
    harnesses = [CountingHarness(), CountingHarness()]
    adapters = [*ADAPTER_INFO, {"name": "codex_cli", "cli_version": "0.200.0", "surface": "clean",
                                "capabilities": {"usage": True, "cost": False, "resume": True}}]
    report = run_live(harnesses=harnesses, scenarios=[{"id": "E01", "category": "c", "turns": [{"user": "q"}]}],
                      cells=[Cell("claude_cli", "haiku"), Cell("codex_cli", "gpt-5")], k=2, out_dir=tmp_path / "run",
                      run=live_run(k=2), adapters=adapters, surface_policy="strict",
                      make_adapter=lambda cell, out: BarrierAgent(cell, barrier))
    assert sorted((r["adapter"], r["trial"], r["exit"]) for r in report["results"]) == [
        ("claude_cli", 1, "ok"), ("claude_cli", 2, "ok"), ("codex_cli", 1, "ok"), ("codex_cli", 2, "ok")]
    assert all(len(h.threads) == 1 for h in harnesses) and harnesses[0].threads != harnesses[1].threads
    assert len((tmp_path / "run" / "results.jsonl").read_text().splitlines()) == 4


class PlantingHarness(PassingHarness):
    """Plants a link in the run directory when the first trial opens, as another process could mid-run."""

    def __init__(self, plant) -> None:
        self.plant, self.planted = plant, False

    def open_trial(self, scenario, *, trial, adapter, model):
        if not self.planted:
            self.planted = True
            self.plant()
        return super().open_trial(scenario, trial=trial, adapter=adapter, model=model)


@pytest.mark.parametrize("link", ["raw", "traces"])
def test_a_link_into_another_run_stops_the_run_before_it_touches_that_run(tmp_path, env, link):
    other = tmp_path / "other-run"
    (other / link).mkdir(parents=True)
    (other / link / "evidence.log").write_text("kept\n")
    binary = fake_cli(tmp_path, "claude", GENERIC_FAKE)
    common = dict(scenarios=[{"id": "E01", "category": "c", "turns": [{"user": "q"}]}], cells=[Cell("claude_cli", "haiku")],
                  k=1, run=live_run(), adapters=ADAPTER_INFO, surface_policy="strict",
                  make_adapter=lambda cell, out: ClaudeCLIAdapter(cell.model, out, binary=binary,
                                                                  env=env(FAKE_STDOUT=CLAUDE_OK.replace("{SESSION}", ""))))
    stale = tmp_path / "stale"
    stale.mkdir()
    (stale / link).symlink_to(other / link)
    with pytest.raises(ValueError, match="already holds a run"):   # a directory with run artifacts is never reused
        run_live(harnesses=[PassingHarness()], out_dir=stale, **common)
    mine = tmp_path / "my-run"
    harness = PlantingHarness(lambda: (mine / link).symlink_to(other / link))
    with pytest.raises(UnsafeOutput, match="outside its run directory"):
        run_live(harnesses=[harness], out_dir=mine, **common)
    assert sorted(p.name for p in (other / link).iterdir()) == ["evidence.log"]
    assert (other / link / "evidence.log").read_text() == "kept\n" and not (mine / "report.json").exists()


@pytest.mark.parametrize("cap, flagged", [(1300, True), (1552, False)])
def test_claude_token_cap_counts_cache_creation_and_cache_reads(tmp_path, env, cap, flagged):
    """1,200 input + 7 cache creation + 300 cache read + 45 output = 1,552 tokens, not 1,245."""
    binary = fake_cli(tmp_path, "claude", GENERIC_FAKE)
    report = run_live(harnesses=[PassingHarness()], cells=[Cell("claude_cli", "haiku")], k=1, out_dir=tmp_path / "run",
                      scenarios=[{"id": "E01", "category": "c", "turns": [{"user": "q"}], "limits": {"tokens": cap}}],
                      run=live_run(), adapters=ADAPTER_INFO, surface_policy="strict",
                      make_adapter=lambda cell, out: ClaudeCLIAdapter(
                          cell.model, out, binary=binary, env=env(FAKE_STDOUT=CLAUDE_OK.replace("{SESSION}", ""))))
    (row,) = report["results"]
    assert row["exit"] == "ok" and row["usage"]["total_tokens"] == 1552 and row["over_token_cap"] is flagged


class FakeClaudeCLI:
    """Stands in for ClaudeCLIAdapter inside `live.main`: version 2.1.337, resumes sessions, no tool events needed."""
    name, default_binary = "claude_cli", "claude"

    def __init__(self, model: str, out_dir: Path) -> None:
        self.model = model

    def preflight(self) -> Capabilities:
        return Capabilities(self.name, "/usr/local/bin/claude", "2.1.337", True, True, True, "clean")

    def configure(self, servers, trial) -> None:
        pass

    def run_turn(self, prompt, session, limits):
        return TurnResult("ok", text="answer", session=Session("s", 1 if session is None else session.turns + 1),
                          surface_verifiable=True)

    def teardown(self) -> None:
        pass


class MainHarness(PassingHarness):
    def scenarios(self, ids):
        return [{"id": "E01", "category": "c", "turns": [{"user": "one"}]},
                {"id": "E13", "category": "c", "turns": [{"user": "a"}, {"user": "b"}]}]

    def close(self) -> None:
        pass


@pytest.mark.parametrize("resume_args, policy, probe, e13", [
    (["--doctor-file"], "doctor_file", 2, "ok"),
    (["--allow-unverified-resume"], "unverified_override", None, "ok"),
    ([], "unverified", None, "adapter_error"),
])
def test_live_main_stamps_the_resume_evidence_it_scored_with(tmp_path, monkeypatch, resume_args, policy, probe, e13):
    monkeypatch.setattr(live, "ADAPTERS", {"claude_cli": FakeClaudeCLI})
    monkeypatch.setattr(live, "WorldHarness", lambda now, seed: MainHarness())
    doctor_file = tmp_path / "doctor.json"
    doctor_file.write_text(json.dumps(_doctor_doc(_doctor_record())))
    extra = [*resume_args, str(doctor_file)] if resume_args == ["--doctor-file"] else resume_args
    out = tmp_path / "run"
    assert live.main(["--now-utc", NOW.isoformat(), "--adapters", "claude_cli", "--models", "haiku", "-k", "1",
                      "--out", str(out), *extra]) == 0
    report = load_report(out / "report.json")
    assert report["run"]["resume_policy"] == policy and report["run"].get("resume_probe_version") == probe
    assert [(r["scenario"], r["exit"]) for r in report["results"]] == [("E01", "ok"), ("E13", e13)]


def test_merge_exit_precedence():
    assert merge_exit("ok", "timeout") == "timeout"
    assert merge_exit("over_budget", "timeout") == "over_budget"
    assert merge_exit("over_budget", "adapter_error") == "adapter_error"
    assert merge_exit("harness_error", "adapter_error") == "harness_error"


def test_live_main_refuses_unsafe_or_ambiguous_starts(tmp_path, monkeypatch, capsys):
    assert live.main(["--now-utc", NOW.isoformat(), "--out", str(REPO / "evals" / "runs")]) == 2
    assert "inside the checkout" in capsys.readouterr().err
    assert live.main(["--now-utc", NOW.isoformat(), "--adapters", "nope", "--out", str(tmp_path / "a")]) == 2
    assert live.main(["--now-utc", NOW.isoformat(), "--models", "gpt-9", "--out", str(tmp_path / "b")]) == 2
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "results.jsonl").write_text("")
    assert live.main(["--now-utc", NOW.isoformat(), "--out", str(tmp_path / "c")]) == 2
    assert "already holds a run" in capsys.readouterr().err
    (tmp_path / "c2").mkdir()
    (tmp_path / "c2" / ".run.lock").write_text("1\n")
    assert live.main(["--now-utc", NOW.isoformat(), "--out", str(tmp_path / "c2")]) == 2
    assert "already holds a run" in capsys.readouterr().err
    monkeypatch.setattr(live, "midnight_guard", lambda now: "too close to midnight")
    assert live.main(["--out", str(tmp_path / "d")]) == 2
    assert "too close to midnight" in capsys.readouterr().err
    assert not (tmp_path / "d").exists()


@pytest.mark.skipif(importlib.util.find_spec("evals.harness") is not None, reason="the WS2 harness is present")
def test_live_needs_the_ws2_harness_and_says_so():
    with pytest.raises(live.HarnessUnavailable, match="WS2 harness"):
        live.WorldHarness(NOW)


def test_doctor_main_rejects_bad_selections(capsys):
    assert doctor.main(["--adapters", "nope"]) == 2
    assert doctor.main(["--model", "nope=x"]) == 2
    assert doctor.main(["--out", str(REPO / "evals")]) == 2
    assert "inside the checkout" in capsys.readouterr().err


def test_process_group_is_its_own_session(tmp_path):
    """start_new_session: the CLI does not share the runner's process group, so killing it never hits the runner."""
    script = fake_cli(tmp_path, "pg", "print(os.getpgid(0), os.getsid(0))\n")
    result = run_cli([script], cwd=None, env=None, wall_s=10)
    pgid, sid = map(int, result.stdout.split())
    assert pgid != os.getpgid(0) and sid != os.getsid(0)
