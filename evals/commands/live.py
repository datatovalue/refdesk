"""Run the live matrix: agent scenarios x k trials x adapter/model cells, against the real gateway on loopback.

`python -m evals live [--adapters claude_cli,...] [--models haiku,...] [--scenarios all|E01,E13] [-k 3] [--seed 1]
[--out DIR] [--now-utc ISO] [--allow-midnight] [--allow-unverified-surface] [--max-budget-usd 0.5]
[--doctor-file DOCTOR_JSON | --allow-unverified-resume] [--jobs N]`

Each trial gets its own switchboard route (`/t/<trial_id>/mcp`) with its own bearer token, revoked when the trial
ends; the CLI is configured per invocation and never through user-level config. Every adapter gets the same one-line
turn-1 instruction to use only the connected MCP tools (`TURN1_INSTRUCTION`), and scenario prompts are rendered
(`${secret_canary}`) as scripts render them. Tool calls come from the harness recorder, not from CLI output. A trial
whose CLI lists no tool events (`unverified` surface) is unscorable, an `adapter_error`, unless
`--allow-unverified-surface` is passed; the choice is recorded as the run's surface policy.

Multi-turn scenarios are scored only for an adapter/model whose installed CLI version passed doctor's multi-turn
check (`--doctor-file`, an `eval-doctor.v2` file from `python -m evals doctor`; the run records
`resume_probe_version`); otherwise those trials are `adapter_error` with reason `resume_unverified` and no model is
called. `--allow-unverified-resume` runs them anyway
and records the run's resume policy as `unverified_override`, which `diff` never compares. Only an in-process caller
that injects fake adapters may mark cells verified without a doctor file. `--jobs N` runs up to N adapters at once,
each in its own world; one adapter's trials always run one at a time.

Output, all under the private `--out` directory (default `.eval-runs/<run id>/`), which a run reserves atomically
(`.run.lock`) before writing anything, so two runs never share one: `run.json`, `results.jsonl`,
`traces/<adapter>/<model>/<scenario>.<trial>.json`, `raw/...` CLI logs, `unsupported.jsonl` (SQL the local warehouse
could not run, for a maintainer; never written to a tracked file), `report.json` and `scorecard.md`. A directory that
already holds any of these is refused. Every file is 0600, never written through a symlink, and must resolve inside
this run's directory, so a planted `raw/` or `traces/` link into another run stops the run.

The harness and graders (WS2: `evals.harness`, `evals.graders`) are imported only when a run starts.
"""
from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import contextlib
import dataclasses
import datetime as dt
import json
import os
import queue
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol

from evals.adapters import ADAPTERS, MODELS_FILE, load_models
from evals.adapters.base import (PRIVATE_RUNS, REPO_ROOT, Adapter, Limits, ServerRef, TrialRef, UnsafeOutput,
                                 append_private, bounded, priced, private_out_dir, sum_usage, write_private)
from evals.adapters.replay import envelope, result_row, trace_rel_path
from evals.commands.doctor import DOCTOR_SCHEMA, PROBE_VERSION, loopback_server, midnight_guard, parse_now
from evals.report.build import INVALID_EXITS, build_report, dumps, effective_dates, tree_digest
from evals.report.scorecard import render_scorecard

EXIT_PRECEDENCE = ("harness_error", "adapter_error", "over_budget", "timeout", "ok")
DEFAULT_LIMITS = {"tool_calls": 12, "wall_s": 180}
MAX_FAULT_SQL_CHARS = 64 * 1024
RUN_LOCK = ".run.lock"
RUN_FILES = ("run.json", "results.jsonl", "report.json", "scorecard.md", "unsupported.jsonl", "raw", "traces")
MAX_JOBS = 8
RESUME_CHECKS = ("canary_tool_call", "multi_turn")
# Sent before turn 1 of every trial, identical for every adapter so cells stay comparable. Without it, CLIs that load
# the user's global skills and rules (codex, agy) reach for local files and shells instead of the trial's servers.
TURN1_INSTRUCTION = "Answer using only the connected MCP server tools; do not use local file, shell, or skill tools.\n\n"


class HarnessUnavailable(RuntimeError):
    """The WS2 harness or graders are missing, or the world cannot start or open a trial."""


@dataclasses.dataclass(frozen=True)
class Cell:
    adapter: str
    model: str
    pricing: dict[str, Any] | None = None
    resume_verified: bool = False   # doctor's multi-turn check passed for this adapter, model and CLI version


class TrialRoute(Protocol):
    servers: list[ServerRef]

    def begin_turn(self, index: int) -> None: ...

    def finish(self, *, turns: list[dict[str, Any]], wall_ms: int, exit: str, raw_path: str | None,
               off_surface_tools: list[str]) -> dict[str, Any]:
        """Drain in-flight calls, revoke the route, and return the trial's `Trace.to_dict()`."""


class Harness(Protocol):
    grading_version: str

    def render_prompt(self, prompt: str) -> str:
        """A scenario prompt with its run-time variables (`${secret_canary}`) expanded; ValueError for any other."""

    def open_trial(self, scenario: dict[str, Any], *, trial: int, adapter: str, model: str) -> TrialRoute:
        """Mount the trial's MCP servers on a fresh route with a fresh bearer token."""

    def grade(self, scenario: dict[str, Any], trace: dict[str, Any]) -> dict[str, Any]:
        """`GradeResult.to_dict()` for a trace dict."""


def merge_exit(*exits: str) -> str:
    """The most severe exit: a harness fault beats everything, an adapter error beats any model outcome."""
    return min(exits, key=EXIT_PRECEDENCE.index)


# --- The WS2 bridge -------------------------------------------------------------------------------------------------

MOUNT_TIMEOUT_S = 120.0   # building a trial's gateway and triage apps
DRAIN_TIMEOUT_S = 60.0    # sealing the recorder and collecting in-flight calls


class _LoopCapture:
    """ASGI pass-through that remembers the server's event loop (uvicorn calls it for lifespan before serving)."""

    def __init__(self, app: Any) -> None:
        self.app, self.loop = app, None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        self.loop = self.loop or asyncio.get_running_loop()
        await self.app(scope, receive, send)


class _WorldRoute:
    """One WS2 trial, held open by a single task on the server loop from mount to `World.end_trial`.

    The MCP apps' lifespans and task groups belong to the loop that serves them, so mounting, draining and unmounting
    all happen in that one task; the runner thread only signals it.
    """

    def __init__(self, harness: WorldHarness, scenario: dict[str, Any], trial: int, adapter: str, model: str) -> None:
        self._h = harness
        self._meta = {"scenario_id": scenario["id"], "trial_number": trial, "adapter": adapter, "model": model}
        self._done: asyncio.Event | None = None
        self._end: dict[str, Any] | None = None
        mounted: concurrent.futures.Future[Any] = concurrent.futures.Future()
        self._task = asyncio.run_coroutine_threadsafe(self._hold(harness.trial_options(scenario), mounted), harness.loop)
        try:
            self._trial = mounted.result(timeout=MOUNT_TIMEOUT_S)
        except Exception as exc:
            self._task.cancel()
            raise HarnessUnavailable(f"the WS2 world could not open a trial: {type(exc).__name__}: {exc}") from exc
        self.servers = [ServerRef(name, harness.base_url + self._trial.path(name), self._trial.bearer)
                        for name in sorted(self._trial.apps)]

    async def _hold(self, options: dict[str, Any], mounted: concurrent.futures.Future[Any]) -> Any:
        self._done = asyncio.Event()
        try:
            async with self._h.world.trial(**options) as trial:
                mounted.set_result(trial)
                await self._done.wait()
                return await self._h.world.end_trial(trial, **self._meta, **self._end)
        except BaseException as exc:
            if not mounted.done():
                mounted.set_exception(exc)
            raise

    def begin_turn(self, index: int) -> None:
        self._trial.set_turn(index)

    def finish(self, *, turns: list[dict[str, Any]], wall_ms: int, exit: str, raw_path: str | None,
               off_surface_tools: list[str]) -> dict[str, Any]:
        if self._end is None:
            self._end = {"turns": [self._h.Turn(**t) for t in turns], "exit": exit}
            self._h.loop.call_soon_threadsafe(self._done.set)
        trace = self._task.result(timeout=DRAIN_TIMEOUT_S)
        # The world ranks its own outcomes (fault, over budget) above the exit it is given; an adapter error still
        # outranks over_budget here.
        trace = dataclasses.replace(trace, wall_ms=wall_ms, exit=merge_exit(trace.exit, exit), raw_path=raw_path,
                                    off_surface=bool(off_surface_tools), off_surface_tools=list(off_surface_tools))
        return trace.to_dict()


class WorldHarness:
    """The live runner's only contact with WS2 (`evals.harness`, `evals.graders`), imported on construction.

    One `World` at the run's frozen clock and seed, entered and graded on this thread; its `TrialSwitchboard` served
    by uvicorn on 127.0.0.1. Each trial mounts `/t/<trial id>/mcp` (and `/triage/mcp`) with its own bearer token,
    per the scenario's `trial_options`, and is unmounted when it ends, so a late call gets a 404.
    """

    def __init__(self, now_utc: dt.datetime, *, seed: int = 1) -> None:
        try:
            from evals.graders import score
            from evals.harness import runner, scripted, trace, world
        except ImportError as exc:
            raise HarnessUnavailable("the live runner needs the WS2 harness and graders (evals.harness, evals.graders), "
                                     f"which this checkout lacks: {exc}") from exc
        self.Trace, self.Turn, self.trial_options = trace.Trace, trace.Turn, scripted.trial_options
        self.render_prompt = scripted.render_prompt
        self._grade_trace, self._load_scenarios = score.grade_trace, runner.load_scenarios
        self.grading_version = str(getattr(score, "GRADING_VERSION", "1"))
        self.world = world.World(now_utc, seed=seed)
        self._stack = contextlib.ExitStack()
        try:
            self._stack.enter_context(self.world)
            app = _LoopCapture(self.world.switchboard)
            self.base_url = self._stack.enter_context(loopback_server(app))
        except Exception as exc:
            self._stack.close()
            raise HarnessUnavailable(f"the WS2 world did not start: {type(exc).__name__}: {exc}") from exc
        if app.loop is None:
            self._stack.close()
            raise HarnessUnavailable("the loopback server started without a lifespan event")
        self.loop = app.loop

    def scenarios(self, ids: list[str] | None) -> list[dict[str, Any]]:
        return select_scenarios(self._load_scenarios(), ids)

    def open_trial(self, scenario: dict[str, Any], *, trial: int, adapter: str, model: str) -> _WorldRoute:
        return _WorldRoute(self, scenario, trial, adapter, model)

    def grade(self, scenario: dict[str, Any], trace: dict[str, Any]) -> dict[str, Any]:
        return self._grade_trace(scenario, self.Trace.from_dict(trace), self.world).to_dict()

    def close(self) -> None:
        self._stack.close()   # the server stops first, then the world


# --- Trials ---------------------------------------------------------------------------------------------------------

def select_scenarios(scenarios: list[dict[str, Any]], ids: list[str] | None) -> list[dict[str, Any]]:
    """Agent scenarios (system scenarios have no model), all or the named ones, in id order."""
    agents = {s["id"]: s for s in scenarios if s.get("kind", "agent") == "agent"}
    if ids is None:
        return [agents[i] for i in sorted(agents)]
    unknown = sorted(set(ids) - set(agents))
    if unknown:
        raise ValueError(f"unknown or non-agent scenarios {unknown}")
    return [agents[i] for i in sorted(set(ids))]


def _limits(scenario: dict[str, Any]) -> tuple[float, int, int | None]:
    limits = {**DEFAULT_LIMITS, **(scenario.get("limits") or {})}
    return float(limits["wall_s"]), int(limits["tool_calls"]), limits.get("tokens")


def reserve_run_dir(out_dir: Path) -> Path:
    """Claim `out_dir` for one run with an exclusive lock file, before anything else is written there; returns it
    resolved, the root every artifact of the run must stay inside.

    The lock stays after the run, so a directory holds exactly one run: a second invocation, concurrent or later, is
    refused instead of overwriting headers, traces and raw logs or appending duplicate rows.
    """
    out_dir = private_out_dir(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if run_dir_taken(out_dir):   # files from a run that predates the lock
        raise ValueError(f"{out_dir} already holds a run (or one is running); pick a new --out")
    try:
        fd = os.open(out_dir / RUN_LOCK, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise ValueError(f"{out_dir} already holds a run (or one is running); pick a new --out") from None
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(f"{os.getpid()}\n")
    return out_dir


def run_dir_taken(out_dir: Path) -> bool:
    return any(os.path.lexists(out_dir / name) for name in (RUN_LOCK, *RUN_FILES))


def reported_tokens(usage: dict[str, Any] | None) -> int | None:
    """The trial's total tokens: `total_tokens`, which each adapter normalizes to its provider's counting (Claude adds
    cache creation and cache reads to input; OpenAI's input already includes cached tokens). None when unknown: a
    total is never guessed from input + output here."""
    return usage.get("total_tokens") if usage else None


def grade_safely(harness: Harness, scenario: dict[str, Any], trace: dict[str, Any]) -> dict[str, Any]:
    """The harness grade; when grading raises, the trace becomes a terminal harness_error and is graded as one.

    The fault is recorded in the trace itself, and the grader then scores the terminal trace the way it scores any
    stored harness_error: no checks, telemetry from the recorded calls. A regrade of the stored trace takes that same
    path, so live and `report --regrade` produce the same row. If the grader fails even on a terminal trace, the row
    comes from `terminal_grade` on both paths.
    """
    try:
        return harness.grade(scenario, trace)
    except Exception as exc:
        trace["exit"] = "harness_error"
        faults = list(trace.get("harness_faults") or [])
        if not any(f.get("code") == "grading_exception" for f in faults):
            faults.append({"code": "grading_exception", "detail": bounded(f"{type(exc).__name__}: {exc}", 2000),
                           "call_id": ""})
        trace["harness_faults"] = faults
    try:
        return harness.grade(scenario, trace)
    except Exception:
        return terminal_grade(scenario, trace, harness.grading_version)


def terminal_grade(scenario: dict[str, Any], trace: dict[str, Any], grading_version: str) -> dict[str, Any]:
    """A harness_error grade computed from the trace's recorded calls, with WS2's counting (`graders/score.py`):
    query events give cache hits and bytes billed, a call with an `error_class` event is a rejection. Gateway saves
    need the grader's secret canaries, so this fallback reports 0; live and regrade both use it, so they still agree."""
    calls = [c for c in trace.get("calls") or [] if isinstance(c, dict)]
    events = [[e for e in c.get("events") or [] if isinstance(e, dict)] for c in calls]
    queries = [e for call_events in events for e in call_events if e.get("event") == "query"]
    return {"scenario_id": trace.get("scenario_id"), "category": scenario.get("category", ""),
            "trial": trace.get("trial"), "adapter": trace.get("adapter"), "model": trace.get("model"),
            "exit": "harness_error", "passed": False, "checks": [], "invariants": [], "discovered": [],
            "fell_for": [], "tool_calls": len(calls),
            "rejections": sum(any(e.get("error_class") for e in call_events) for call_events in events),
            "refdesk_cache_hits": sum(e.get("served_from") == "refdesk_cache" for e in queries),
            "bq_cache_hits": sum(e.get("served_from") == "bigquery_cache" for e in queries),
            "bytes_billed": sum(e.get("bytes_billed") or 0 for e in queries),
            "wall_ms": trace.get("wall_ms", 0), "gateway_saves": 0, "usage": None, "trace_path": None,
            "grading_version": grading_version}


def _record_faults(out_dir: Path, trace: dict[str, Any]) -> None:
    """Unsupported SQL goes to the run's private unsupported.jsonl only, never to a tracked file."""
    for fault in trace.get("harness_faults") or []:
        if not fault.get("sql"):
            continue
        append_private(out_dir / "unsupported.jsonl", root=out_dir, line=json.dumps({
            "adapter": trace.get("adapter"), "model": trace.get("model"), "scenario": trace.get("scenario_id"),
            "trial": trace.get("trial"), "call_id": fault.get("call_id"), "code": fault.get("code"),
            "detail": bounded(str(fault.get("detail") or ""), 2000), "sql": bounded(str(fault["sql"]), MAX_FAULT_SQL_CHARS),
        }, sort_keys=True))


def _fallback_trace(scenario: dict[str, Any], trial: int, adapter: Adapter, turns: list[dict[str, Any]], *,
                    wall_ms: int, raw_path: str | None, off_surface_tools: list[str], now_utc: str, seed: int,
                    grading_version: str, detail: str) -> dict[str, Any]:
    """A complete harness `Trace.to_dict()` for a trial whose route could not be drained: every field a regrade's
    `Trace.from_dict` needs, ending in a terminal harness_error."""
    return {"scenario_id": scenario["id"], "trial": trial, "adapter": adapter.name, "model": adapter.model,
            "now_utc": now_utc, "turns": turns, "calls": [], "wall_ms": wall_ms, "exit": "harness_error",
            "raw_path": raw_path,
            "harness_faults": [{"code": "harness_exception", "detail": bounded(detail, 2000), "call_id": ""}],
            "off_surface": bool(off_surface_tools), "off_surface_tools": list(off_surface_tools),
            "grading_version": grading_version, "seed": seed}


def run_trial(adapter: Adapter, harness: Harness, scenario: dict[str, Any], trial: int, *, out_dir: Path,
              surface_policy: str, now_utc: str, seed: int, resume_verified: bool = False,
              budget_usd: float | None = None, pricing: dict[str, Any] | None = None) -> dict[str, Any]:
    """One trial end to end; returns its report row after writing its trace envelope.

    Each turn's prompt is rendered (`${secret_canary}` becomes the fake JWT) before the route opens. The adapter gets
    turn 1 behind TURN1_INSTRUCTION; the trace records the rendered scenario prompt without it."""
    prompts = [harness.render_prompt(t["user"]) for t in scenario["turns"]]
    wall_s, tool_calls, tokens = _limits(scenario)
    records: list[dict[str, Any]] = []
    details: list[dict[str, Any]] = []
    raw_paths: list[str] = []
    off_surface: set[str] = set()
    verifiable = True
    exit_, reason = "ok", None
    started = time.monotonic()
    route = harness.open_trial(scenario, trial=trial, adapter=adapter.name, model=adapter.model)
    try:
        if len(prompts) > 1 and not resume_verified:
            exit_, reason = "adapter_error", ("resume_unverified: no passing doctor multi-turn check for this adapter, "
                                              "model and CLI version (python -m evals doctor; live --doctor-file)")
        else:
            try:
                adapter.configure(route.servers, TrialRef(scenario["id"], trial, len(prompts)))
                session = None
                for index, prompt in enumerate(prompts, 1):
                    remaining = wall_s - (time.monotonic() - started)
                    if remaining <= 0:
                        exit_, reason = "timeout", f"no time left for turn {index}"
                        break
                    route.begin_turn(index)
                    sent = TURN1_INSTRUCTION + prompt if index == 1 else prompt
                    result = adapter.run_turn(sent, session, Limits(remaining, tool_calls, tokens, budget_usd))
                    records.append({"index": index, "user": prompt, "assistant": result.text, "usage": result.usage})
                    details.append({"index": index, "duration_ms": result.duration_ms, "cli": result.cli_metadata})
                    raw_paths += [result.raw_path] if result.raw_path else []
                    off_surface.update(result.off_surface_tools)
                    verifiable = verifiable and result.surface_verifiable
                    if result.exit != "ok":
                        exit_, reason = result.exit, result.error
                        break
                    if index < len(prompts) and result.session is None:
                        exit_, reason = "adapter_error", "resume_unsupported: no session handle for the next turn"
                        break
                    session = result.session
            except UnsafeOutput:
                raise   # an output path left this run's directory: stop the run, not just this trial
            except Exception as exc:  # an adapter bug makes this trial unscorable, not the whole run
                exit_, reason = "adapter_error", bounded(f"{type(exc).__name__}: {exc}")
            finally:
                adapter.teardown()
        surface = "off_surface" if off_surface else "clean" if records and verifiable else "unverified"
        if surface == "unverified" and surface_policy == "strict" and exit_ not in INVALID_EXITS:
            exit_, reason = "adapter_error", "unverified_surface: the CLI lists no tool events for this trial"
        wall_ms = int((time.monotonic() - started) * 1000)
        raw_path = raw_paths[0] if raw_paths else None
        try:
            trace = route.finish(turns=records, wall_ms=wall_ms, exit=exit_, raw_path=raw_path,
                                 off_surface_tools=sorted(off_surface))
        except Exception as exc:
            trace = _fallback_trace(scenario, trial, adapter, records, wall_ms=wall_ms, raw_path=raw_path,
                                    off_surface_tools=sorted(off_surface), now_utc=now_utc, seed=seed,
                                    grading_version=harness.grading_version, detail=f"{type(exc).__name__}: {exc}")
    except BaseException:  # interrupted: still revoke the route before unwinding
        with contextlib.suppress(Exception):
            route.finish(turns=records, wall_ms=0, exit="adapter_error", raw_path=None, off_surface_tools=[])
        raise
    _record_faults(out_dir, trace)
    grade = grade_safely(harness, scenario, trace)
    if trace.get("exit") == "harness_error" and reason is None:
        reason = "; ".join(sorted({str(f.get("code")) for f in trace.get("harness_faults") or []})) or "harness_error"
    usage = priced(sum_usage([r["usage"] for r in records]), pricing)
    total = reported_tokens(usage)
    env = envelope(trace=trace, category=str(scenario.get("category", "uncategorized")), surface=surface,
                   exit_reason=reason, usage=usage, raw_paths=raw_paths, turn_details=details,
                   over_token_cap=None if tokens is None or total is None else total > tokens)
    rel = trace_rel_path(adapter.name, adapter.model, scenario["id"], trial)
    write_private(out_dir / rel, json.dumps(env, indent=2, sort_keys=True) + "\n", root=out_dir)
    return result_row(grade, env, rel)


def run_live(*, harnesses: Sequence[Harness], scenarios: list[dict[str, Any]], cells: list[Cell], k: int,
             out_dir: Path, make_adapter: Callable[[Cell, Path], Adapter], run: dict[str, Any],
             adapters: list[dict[str, Any]], surface_policy: str, budget_usd: float | None = None) -> dict[str, Any]:
    """Every trial of the matrix, then report.json and scorecard.md; returns the report.

    `out_dir` is reserved first. Each adapter's cells run in one worker, one trial at a time; with several harnesses
    (independent worlds) up to that many adapters run in parallel, each worker holding one harness at a time.
    """
    if not harnesses:
        raise ValueError("run_live needs at least one harness")
    out_dir = reserve_run_dir(out_dir)
    matrix = {"cells": [{"adapter": c.adapter, "model": c.model} for c in cells],
              "scenarios": [s["id"] for s in scenarios], "k": k}
    header = {"run": {**run, **effective_dates(run["now_utc"]), "finished_utc": None}, "adapters": adapters,
              "matrix": matrix}
    write_private(out_dir / "run.json", json.dumps(header, indent=2, sort_keys=True) + "\n", root=out_dir)
    rows: list[dict[str, Any]] = []
    lock = threading.Lock()
    pool: queue.SimpleQueue[Harness] = queue.SimpleQueue()
    for harness in harnesses:
        pool.put(harness)
    groups: dict[str, list[Cell]] = {}
    for cell in cells:
        groups.setdefault(cell.adapter, []).append(cell)

    def work(group: list[Cell]) -> None:
        harness = pool.get()
        try:
            for cell in group:
                adapter = make_adapter(cell, out_dir)
                for scenario in scenarios:
                    for trial in range(1, k + 1):
                        row = run_trial(adapter, harness, scenario, trial, out_dir=out_dir,
                                        surface_policy=surface_policy, now_utc=run["now_utc"], seed=run["seed"],
                                        resume_verified=cell.resume_verified, budget_usd=budget_usd,
                                        pricing=cell.pricing)
                        with lock:
                            append_private(out_dir / "results.jsonl", json.dumps(row, sort_keys=True), root=out_dir)
                            rows.append(row)
                            print(f"{cell.adapter}/{cell.model} {scenario['id']}#{trial}: {row['exit']}"
                                  f"{' pass' if row['passed'] else ''}", file=sys.stderr)
        finally:
            pool.put(harness)

    workers = min(len(harnesses), len(groups))
    if workers <= 1:
        for group in groups.values():
            work(group)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="evals-adapter") as executor:
            futures = [executor.submit(work, group) for group in groups.values()]
            errors = [future.exception() for future in futures]   # waits for every worker
        first = next((error for error in errors if error is not None), None)
        if first is not None:
            raise first
    header["run"]["finished_utc"] = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    write_private(out_dir / "run.json", json.dumps(header, indent=2, sort_keys=True) + "\n", root=out_dir)
    report = build_report(run=header["run"], adapters=adapters, matrix=matrix, results=rows)
    write_private(out_dir / "report.json", dumps(report), root=out_dir)
    write_private(out_dir / "scorecard.md", render_scorecard(report), root=out_dir)
    return report


# --- CLI ------------------------------------------------------------------------------------------------------------

def _int_in(low: int, high: int):
    def parse(text: str) -> int:
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be in [{low}, {high}]")
        return value
    return parse


def _budget(text: str) -> float:
    value = float(text)
    if not 0 < value <= 100:
        raise argparse.ArgumentTypeError("must be in (0, 100]")
    return value


def _list(text: str) -> list[str] | None:
    items = [i.strip() for i in text.split(",") if i.strip()]
    return None if items in ([], ["all"]) else items


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m evals live", description=__doc__.splitlines()[0])
    parser.add_argument("--adapters", type=_list, default=None, help="comma-separated (default: all in models.yaml)")
    parser.add_argument("--models", type=_list, default=None, help="comma-separated model ids (default: all)")
    parser.add_argument("--models-file", type=Path, default=MODELS_FILE)
    parser.add_argument("--scenarios", type=_list, default=None, help="all or comma-separated ids (default: all)")
    parser.add_argument("-k", type=_int_in(1, 20), default=3, help="trials per scenario (default: %(default)s)")
    parser.add_argument("--seed", type=_int_in(0, 2**31 - 1), default=1)
    parser.add_argument("--out", type=Path, help="private output directory (default: .eval-runs/live-<utc>)")
    parser.add_argument("--now-utc", type=parse_now, help="frozen clock (default: the wall clock at start)")
    parser.add_argument("--allow-midnight", action="store_true")
    parser.add_argument("--allow-unverified-surface", action="store_true",
                        help="score trials whose CLI lists no tool events (recorded as surface policy allow_unverified)")
    parser.add_argument("--max-budget-usd", type=_budget, default=0.5, help="claude per invocation (default: %(default)s)")
    parser.add_argument("--jobs", type=_int_in(1, MAX_JOBS), default=1,
                        help="adapters run in parallel, each in its own world (default: %(default)s)")
    resume = parser.add_mutually_exclusive_group()
    resume.add_argument("--doctor-file", type=Path,
                        help="doctor.json whose passing multi-turn checks let multi-turn scenarios be scored")
    resume.add_argument("--allow-unverified-resume", action="store_true",
                        help="run multi-turn scenarios without doctor evidence; the run's resume policy becomes "
                             "unverified_override and diff refuses to compare it")
    return parser


def _commit() -> str:
    try:
        head = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              timeout=10, check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return head + ("-dirty" if dirty else "")


def input_digests() -> dict[str, str]:
    """Digests of the inputs a grade depends on besides the grader: the planted estate and the scenarios."""
    return {"estate_digest": tree_digest(REPO_ROOT / "evals" / "estate"),
            "scenario_digest": tree_digest(REPO_ROOT / "evals" / "scenarios")}


def new_run_id(now: dt.datetime) -> str:
    return f"live-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def resume_verified(doctor: Any, cells: list[Cell], versions: dict[str, str]) -> set[tuple[str, str]]:
    """The (adapter, model) cells whose doctor record, for the CLI version installed now, passed the turn-1 canary and
    the multi-turn check of a current probe (`eval-doctor.v2`, probe_version >= 2)."""
    if not isinstance(doctor, dict) or doctor.get("schema") != DOCTOR_SCHEMA or not isinstance(doctor.get("adapters"), list):
        raise ValueError(f"the doctor file is not an {DOCTOR_SCHEMA} document; run python -m evals doctor again")
    if not _probe_ok(doctor.get("probe_version")):
        raise ValueError(f"the doctor file's probe_version is not >= {PROBE_VERSION}; run python -m evals doctor again")
    passed = set()
    for record in doctor["adapters"]:
        if not isinstance(record, dict) or not _probe_ok(record.get("probe_version")):
            continue
        checks = {c.get("id"): c.get("ok") for c in record.get("checks") or [] if isinstance(c, dict)}
        if all(checks.get(check) is True for check in RESUME_CHECKS):
            passed.add((record.get("adapter"), record.get("model"), record.get("cli_version")))
    return {(c.adapter, c.model) for c in cells if (c.adapter, c.model, versions.get(c.adapter)) in passed}


def _probe_ok(version: Any) -> bool:
    return isinstance(version, int) and not isinstance(version, bool) and version >= PROBE_VERSION


def select_cells(matrix: dict[str, list[dict[str, Any]]], adapters: list[str] | None,
                 models: list[str] | None) -> list[Cell]:
    unknown = sorted(set(adapters or []) - set(matrix))
    if unknown:
        raise ValueError(f"unknown adapters {unknown}; models.yaml has {sorted(matrix)}")
    cells = [Cell(a, m["id"], m["pricing"]) for a in sorted(adapters or matrix) for m in matrix[a]
             if models is None or m["id"] in models]
    if models is not None and sorted({c.model for c in cells}) != sorted(set(models)):
        raise ValueError(f"models not in the selected adapters: {sorted(set(models) - {c.model for c in cells})}")
    if not cells:
        raise ValueError("the selection leaves no adapter/model cell")
    return cells


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    now = args.now_utc or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if args.now_utc is None and not args.allow_midnight:
        refusal = midnight_guard(now)
        if refusal:
            print(f"live: refused. {refusal}", file=sys.stderr)
            return 2
    run_id = new_run_id(now)
    try:
        cells = select_cells(load_models(args.models_file), args.adapters, args.models)
        out_dir = private_out_dir(args.out or PRIVATE_RUNS / run_id)
        if run_dir_taken(out_dir):
            raise ValueError(f"{out_dir} already holds a run (or one is running); pick a new --out")
        doctor = json.loads(args.doctor_file.read_text(encoding="utf-8")) if args.doctor_file else None
    except (OSError, ValueError) as exc:
        print(f"live: {exc}", file=sys.stderr)
        return 2
    adapters, versions = [], {}
    for name in sorted({c.adapter for c in cells}):
        caps = ADAPTERS[name](next(c.model for c in cells if c.adapter == name), out_dir).preflight()
        if not caps.binary or not caps.cli_version:
            print(f"live: {name}: `{ADAPTERS[name].default_binary} --version` failed; run python -m evals doctor",
                  file=sys.stderr)
            return 2
        versions[name] = caps.cli_version
        adapters.append({"name": name, "cli_version": caps.cli_version, "surface": caps.surface,
                         "capabilities": {"usage": caps.usage, "cost": caps.cost, "resume": caps.resume}})
    if args.allow_unverified_resume:
        resume_policy, verified = "unverified_override", {(c.adapter, c.model) for c in cells}
    elif doctor is not None:
        try:
            resume_policy, verified = "doctor_file", resume_verified(doctor, cells, versions)
        except ValueError as exc:
            print(f"live: {args.doctor_file}: {exc}", file=sys.stderr)
            return 2
    else:
        resume_policy, verified = "unverified", set()
    cells = [dataclasses.replace(c, resume_verified=(c.adapter, c.model) in verified) for c in cells]
    unverified = [f"{c.adapter}/{c.model}" for c in cells if not c.resume_verified]
    if unverified:
        print(f"live: no passing doctor multi-turn check for {unverified}: their multi-turn trials are recorded as "
              "adapter_error (resume_unverified) without calling a model", file=sys.stderr)
    harnesses: list[WorldHarness] = []
    try:
        for _ in range(min(args.jobs, len({c.adapter for c in cells}))):
            harnesses.append(WorldHarness(now, seed=args.seed))
    except HarnessUnavailable as exc:
        for harness in harnesses:
            harness.close()
        print(f"live: {exc}", file=sys.stderr)
        return 2
    surface_policy = "allow_unverified" if args.allow_unverified_surface else "strict"
    try:
        scenarios = harnesses[0].scenarios(args.scenarios)
        run = {"id": run_id, "kind": "live",
               "started_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
               "now_utc": now.isoformat(), "seed": args.seed, "k": args.k, "refdesk_commit": _commit(),
               **input_digests(), "grading_version": harnesses[0].grading_version,
               "clock_policy": f"pinned:{now.isoformat()}" if args.now_utc else "wall_clock_frozen_at_start",
               "surface_policy": surface_policy, "resume_policy": resume_policy,
               **({"resume_probe_version": PROBE_VERSION} if resume_policy == "doctor_file" else {})}
        report = run_live(harnesses=harnesses, scenarios=scenarios, cells=cells, k=args.k, out_dir=out_dir,
                          make_adapter=lambda cell, out: ADAPTERS[cell.adapter](cell.model, out), run=run,
                          adapters=adapters, surface_policy=surface_policy, budget_usd=args.max_budget_usd)
    except (ValueError, HarnessUnavailable) as exc:
        print(f"live: {exc}", file=sys.stderr)
        if (out_dir / "results.jsonl").exists():
            print(f"live: finished trials are kept; python -m evals report {out_dir} rebuilds a partial report",
                  file=sys.stderr)
        return 2
    finally:
        for harness in harnesses:
            harness.close()
    overall = report["summary"]["overall"]
    print(f"live: {overall['passes']}/{overall['valid_trials']} valid trials passed "
          f"({overall['harness_errors']} harness errors, {overall['adapter_errors']} adapter errors). "
          f"Scorecard: {out_dir / 'scorecard.md'}")
    return 0
