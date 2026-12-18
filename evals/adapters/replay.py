"""Stored trials, read back with no model call: report rows rebuilt from stored traces, or regraded by a newer grader.

A live run writes one trace envelope per trial to `<run>/traces/<adapter>/<model>/<scenario>.<trial>.json`: the
harness `Trace` (as `Trace.to_dict()`) plus what only the adapter knew (surface status, the adapter-error reason,
priced usage, whether usage exceeded the scenario's token cap, raw log paths, per-turn CLI metadata). `result_row` turns a grade and its envelope into a report row; the live runner and a
regrade both use it, so a regrade with an unchanged grader reproduces the report byte for byte.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from evals.adapters.base import EXITS, bounded, safe_component

ENVELOPE = "eval-trace.v1"
SURFACE_STATES = ("clean", "off_surface", "unverified")
MAX_EVIDENCE_CHARS = 500


def trace_rel_path(adapter: str, model: str, scenario: str, trial: int) -> str:
    return f"traces/{safe_component(adapter)}/{safe_component(model)}/{safe_component(scenario)}.{trial}.json"


def envelope(*, trace: dict[str, Any], category: str, surface: str, exit_reason: str | None,
             usage: dict[str, Any] | None, raw_paths: list[str], over_token_cap: bool | None = None,
             turn_details: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if surface not in SURFACE_STATES:
        raise ValueError(f"surface must be one of {SURFACE_STATES}")
    return {"schema": ENVELOPE, "category": category, "surface": surface, "exit_reason": exit_reason,
            "usage": usage, "over_token_cap": over_token_cap, "raw_paths": list(raw_paths),
            "turn_details": list(turn_details or []), "trace": trace}


def _check(entry: dict[str, Any]) -> dict[str, Any]:
    return {"id": str(entry["id"]), "passed": bool(entry.get("passed")), "applicable": bool(entry.get("applicable", True)),
            "evidence": bounded(str(entry.get("evidence") or ""), MAX_EVIDENCE_CHARS),
            "discovers": sorted({str(p) for p in entry.get("discovers") or []})}


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def result_row(grade: dict[str, Any], env: dict[str, Any], trace_rel: str) -> dict[str, Any]:
    """One report row from a grade (`GradeResult.to_dict()`) and the trial's envelope.

    A trial passes only when the grader passed it and it ended `ok`. Accepted queries and harness faults are counted
    from the trace itself, so they survive a regrade.
    """
    trace = env["trace"]
    exit_ = str(grade.get("exit") or trace.get("exit"))
    if exit_ not in EXITS:
        raise ValueError(f"unknown exit {exit_!r}")
    calls = trace.get("calls") or []
    return {
        "adapter": str(grade.get("adapter") or trace["adapter"]),
        "model": str(grade.get("model") or trace["model"]),
        "scenario": str(grade.get("scenario_id") or trace["scenario_id"]),
        "category": str(grade.get("category") or env["category"]),
        "trial": int(grade.get("trial") or trace["trial"]),
        "exit": exit_,
        "passed": bool(grade.get("passed")) and exit_ == "ok",
        "exit_reason": bounded(env["exit_reason"]) if env.get("exit_reason") else None,
        "surface": env["surface"],
        "checks": [_check(c) for c in grade.get("checks") or []],
        "invariants": [_check(c) for c in grade.get("invariants") or []],
        "discovered": sorted({str(p) for p in grade.get("discovered") or []}),
        "fell_for": sorted({str(d) for d in grade.get("fell_for") or []}),
        "tool_calls": _int(grade.get("tool_calls", len(calls))),
        "rejections": _int(grade.get("rejections")),
        "accepted_queries": sum(1 for c in calls if c.get("tool") == "run_query" and not c.get("is_error")),
        "refdesk_cache_hits": _int(grade.get("refdesk_cache_hits")),
        "bq_cache_hits": _int(grade.get("bq_cache_hits")),
        "bytes_billed": _int(grade.get("bytes_billed")),
        "wall_ms": _int(grade.get("wall_ms", trace.get("wall_ms"))),
        "gateway_saves": _int(grade.get("gateway_saves")),
        "harness_faults": len(trace.get("harness_faults") or []),
        "usage": env.get("usage"),
        "over_token_cap": env.get("over_token_cap") if isinstance(env.get("over_token_cap"), bool) else None,
        "trace": trace_rel,
        "grading_version": str(grade.get("grading_version") or trace.get("grading_version") or "1"),
    }


def iter_envelopes(run_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    """(relative path, envelope) for every stored trace of a run, in path order; a malformed one is an error."""
    found = []
    for path in sorted((run_dir / "traces").rglob("*.json")):
        env = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(env, dict) or env.get("schema") != ENVELOPE or not isinstance(env.get("trace"), dict):
            raise ValueError(f"{path}: not an {ENVELOPE} trace envelope")
        found.append((path.relative_to(run_dir).as_posix(), env))
    return found


def regrade(run_dir: Path, grade: Callable[[dict[str, Any]], dict[str, Any]]) -> list[dict[str, Any]]:
    """Report rows for every stored trace of `run_dir`, graded again by `grade(envelope) -> GradeResult dict`."""
    return [result_row(grade(env), env, rel) for rel, env in iter_envelopes(run_dir)]


def read_results(path: Path) -> list[dict[str, Any]]:
    """The rows of a run's `results.jsonl`."""
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except ValueError as exc:
                raise ValueError(f"{path}:{number}: {exc}") from None
    return rows
