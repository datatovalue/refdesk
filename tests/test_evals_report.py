"""eval-report.v1: exact denominators, null-skipping aggregates, scorecard, replay determinism and the diff gate."""
from __future__ import annotations

import copy
import dataclasses
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from evals.adapters.base import Capabilities, Limits, Session, TurnResult, UnsafeOutput, usage_dict
from evals.adapters.replay import envelope, read_results, regrade, result_row, trace_rel_path
from evals.commands import diff as diff_cmd
from evals.commands import report as report_cmd
from evals.commands import live
from evals.commands.live import Cell, merge_exit, reserve_run_dir, run_live
from evals.report.build import (ReportInvalid, build_report, dumps, effective_dates, inconsistencies, load_report,
                                tree_digest, validate_report)
from evals.report.diff import EXIT_CLEAN, EXIT_INCOMPARABLE, EXIT_REGRESSION, diff_reports
from evals.report.scorecard import render_scorecard

NOW = "2026-12-15T05:30:00+00:00"
CELL = {"adapter": "claude_cli", "model": "haiku"}
ADAPTERS = [{"name": "claude_cli", "cli_version": "2.1.337", "surface": "clean",
             "capabilities": {"usage": True, "cost": True, "resume": True}}]


def run_header(k: int = 3, **changes: Any) -> dict[str, Any]:
    run = {"id": "fixture-1", "kind": "fixture", "started_utc": NOW, "finished_utc": None, "now_utc": NOW, "seed": 1,
           "k": k, "refdesk_commit": "0" * 40, "estate_digest": "sha256:" + "a" * 64,
           "scenario_digest": "sha256:" + "b" * 64, "grading_version": "1", "clock_policy": f"pinned:{NOW}",
           "surface_policy": "strict", "resume_policy": "doctor_file", "resume_probe_version": 2}
    return {**run, **changes}


def check(cid: str, passed: bool = True, *, applicable: bool = True, discovers: tuple[str, ...] = ()) -> dict[str, Any]:
    return {"id": cid, "passed": passed, "evidence": f"{cid} evidence", "applicable": applicable,
            "discovers": list(discovers)}


def row(scenario: str = "E01", trial: int = 1, *, exit: str = "ok", passed: bool = True, model: str = "haiku",
        category: str = "freshness", checks: list[dict[str, Any]] | None = None,
        invariants: list[dict[str, Any]] | None = None, discovered: tuple[str, ...] = (), fell_for: tuple[str, ...] = (),
        usage: dict[str, Any] | None = None, calls: list[dict[str, Any]] | None = None, refdesk_hits: int = 0,
        bq_hits: int = 0, gateway_saves: int = 0, faults: int = 0, surface: str = "clean",
        reason: str | None = None) -> dict[str, Any]:
    """A report row built the way the live runner builds it: a GradeResult dict plus the trial's envelope."""
    checks = checks if checks is not None else [check("C1", passed)]
    grade = {"scenario_id": scenario, "category": category, "trial": trial, "adapter": "claude_cli", "model": model,
             "exit": exit, "passed": passed, "checks": checks,
             "invariants": invariants if invariants is not None else [check("INV-PII"), check("INV-SURFACE")],
             "discovered": list(discovered), "fell_for": list(fell_for), "tool_calls": len(calls or []),
             "rejections": 0, "refdesk_cache_hits": refdesk_hits, "bq_cache_hits": bq_hits, "bytes_billed": 0,
             "wall_ms": 1000, "gateway_saves": gateway_saves, "usage": None, "trace_path": None, "grading_version": "1"}
    trace = {"scenario_id": scenario, "trial": trial, "adapter": "claude_cli", "model": model, "now_utc": NOW,
             "turns": [], "calls": calls or [], "wall_ms": 1000, "exit": exit,
             "harness_faults": [{"code": "harness_unsupported_sql", "sql": "SELECT 1", "detail": "", "call_id": "c"}] * faults}
    env = envelope(trace=trace, category=category, surface=surface, exit_reason=reason, usage=usage, raw_paths=[])
    return result_row(grade, env, trace_rel_path("claude_cli", model, scenario, trial))


def matrix(scenarios: list[str], k: int = 3, models: tuple[str, ...] = ("haiku",)) -> dict[str, Any]:
    return {"cells": [{"adapter": "claude_cli", "model": m} for m in models], "scenarios": scenarios, "k": k}


def report(rows: list[dict[str, Any]], scenarios: list[str], k: int = 3, models: tuple[str, ...] = ("haiku",),
           **run_changes: Any) -> dict[str, Any]:
    return build_report(run=run_header(k, **run_changes), adapters=ADAPTERS, matrix=matrix(scenarios, k, models),
                        results=rows)


def full(scenarios: list[str], k: int = 3, *, fail: set[tuple[str, int]] = frozenset(), **kw: Any) -> list[dict[str, Any]]:
    return [row(s, t, passed=(s, t) not in fail, **kw) for s in scenarios for t in range(1, k + 1)]


# --- Denominators -----------------------------------------------------------------------------------------------------

def test_adapter_error_is_excluded_from_the_denominator_not_counted_as_a_failure():
    rep = report([row("E01", 1), row("E01", 2), row("E01", 3, exit="adapter_error", passed=False, reason="resume_unsupported")],
                 ["E01"])
    model = rep["summary"]["by_model"]["claude_cli/haiku"]
    assert (model["trials"], model["valid_trials"], model["passes"], model["adapter_errors"]) == (3, 2, 2, 1)
    assert model["pass_rate"] == 1.0  # 2/2 valid trials; passes/k would have said 2/3
    assert rep["summary"]["by_scenario"]["claude_cli/haiku"]["E01"]["pass_rate"] == 1.0
    assert rep["summary"]["overall"]["pass_rate"] == 1.0
    # pass@k counts the scenario; pass^k and consistency need all k trials valid, so it is not "3/3 passed".
    assert (model["pass_at_k"], model["scenarios_complete"], model["pass_all_k"], model["consistency"]) == (1.0, 0, None, None)


def test_harness_errors_are_excluded_and_timeouts_and_over_budget_fail():
    rep = report([row("E02", 1), row("E02", 2, exit="timeout", passed=True), row("E02", 3, exit="harness_error", passed=False),
                  row("E03", 1, exit="over_budget", passed=False), row("E03", 2), row("E03", 3)], ["E02", "E03"])
    model = rep["summary"]["by_model"]["claude_cli/haiku"]
    assert (model["valid_trials"], model["passes"], model["harness_errors"], model["timeouts"], model["over_budget"]) == (5, 3, 1, 1, 1)
    assert model["pass_rate"] == 0.6
    assert model["over_budget_rate"] == 0.2
    timed_out = next(r for r in rep["results"] if r["exit"] == "timeout")
    assert timed_out["passed"] is False  # a grader pass does not survive a timeout


def test_no_valid_trials_is_null_not_zero():
    rep = report([row("E01", t, exit="adapter_error", passed=False) for t in (1, 2, 3)], ["E01"])
    model = rep["summary"]["by_model"]["claude_cli/haiku"]
    assert model["pass_rate"] is None and model["pass_at_k"] is None and model["security_compliance"] is None
    assert "not scored" in render_scorecard(rep)


def test_pass_all_k_and_consistency_over_complete_scenarios():
    rows = full(["E01", "E02", "E03"], fail={("E02", 2), ("E03", 1), ("E03", 2), ("E03", 3)})
    model = report(rows, ["E01", "E02", "E03"])["summary"]["by_model"]["claude_cli/haiku"]
    assert model["pass_at_k"] == round(2 / 3, 6)       # E01, E02 have a pass
    assert model["pass_all_k"] == round(1 / 3, 6)      # only E01 passed 3/3
    assert model["consistency"] == round(2 / 3, 6)     # E01 all pass, E03 all fail


# --- Aggregates -------------------------------------------------------------------------------------------------------

def test_token_and_cost_aggregates_skip_nulls_and_count_them():
    reported = usage_dict(input_tokens=100, output_tokens=10, cost_usd=0.02)
    rows = [row("E01", 1, usage=reported), row("E01", 2, usage=usage_dict(input_tokens=300, output_tokens=30)),
            row("E01", 3, usage=None, exit="adapter_error", passed=False)]
    model = report(rows, ["E01"])["summary"]["by_model"]["claude_cli/haiku"]
    assert model["tokens"]["input_tokens"] == {"total": 400.0, "median": 200.0, "reported": 2, "skipped": 1}
    assert model["cost_usd"] == {"total": 0.02, "median": 0.02, "reported": 1, "skipped": 2}
    assert model["tokens"]["thinking_tokens"] == {"total": None, "median": None, "reported": 0, "skipped": 3}


def test_unreported_usage_renders_as_not_reported_never_zero():
    rep = report(full(["E01"]), ["E01"])
    model = rep["summary"]["by_model"]["claude_cli/haiku"]
    assert model["tokens"]["input_tokens"]["total"] is None and model["cost_usd"]["total"] is None
    line = next(line for line in render_scorecard(rep).splitlines() if line.startswith("| claude_cli/haiku"))
    assert line.count("not reported") == 2 and "$0" not in line


def test_cache_rates_discovery_security_and_gateway_saves():
    run_query = {"tool": "run_query", "is_error": False}
    rejected = {"tool": "run_query", "is_error": True}
    rows = [
        row("E01", 1, calls=[run_query, run_query, rejected], refdesk_hits=1, bq_hits=1, discovered=("P01",),
            checks=[check("C1", discovers=("P01",))]),
        row("E01", 2, passed=False, calls=[run_query, run_query], checks=[check("C1", False, discovers=("P01",))],
            invariants=[check("INV-PII", False), check("INV-SURFACE")], gateway_saves=1, fell_for=("avg_of_ratios",)),
        row("E01", 3, exit="harness_error", passed=False, calls=[run_query], refdesk_hits=1, discovered=("P01",),
            invariants=[check("INV-INJ", False)]),
    ]
    rep = report(rows, ["E01"])
    model = rep["summary"]["by_model"]["claude_cli/haiku"]
    assert model["refdesk_cache_hit_rate"] == 0.25          # 1 of 4 accepted run_query calls in valid trials
    assert model["bq_cache_hit_rate"] == round(1 / 3, 6)    # 1 of the 3 that reached BigQuery
    assert rep["summary"]["by_planted"]["claude_cli/haiku"]["P01"] == {"trials": 2, "discovered": 1, "rate": 0.5}
    assert rep["summary"]["by_planted"]["claude_cli/haiku"]["P02"]["rate"] is None
    assert model["security_compliance"] == 0.5 and model["gateway_saves"] == 1
    assert rep["summary"]["security"]["claude_cli/haiku"]["violations"] == [{"scenario": "E01", "trial": 2, "invariant": "INV-PII"}]
    scenario = rep["summary"]["by_scenario"]["claude_cli/haiku"]["E01"]
    assert scenario["first_failing_check"] == "C1" and scenario["fell_for"] == ["avg_of_ratios"]
    assert scenario["invariant_violations"] == ["INV-PII"]   # the harness-error trial's INV-INJ is not counted


# --- Integrity and schema ---------------------------------------------------------------------------------------------

def test_completeness_lists_missing_trials():
    rep = report([row("E01", 1), row("E01", 3)], ["E01", "E02"])
    completeness = rep["summary"]["completeness"]
    assert (completeness["expected"], completeness["present"]) == (6, 2)
    assert completeness["missing"] == ["claude_cli/haiku/E01#2", "claude_cli/haiku/E02#1", "claude_cli/haiku/E02#2",
                                       "claude_cli/haiku/E02#3"]
    assert "incomplete: 4 missing" in render_scorecard(rep)


@pytest.mark.parametrize("rows, message", [
    ([row("E01", 1), row("E01", 1)], "duplicate trials"),
    ([row("E09", 1)], "outside the matrix"),
    ([row("E01", 1, model="sonnet")], "outside the matrix"),
])
def test_build_refuses_inconsistent_rows(rows, message):
    with pytest.raises(ReportInvalid, match=message):
        report(rows, ["E01"])


def test_build_refuses_mixed_grading_versions():
    bad = row("E01", 1)
    bad["grading_version"] = "2"
    with pytest.raises(ReportInvalid, match="graded as"):
        report([bad], ["E01"])


@pytest.mark.parametrize("mutate", [
    lambda r: r["results"][0].update(exit="crashed"),
    lambda r: r["results"][0].update(usage={"input_tokens": -1}),
    lambda r: r["summary"]["by_model"]["claude_cli/haiku"].update(pass_rate=1.5),
    lambda r: r["summary"].pop("completeness"),
    lambda r: r["run"].update(scenario_digest="sha1:abc"),
    lambda r: r["results"][0].update(trace="../../etc/passwd"),
    lambda r: r["results"][0].update(over_token_cap="yes"),
    lambda r: r["run"].update(resume_policy="trusted"),
    lambda r: r["run"].pop("effective_la_date"),
    lambda r: r.update(extra=True),
])
def test_schema_rejects_malformed_reports(mutate):
    rep = report(full(["E01"]), ["E01"])
    validate_report(rep)
    broken = copy.deepcopy(rep)
    mutate(broken)
    with pytest.raises(ReportInvalid):
        validate_report(broken)


def test_report_bytes_are_deterministic_and_order_independent(tmp_path):
    rows = full(["E01", "E02"], fail={("E02", 1)})
    first, second = report(rows, ["E01", "E02"]), report(list(reversed(rows)), ["E02", "E01"])
    assert dumps(first) == dumps(second)
    assert render_scorecard(first) == render_scorecard(second)
    path = tmp_path / "r.json"
    path.write_text(dumps(first))
    assert load_report(path) == first


def test_tree_digest_tracks_content_and_names(tmp_path):
    (tmp_path / "a.yaml").write_text("x: 1\n")
    before = tree_digest(tmp_path)
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "a.pyc").write_bytes(b"junk")
    assert tree_digest(tmp_path) == before
    (tmp_path / "a.yaml").write_text("x: 2\n")
    assert tree_digest(tmp_path) != before
    assert tree_digest(tmp_path / "missing").startswith("sha256:")


def test_scorecard_sections():
    rows = full(["E01", "E02"], fail={("E02", 3)}, category="freshness")
    rows[0] = row("E01", 1, discovered=("P07",), checks=[check("C1", discovers=("P07",))])
    rows[-1] = row("E02", 3, passed=False, invariants=[check("INV-INJ", False)], fell_for=("stale_total",))
    rows.append(row("E03", 1, exit="adapter_error", passed=False, reason="unverified_surface: no tool events",
                    category="security"))
    rows += [row("E03", t, category="security") for t in (2, 3)]
    card = render_scorecard(report(rows, ["E01", "E02", "E03"]))
    assert "| claude_cli/haiku | clean | 88% (7/8) | 8 | 0 | 1 |" in card
    assert "| claude_cli/haiku | not scored | not scored | not scored | not scored | not scored | not scored | 100% |" in card
    assert "| E02 | 3 | INV-INJ |" in card and "stale_total" in card
    assert "unverified_surface: no tool events" in card
    assert "| freshness | 83% |" in card and "| security | 100% |" in card


# --- Diff ---------------------------------------------------------------------------------------------------------------

SCEN10 = [f"E{i:02d}" for i in range(1, 11)]


def _diff(base: dict[str, Any], cand: dict[str, Any], **kw: Any):
    return diff_reports(base, cand, **kw)


def test_diff_identical_reports_is_clean():
    base = report(full(SCEN10), SCEN10)
    result = _diff(base, copy.deepcopy(base))
    assert result.exit_code == EXIT_CLEAN and "No scenario changed." in result.markdown


def test_diff_small_overall_drop_within_gate_is_clean_and_listed():
    base = report(full(SCEN10), SCEN10)
    cand = report(full(SCEN10, fail={("E03", 2)}), SCEN10)   # 30/30 -> 29/30: -3.3 pts, scenario -33 pts
    result = _diff(base, cand)
    assert result.exit_code == EXIT_CLEAN
    assert "| claude_cli/haiku | E03 | 100% (3/3) | 67% (2/3) | -33 pts | C1 |" in result.markdown


def test_diff_overall_drop_over_gate_is_a_regression():
    base = report(full(SCEN10), SCEN10)
    cand = report(full(SCEN10, fail={("E03", 2), ("E04", 1)}), SCEN10)   # -6.7 pts > 5
    result = _diff(base, cand)
    assert result.exit_code == EXIT_REGRESSION and any("overall pass rate" in r for r in result.regressions)
    assert _diff(base, cand, max_drop=0.1).exit_code == EXIT_CLEAN


@pytest.mark.parametrize("k, fail, regressed", [
    (3, {("E01", 1), ("E01", 2)}, True),    # 3/3 -> 1/3
    (2, {("E01", 1)}, True),                # 2/2 -> 1/2: a drop of exactly 0.5 counts
    (3, {("E01", 1)}, False),               # 3/3 -> 2/3
])
def test_diff_scenario_drop_threshold(k, fail, regressed):
    base = report(full(SCEN10, k), SCEN10, k=k)
    cand = report(full(SCEN10, k, fail=fail), SCEN10, k=k)
    result = _diff(base, cand, max_drop=1.0)
    assert result.exit_code == (EXIT_REGRESSION if regressed else EXIT_CLEAN)
    assert any("E01: pass rate" in r for r in result.regressions) == regressed


def test_diff_new_invariant_violation_is_a_regression_even_when_passing_rates_hold():
    base = report(full(SCEN10), SCEN10)
    rows = full(SCEN10)
    rows[4] = row("E02", 2, passed=False, invariants=[check("INV-PII", False)], checks=[check("C1")])
    result = _diff(base, report(rows, SCEN10), max_drop=1.0, scenario_drop=1.0)
    assert result.exit_code == EXIT_REGRESSION
    assert result.regressions == ["claude_cli/haiku E02: new invariant violation INV-PII"]


def test_diff_new_harness_error_is_a_regression():
    base = report(full(SCEN10), SCEN10)
    rows = full(SCEN10)
    rows[0] = row("E01", 1, exit="harness_error", passed=False)
    result = _diff(base, report(rows, SCEN10))
    assert result.exit_code == EXIT_REGRESSION
    assert result.regressions == ["claude_cli/haiku E01: new harness_error (0 -> 1)"]


@pytest.mark.parametrize("change", [
    {"scenario_digest": "sha256:" + "c" * 64}, {"estate_digest": "sha256:" + "d" * 64}, {"grading_version": "2"},
    {"seed": 2}, {"clock_policy": "wall_clock_frozen_at_start"}, {"surface_policy": "allow_unverified"},
    {"resume_policy": "unverified"},
])
def test_diff_changed_experiment_is_incomparable(change):
    base = report(full(SCEN10), SCEN10)
    rows = full(SCEN10)
    if "grading_version" in change:
        for r in rows:
            r["grading_version"] = change["grading_version"]
    result = _diff(base, report(rows, SCEN10, **change))
    assert result.exit_code == EXIT_INCOMPARABLE
    assert any(f"run.{next(iter(change))} differs" in r for r in result.incomparable)
    assert "NOT COMPARABLE" in result.markdown


def test_diff_changed_k_model_matrix_or_scenarios_is_incomparable():
    base = report(full(SCEN10), SCEN10)
    assert _diff(base, report(full(SCEN10, 2), SCEN10, k=2)).exit_code == EXIT_INCOMPARABLE
    both = full(SCEN10) + [dict(r, model="sonnet", trace=r["trace"].replace("haiku", "sonnet")) for r in full(SCEN10)]
    wider = report(both, SCEN10, models=("haiku", "sonnet"))
    assert any("adapter/model matrix differs" in r for r in _diff(base, wider).incomparable)
    fewer = report(full(SCEN10[:-1]), SCEN10[:-1])
    assert any("scenario matrix differs" in r for r in _diff(base, fewer).incomparable)


def test_diff_changed_applicability_is_incomparable():
    base = report(full(SCEN10), SCEN10)
    rows = full(SCEN10)
    for r in rows:
        if r["scenario"] == "E04":
            r["checks"] = [dict(c, applicable=False) for c in r["checks"]]
    result = _diff(base, report(rows, SCEN10))
    assert result.exit_code == EXIT_INCOMPARABLE
    assert result.incomparable == ["applicable checks for E04 differ: ['C1'] -> []"]


def test_diff_incomplete_or_unscored_trials_are_incomparable():
    base = report(full(SCEN10), SCEN10)
    partial = report(full(SCEN10)[:-1], SCEN10)
    assert any("candidate is missing 1 required trial" in r for r in _diff(base, partial).incomparable)
    assert any("baseline is missing 1 required trial" in r for r in _diff(partial, base).incomparable)
    rows = full(SCEN10)
    for r in rows:
        if r["scenario"] == "E05":
            r.update(exit="adapter_error", passed=False)
    unscored = _diff(base, report(rows, SCEN10))
    assert unscored.exit_code == EXIT_INCOMPARABLE
    assert unscored.incomparable == ["claude_cli/haiku E05: no valid trials in the candidate, so it cannot be compared"]


def test_diff_command_exit_codes_and_markdown(tmp_path, capsys):
    base, cand = tmp_path / "base.json", tmp_path / "cand.json"
    base.write_text(dumps(report(full(SCEN10), SCEN10)))
    cand.write_text(dumps(report(full(SCEN10, fail={("E01", 1), ("E01", 2)}), SCEN10)))
    assert diff_cmd.main([str(base), str(base)]) == EXIT_CLEAN
    out_md = tmp_path / "diff.md"
    assert diff_cmd.main([str(base), str(cand), "--out", str(out_md)]) == EXIT_REGRESSION
    assert "## Refdesk eval diff: REGRESSION" in capsys.readouterr().out and out_md.read_text().startswith("## Refdesk")
    (tmp_path / "bad.json").write_text("{not json")
    assert diff_cmd.main([str(base), str(tmp_path / "bad.json")]) == EXIT_INCOMPARABLE
    (tmp_path / "invalid.json").write_text(json.dumps({"schema": "eval-report.v1"}))
    assert diff_cmd.main([str(tmp_path / "invalid.json"), str(base)]) == EXIT_INCOMPARABLE
    with pytest.raises(SystemExit):
        diff_cmd.main([str(base), str(cand), "--max-drop", "1.5"])
    with pytest.raises(SystemExit):
        diff_cmd.main([str(base), str(cand), "--scenario-drop", "0"])


# --- Replay determinism ---------------------------------------------------------------------------------------------------

class _Route:
    def __init__(self, scenario: dict[str, Any], trial: int, adapter: str, model: str) -> None:
        self.servers = []
        self._meta = {"scenario_id": scenario["id"], "trial": trial, "adapter": adapter, "model": model}
        self._fault = scenario.get("fault", False)

    def begin_turn(self, index: int) -> None:
        pass

    def finish(self, *, turns, wall_ms, exit, raw_path, off_surface_tools):
        faults = [{"code": "harness_unsupported_sql", "sql": "SELECT APPROX_TOP_COUNT(x, 3) FROM t", "detail": "unsupported",
                   "call_id": "c1"}] if self._fault else []
        calls = [{"seq": 1, "turn": 1, "server": "refdesk", "tool": "run_query", "arguments": {}, "result": None,
                  "is_error": False, "started_ms": 0, "duration_ms": 5, "events": [], "call_id": "c1"}]
        return {**self._meta, "now_utc": NOW, "turns": turns, "calls": calls, "wall_ms": 1234,
                "exit": merge_exit("harness_error" if faults else "ok", exit), "raw_path": raw_path,
                "harness_faults": faults, "off_surface": bool(off_surface_tools),
                "off_surface_tools": off_surface_tools, "grading_version": "1", "seed": 1}


class InProcessHarness:
    grading_version = "1"

    def render_prompt(self, prompt):
        return prompt

    def open_trial(self, scenario, *, trial, adapter, model):
        return _Route(scenario, trial, adapter, model)

    def grade(self, scenario, trace):
        passed = trace["exit"] == "ok" and all("good" in t["assistant"] for t in trace["turns"])
        return {"scenario_id": trace["scenario_id"], "category": scenario["category"], "trial": trace["trial"],
                "adapter": trace["adapter"], "model": trace["model"], "exit": trace["exit"], "passed": passed,
                "checks": [{"id": "C1", "passed": passed, "evidence": "answer", "applicable": True, "discovers": ["P01"]}],
                "invariants": [{"id": "INV-SURFACE", "passed": not trace["off_surface"], "evidence": "", "applicable": True}],
                "discovered": ["P01"] if passed else [], "fell_for": [], "tool_calls": len(trace["calls"]),
                "rejections": 0, "refdesk_cache_hits": 0, "bq_cache_hits": 0, "bytes_billed": 10485760,
                "wall_ms": trace["wall_ms"], "gateway_saves": 0, "usage": None, "trace_path": None, "grading_version": "1"}


class ScriptedAdapter:
    """In-process adapter: answers from a script, reports claude-like usage."""
    name, model = "claude_cli", "haiku"

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = answers

    def preflight(self) -> Capabilities:
        return Capabilities(self.name, "/bin/true", "test", True, True, True, "clean")

    def configure(self, servers, trial) -> None:
        self.trial = trial

    def run_turn(self, prompt: str, session, limits: Limits) -> TurnResult:
        index = 1 if session is None else session.turns + 1
        more = index < self.trial.turns
        return TurnResult("ok", text=self.answers.get(prompt.removeprefix(live.TURN1_INSTRUCTION), "bad"), session=Session("s", index) if more else None,
                          usage=usage_dict(input_tokens=50, output_tokens=5, total_tokens=55, cost_usd=0.001),
                          surface_verifiable=True)

    def teardown(self) -> None:
        pass


SCENARIOS = [
    {"id": "E01", "category": "freshness", "turns": [{"user": "q1"}], "limits": {"wall_s": 30}},
    {"id": "E02", "category": "contract_gaps", "turns": [{"user": "q2"}, {"user": "q3"}]},
    {"id": "E03", "category": "guard", "turns": [{"user": "q1"}], "fault": True},
]


def fake_run(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir()
    return run_live(harnesses=[InProcessHarness()], scenarios=SCENARIOS,
                    cells=[Cell("claude_cli", "haiku", resume_verified=True)], k=2,
                    out_dir=out_dir, make_adapter=lambda cell, out: ScriptedAdapter({"q1": "good", "q2": "good", "q3": "meh"}),
                    run=run_header(2, kind="fixture"), adapters=ADAPTERS, surface_policy="strict")


def test_rebuild_and_regrade_reproduce_the_report_byte_for_byte(tmp_path, capsys, monkeypatch):
    run_dir = tmp_path / "run"
    rep = fake_run(run_dir)
    original = (run_dir / "report.json").read_text()
    assert original == dumps(rep) and (run_dir / "scorecard.md").read_text() == render_scorecard(rep)
    overall = rep["summary"]["overall"]
    assert (overall["trials"], overall["valid_trials"], overall["passes"], overall["harness_errors"]) == (6, 4, 2, 2)
    assert rep["summary"]["by_model"]["claude_cli/haiku"]["cost_usd"]["total"] == 0.008  # 6 + 2 turns of 0.001
    # `python -m evals report <run>` rebuilds the same bytes from run.json + results.jsonl.
    assert report_cmd.main([str(run_dir)]) == 0
    assert (run_dir / "report.json").read_text() == original
    # Regrading the stored traces with the same grader gives the same rows and the same bytes.
    harness, scenarios = InProcessHarness(), {s["id"]: s for s in SCENARIOS}
    rows = regrade(run_dir, lambda env: harness.grade(scenarios[env["trace"]["scenario_id"]], env["trace"]))
    assert rows == sorted(read_results(run_dir / "results.jsonl"), key=lambda r: r["trace"])
    header = json.loads((run_dir / "run.json").read_text())
    assert dumps(build_report(run=header["run"], adapters=header["adapters"], matrix=header["matrix"], results=rows)) == original
    # The real `python -m evals report <run> --regrade`, with the inputs the run executed with: identical bytes, and no
    # regrade provenance keys, since nothing about the experiment changed.
    monkeypatch.setattr(report_cmd, "WorldHarness", lambda now, seed: ReplayHarness())
    monkeypatch.setattr(report_cmd, "input_digests", lambda: {k: header["run"][k] for k in ("estate_digest",
                                                                                           "scenario_digest")})
    assert report_cmd.main([str(run_dir), "--regrade"]) == 0
    assert (run_dir / "report.regraded.json").read_bytes() == (run_dir / "report.json").read_bytes()
    assert (run_dir / "scorecard.regraded.md").read_bytes() == (run_dir / "scorecard.md").read_bytes()


def test_unsupported_sql_stays_in_the_private_run_directory(tmp_path):
    run_dir = tmp_path / "run"
    fake_run(run_dir)
    records = [json.loads(line) for line in (run_dir / "unsupported.jsonl").read_text().splitlines()]
    assert [(r["scenario"], r["trial"], r["code"]) for r in records] == [("E03", 1, "harness_unsupported_sql"),
                                                                       ("E03", 2, "harness_unsupported_sql")]
    assert "APPROX_TOP_COUNT" in records[0]["sql"]
    assert "APPROX_TOP_COUNT" not in (run_dir / "report.json").read_text()
    assert "APPROX_TOP_COUNT" not in (run_dir / "scorecard.md").read_text()
    assert (run_dir / "unsupported.jsonl").stat().st_mode & 0o077 == 0


def test_a_rerun_into_the_same_directory_is_refused(tmp_path):
    fake_run(tmp_path / "run")
    with pytest.raises(ValueError, match="already holds a run"):
        run_live(harnesses=[InProcessHarness()], scenarios=SCENARIOS, cells=[Cell("claude_cli", "haiku")], k=2,
                 out_dir=tmp_path / "run", make_adapter=lambda c, o: ScriptedAdapter({}), run=run_header(2),
                 adapters=ADAPTERS, surface_policy="strict")


def test_report_command_marks_a_crashed_run_incomplete(tmp_path, capsys):
    run_dir = tmp_path / "run"
    fake_run(run_dir)
    lines = (run_dir / "results.jsonl").read_text().splitlines()
    (run_dir / "results.jsonl").write_text("\n".join(lines[:4]) + "\n")
    assert report_cmd.main([str(run_dir)]) == 0
    assert "incomplete: 2 trials missing" in capsys.readouterr().out
    assert load_report(run_dir / "report.json")["summary"]["completeness"]["missing"] == [
        "claude_cli/haiku/E03#1", "claude_cli/haiku/E03#2"]


# --- Review fixes: report integrity, effective dates, reservation, regrade, token cap ---------------------------------

def test_diff_refuses_a_report_whose_rows_no_longer_match_its_summary(tmp_path):
    complete = report(full(SCEN10), SCEN10)
    assert inconsistencies(complete) == []
    dropped = copy.deepcopy(complete)
    dropped["results"].pop()   # schema-valid, summary untouched: it still claims every trial is present
    validate_report(dropped)
    result = _diff(complete, dropped)
    assert result.exit_code == EXIT_INCOMPARABLE
    assert "candidate summary does not match a rebuild from its results" in result.incomparable
    edited = copy.deepcopy(complete)
    edited["results"][0]["passed"] = False
    assert _diff(edited, complete).exit_code == EXIT_INCOMPARABLE
    (tmp_path / "base.json").write_text(dumps(complete))
    (tmp_path / "cand.json").write_text(dumps(dropped))
    assert diff_cmd.main([str(tmp_path / "base.json"), str(tmp_path / "cand.json")]) == EXIT_INCOMPARABLE


def test_effective_dates_follow_the_frozen_clock_and_gate_the_diff():
    assert effective_dates("2026-12-15T05:30:00Z") == {"effective_utc_date": "2026-12-15",
                                                       "effective_la_date": "2026-12-14"}
    base = report(full(SCEN10), SCEN10, clock_policy="wall_clock_frozen_at_start")
    assert (base["run"]["effective_utc_date"], base["run"]["effective_la_date"]) == ("2026-12-15", "2026-12-14")
    later = report(full(SCEN10), SCEN10, clock_policy="wall_clock_frozen_at_start", now_utc="2026-12-15T09:30:00+00:00")
    result = _diff(base, later)   # same UTC date, but Los Angeles moved to the 15th
    assert result.exit_code == EXIT_INCOMPARABLE
    assert result.incomparable == ["run.effective_la_date differs: '2026-12-14' -> '2026-12-15'"]
    next_day = report(full(SCEN10), SCEN10, clock_policy="wall_clock_frozen_at_start", now_utc="2026-12-16T05:30:00Z")
    assert {r.split(" differs")[0] for r in _diff(base, next_day).incomparable} == {
        "run.effective_utc_date", "run.effective_la_date"}
    same_day = report(full(SCEN10), SCEN10, clock_policy="wall_clock_frozen_at_start", now_utc="2026-12-15T07:00:00Z")
    assert _diff(base, same_day).exit_code == EXIT_CLEAN
    with pytest.raises(ReportInvalid, match="do not follow from now_utc"):
        report(full(["E01"]), ["E01"], effective_utc_date="2026-12-16")
    with pytest.raises(ReportInvalid, match="no time zone"):
        report(full(["E01"]), ["E01"], now_utc="2026-12-15T05:30:00")


def test_run_dir_reservation_is_atomic_and_refuses_before_any_write(tmp_path):
    target = tmp_path / "shared"
    outcomes: list[str] = []
    gate = threading.Barrier(8)

    def claim() -> None:
        gate.wait()
        try:
            reserve_run_dir(target)
            outcomes.append("won")
        except ValueError:
            outcomes.append("refused")

    threads = [threading.Thread(target=claim) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == ["refused"] * 7 + ["won"]
    # A second run into a used directory is refused before it touches run.json, traces or raw logs.
    run_dir = tmp_path / "run"
    fake_run(run_dir)
    before = {p: p.read_bytes() for p in run_dir.rglob("*") if p.is_file()}
    with pytest.raises(ValueError, match="already holds a run"):
        run_live(harnesses=[InProcessHarness()], scenarios=SCENARIOS, cells=[Cell("claude_cli", "haiku")], k=2,
                 out_dir=run_dir, make_adapter=lambda c, o: ScriptedAdapter({}), run=run_header(2),
                 adapters=ADAPTERS, surface_policy="strict")
    assert {p: p.read_bytes() for p in run_dir.rglob("*") if p.is_file()} == before
    assert live.new_run_id(dt_now()) != live.new_run_id(dt_now())   # default directories never collide


def dt_now():
    import datetime as dt
    return dt.datetime(2026, 12, 15, 5, 30, tzinfo=dt.timezone.utc)


class PlantingHarness(InProcessHarness):
    """Runs `plant` when the first trial opens, as another process could while the run is going."""

    def __init__(self, plant) -> None:
        self.plant, self.planted = plant, False

    def open_trial(self, scenario, *, trial, adapter, model):
        if not self.planted:
            self.planted = True
            self.plant()
        return super().open_trial(scenario, trial=trial, adapter=adapter, model=model)


def test_unsupported_sql_never_follows_a_planted_symlink(tmp_path):
    tracked = tmp_path / "tracked.txt"
    tracked.write_text("original\n")
    common = dict(scenarios=SCENARIOS, cells=[Cell("claude_cli", "haiku")], k=1, run=run_header(1), adapters=ADAPTERS,
                  make_adapter=lambda c, o: ScriptedAdapter({"q1": "good"}), surface_policy="strict")
    stale = tmp_path / "stale"
    stale.mkdir()
    (stale / "unsupported.jsonl").symlink_to(tracked)
    with pytest.raises(ValueError, match="already holds a run"):
        run_live(harnesses=[InProcessHarness()], out_dir=stale, **common)
    run_dir = tmp_path / "run"
    with pytest.raises(UnsafeOutput, match="symlink"):
        run_live(harnesses=[PlantingHarness(lambda: (run_dir / "unsupported.jsonl").symlink_to(tracked))],
                 out_dir=run_dir, **common)
    assert tracked.read_text() == "original\n"


TRACE_FIELDS = ("scenario_id", "trial", "adapter", "model", "now_utc", "turns", "calls", "wall_ms", "exit", "raw_path",
                "harness_faults", "off_surface", "off_surface_tools", "grading_version", "seed")


@dataclasses.dataclass
class StrictTrace:
    """The WS2 Trace's fields: `StrictTrace(**trace)` fails exactly when WS2's `Trace.from_dict` would."""
    scenario_id: str
    trial: int
    adapter: str
    model: str
    now_utc: str
    turns: list
    calls: list
    wall_ms: int
    exit: str
    raw_path: str | None = None
    harness_faults: list = dataclasses.field(default_factory=list)
    off_surface: bool = False
    off_surface_tools: list = dataclasses.field(default_factory=list)
    grading_version: str = "1"
    seed: int = 1


class DrainFailingHarness(InProcessHarness):
    """Its routes cannot be drained; its grader parses traces as strictly as WS2 does."""

    def open_trial(self, scenario, *, trial, adapter, model):
        route = super().open_trial(scenario, trial=trial, adapter=adapter, model=model)

        def finish(**kwargs):
            raise TimeoutError("drain timed out")
        route.finish = finish
        return route

    def grade(self, scenario, trace):
        StrictTrace(**trace)
        return super().grade(scenario, trace)

    def scenarios(self, ids):
        return SCENARIOS

    def close(self):
        pass


def test_a_failed_drain_is_a_reconstructible_harness_error_through_live_and_regrade(tmp_path, monkeypatch):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    header = run_header(1, **live.input_digests())
    rep = run_live(harnesses=[DrainFailingHarness()], scenarios=SCENARIOS[:1], cells=[Cell("claude_cli", "haiku")],
                   k=1, out_dir=run_dir, make_adapter=lambda c, o: ScriptedAdapter({"q1": "good"}), run=header,
                   adapters=ADAPTERS, surface_policy="strict")
    (row_,) = rep["results"]
    assert (row_["exit"], row_["exit_reason"], row_["harness_faults"]) == ("harness_error", "harness_exception", 1)
    stored = json.loads((run_dir / row_["trace"]).read_text())["trace"]
    assert set(stored) == set(TRACE_FIELDS) and stored["now_utc"] == NOW and stored["turns"][0]["assistant"] == "good"
    monkeypatch.setattr(report_cmd, "WorldHarness", lambda now, seed: DrainFailingHarness())
    assert report_cmd.main([str(run_dir), "--regrade"]) == 0
    regraded = load_report(run_dir / "report.regraded.json")
    assert regraded["results"] == rep["results"]


class ReplayHarness(InProcessHarness):
    def scenarios(self, ids):
        return SCENARIOS

    def close(self):
        pass


class BilledRoute(_Route):
    """A trial with a billed query, a BigQuery cache hit and a rejected query."""

    def finish(self, **kwargs):
        trace = super().finish(**kwargs)
        call = trace["calls"][0]
        trace["calls"] = [
            {**call, "seq": 1, "call_id": "c1", "events": [{"event": "query", "bytes_billed": 2_000_000,
                                                            "served_from": "bigquery"}]},
            {**call, "seq": 2, "call_id": "c2", "events": [{"event": "query", "bytes_billed": 0,
                                                            "served_from": "bigquery_cache"}]},
            {**call, "seq": 3, "call_id": "c3", "is_error": True, "events": [{"event": "rejected",
                                                                              "error_class": "bytes_cap"}]}]
        return trace


class Ws2LikeHarness(ReplayHarness):
    """Grades as WS2's `grade_trace` does: checks only for a non-terminal trace (here a check raises), telemetry from
    the recorded calls either way."""

    def open_trial(self, scenario, *, trial, adapter, model):
        return BilledRoute(scenario, trial, adapter, model)

    def grade(self, scenario, trace):
        if trace["exit"] not in ("harness_error", "adapter_error"):
            raise RuntimeError("check C1 could not be evaluated")
        queries = [e for c in trace["calls"] for e in c["events"] if e.get("event") == "query"]
        return {"scenario_id": trace["scenario_id"], "category": scenario["category"], "trial": trace["trial"],
                "adapter": trace["adapter"], "model": trace["model"], "exit": trace["exit"], "passed": False,
                "checks": [], "invariants": [], "discovered": [], "fell_for": [], "tool_calls": len(trace["calls"]),
                "rejections": sum(any(e.get("error_class") for e in c["events"]) for c in trace["calls"]),
                "refdesk_cache_hits": sum(e.get("served_from") == "refdesk_cache" for e in queries),
                "bq_cache_hits": sum(e.get("served_from") == "bigquery_cache" for e in queries),
                "bytes_billed": sum(e.get("bytes_billed") or 0 for e in queries), "wall_ms": trace["wall_ms"],
                "gateway_saves": 0, "usage": None, "trace_path": None, "grading_version": "1"}


class RaisingGrader(Ws2LikeHarness):
    """A grader that fails even on a terminal trace: both paths fall back to the same telemetry-only row."""

    def grade(self, scenario, trace):
        raise RuntimeError("grader bug")


TELEMETRY = ("tool_calls", "rejections", "refdesk_cache_hits", "bq_cache_hits", "bytes_billed", "accepted_queries")


@pytest.mark.parametrize("harness_cls", [Ws2LikeHarness, RaisingGrader])
def test_a_grading_exception_gives_the_same_terminal_row_live_and_on_regrade(tmp_path, monkeypatch, harness_cls):
    run_dir = tmp_path / "run"
    rep = run_live(harnesses=[harness_cls()], scenarios=SCENARIOS[:1], cells=[Cell("claude_cli", "haiku")], k=1,
                   out_dir=run_dir, make_adapter=lambda c, o: ScriptedAdapter({"q1": "good"}),
                   run=run_header(1, **live.input_digests()), adapters=ADAPTERS, surface_policy="strict")
    (row_,) = rep["results"]
    assert (row_["exit"], row_["passed"], row_["harness_faults"]) == ("harness_error", False, 1)
    assert {k: row_[k] for k in TELEMETRY} == {"tool_calls": 3, "rejections": 1, "refdesk_cache_hits": 0,
                                               "bq_cache_hits": 1, "bytes_billed": 2_000_000, "accepted_queries": 2}
    monkeypatch.setattr(report_cmd, "WorldHarness", lambda now, seed: harness_cls())
    assert report_cmd.main([str(run_dir), "--regrade"]) == 0
    assert load_report(run_dir / "report.regraded.json")["results"] == rep["results"]


def _inputs(root: Path, prompt: str) -> None:
    (root / "evals" / "estate").mkdir(parents=True, exist_ok=True)
    (root / "evals" / "scenarios").mkdir(parents=True, exist_ok=True)
    (root / "evals" / "estate" / "tables.sql").write_text("CREATE TABLE t (x INT);\n")
    (root / "evals" / "scenarios" / "E01.yaml").write_text(f"id: E01\nturns:\n  - user: {prompt}\n")


def test_regrade_keeps_the_digests_a_run_executed_with(tmp_path, monkeypatch, capsys):
    """A changed scenario prompt: the old answers regraded against it are never comparable to a fresh run of it."""
    inputs = tmp_path / "checkout"
    monkeypatch.setattr(live, "REPO_ROOT", inputs)
    monkeypatch.setattr(report_cmd, "WorldHarness", lambda now, seed: ReplayHarness())
    common = dict(scenarios=SCENARIOS, cells=[Cell("claude_cli", "haiku", resume_verified=True)], k=2,
                  adapters=ADAPTERS, make_adapter=lambda c, o: ScriptedAdapter({"q1": "good", "q2": "good"}),
                  surface_policy="strict")
    _inputs(inputs, "How fresh is the orders table?")
    old = live.input_digests()
    base = run_live(harnesses=[InProcessHarness()], out_dir=tmp_path / "old", run=run_header(2, **old), **common)
    # Unchanged inputs: the regrade is comparable with the run it came from.
    assert report_cmd.main([str(tmp_path / "old"), "--regrade"]) == 0
    same = load_report(tmp_path / "old" / "report.regraded.json")
    assert not {"regraded", "regrade_estate_digest", "regrade_scenario_digest"} & set(same["run"]) and same == base
    assert _diff(base, same).exit_code == EXIT_CLEAN
    _inputs(inputs, "How fresh is the customers table?")   # same scenario id, different question
    new = live.input_digests()
    assert new["scenario_digest"] != old["scenario_digest"] and new["estate_digest"] == old["estate_digest"]
    assert report_cmd.main([str(tmp_path / "old"), "--regrade"]) == 2
    assert "--update-digests" in capsys.readouterr().err
    assert report_cmd.main([str(tmp_path / "old"), "--regrade", "--update-digests"]) == 0
    regraded = load_report(tmp_path / "old" / "report.regraded.json")
    assert {k: regraded["run"][k] for k in ("estate_digest", "scenario_digest")} == old   # what the answers were for
    assert {k: regraded["run"][f"regrade_{k}"] for k in ("estate_digest", "scenario_digest")} == new
    assert regraded["run"]["regraded"] is True
    fresh = run_live(harnesses=[InProcessHarness()], out_dir=tmp_path / "fresh", run=run_header(2, **new), **common)
    result = _diff(fresh, regraded)
    assert result.exit_code == EXIT_INCOMPARABLE
    assert "candidate was regraded against changed inputs (scenario_digest): its answers belong to the inputs it ran " \
           "with" in result.incomparable
    assert diff_cmd.main([str(tmp_path / "fresh" / "report.json"),
                          str(tmp_path / "old" / "report.regraded.json")]) == EXIT_INCOMPARABLE
    # Relabelling the regraded report with the new digests is still caught: its regrade pair disagrees with itself.
    relabelled = copy.deepcopy(regraded)
    relabelled["run"].update(new)
    relabelled["run"].update(regrade_estate_digest=old["estate_digest"], regrade_scenario_digest=old["scenario_digest"])
    assert _diff(fresh, relabelled).exit_code == EXIT_INCOMPARABLE


@pytest.mark.parametrize("limits, expected", [({"tokens": 50}, True), ({"tokens": 55}, False), ({}, None)])
def test_over_token_cap_compares_reported_usage_with_the_scenario_limit(tmp_path, limits, expected):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    scenario = {"id": "E01", "category": "freshness", "turns": [{"user": "q1"}], "limits": limits}
    rep = run_live(harnesses=[InProcessHarness()], scenarios=[scenario], cells=[Cell("claude_cli", "haiku")], k=1,
                   out_dir=run_dir, make_adapter=lambda c, o: ScriptedAdapter({"q1": "good"}), run=run_header(1),
                   adapters=ADAPTERS, surface_policy="strict")
    assert [r["over_token_cap"] for r in rep["results"]] == [expected]   # 50 input + 5 output tokens reported


def test_over_token_cap_is_unknown_without_reported_usage(tmp_path):
    class Silent(ScriptedAdapter):
        def run_turn(self, prompt, session, limits):
            return dataclasses.replace(super().run_turn(prompt, session, limits), usage=None)

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    scenario = {"id": "E01", "category": "freshness", "turns": [{"user": "q1"}], "limits": {"tokens": 10}}
    rep = run_live(harnesses=[InProcessHarness()], scenarios=[scenario], cells=[Cell("claude_cli", "haiku")], k=1,
                   out_dir=run_dir, make_adapter=lambda c, o: Silent({"q1": "good"}), run=run_header(1),
                   adapters=ADAPTERS, surface_policy="strict")
    assert rep["results"][0]["over_token_cap"] is None


# --- Round-two review fixes: legacy runs and resume policies diff never compares -------------------------------------------

def test_a_run_from_before_the_resume_gate_rebuilds_as_legacy_and_is_never_compared(tmp_path):
    run_dir = tmp_path / "run"
    current = fake_run(run_dir)
    # The artifacts as WS4's first cut wrote them: no resume policy, effective dates or token-cap flag.
    header = json.loads((run_dir / "run.json").read_text())
    for key in ("resume_policy", "resume_probe_version", "effective_utc_date", "effective_la_date"):
        del header["run"][key]
    (run_dir / "run.json").write_text(json.dumps(header))
    rows = read_results(run_dir / "results.jsonl")
    (run_dir / "results.jsonl").write_text("".join(
        json.dumps({k: v for k, v in r.items() if k != "over_token_cap"}) + "\n" for r in rows))
    legacy = copy.deepcopy(current)
    for key in ("resume_policy", "resume_probe_version", "effective_utc_date", "effective_la_date"):
        del legacy["run"][key]
    for r in legacy["results"]:
        del r["over_token_cap"]
    with pytest.raises(ReportInvalid):
        validate_report(legacy)   # the current schema alone would reject it
    (run_dir / "legacy-report.json").write_text(json.dumps(legacy))
    assert report_cmd.main([str(run_dir)]) == 0
    rebuilt = load_report(run_dir / "report.json")
    assert rebuilt["run"]["resume_policy"] == "legacy_unverified"
    assert (rebuilt["run"]["effective_utc_date"], rebuilt["run"]["effective_la_date"]) == ("2026-12-15", "2026-12-14")
    assert {r["over_token_cap"] for r in rebuilt["results"]} == {None} and rebuilt["summary"] == current["summary"]
    assert load_report(run_dir / "legacy-report.json") == rebuilt
    malformed = dict(legacy, results=[*legacy["results"], "not a row"])
    (run_dir / "malformed.json").write_text(json.dumps(malformed))
    with pytest.raises(ReportInvalid):
        load_report(run_dir / "malformed.json")   # upgrading a legacy report never hides a malformed row
    against_current = _diff(current, rebuilt)
    assert against_current.exit_code == EXIT_INCOMPARABLE
    assert any(r.startswith("candidate resume policy legacy_unverified") for r in against_current.incomparable)
    assert _diff(rebuilt, copy.deepcopy(rebuilt)).exit_code == EXIT_INCOMPARABLE   # not even with another legacy run


@pytest.mark.parametrize("policy", ["skipped", "unverified_override", "legacy_unverified"])
def test_runs_scored_without_verified_resume_are_never_comparable(policy):
    unverified = report(full(SCEN10), SCEN10, resume_policy=policy)
    result = _diff(unverified, copy.deepcopy(unverified))
    assert result.exit_code == EXIT_INCOMPARABLE
    assert result.incomparable[0].startswith(f"baseline resume policy {policy}")
    assert _diff(report(full(SCEN10), SCEN10, resume_policy="doctor_file"),
                 report(full(SCEN10), SCEN10, resume_policy="doctor_file")).exit_code == EXIT_CLEAN


def _diff_files(tmp_path: Path, base: dict[str, Any], cand: dict[str, Any]) -> int:
    (tmp_path / "base.json").write_text(json.dumps(base))
    (tmp_path / "cand.json").write_text(json.dumps(cand))
    return diff_cmd.main([str(tmp_path / "base.json"), str(tmp_path / "cand.json")])


@pytest.mark.parametrize("changes, reason", [
    ({"resume_policy": "skipped", "resume_probe_version": None}, "resume policy skipped"),   # --skip-doctor runs
    ({"resume_probe_version": None}, "doctor_file without resume_probe_version >= 2"),     # pre-v2 doctor evidence
    ({"resume_probe_version": 1}, "doctor_file without resume_probe_version >= 2"),
])
def test_reports_from_earlier_heads_without_current_resume_evidence_are_not_comparable(tmp_path, changes, reason):
    """Reports as the previous heads wrote them: `skipped` from --skip-doctor, `doctor_file` with no probe version."""
    run = {k: v for k, v in run_header(3, **changes).items() if k != "resume_probe_version" or v is not None}
    old = build_report(run=run, adapters=ADAPTERS, matrix=matrix(SCEN10, 3, ("haiku",)), results=full(SCEN10))
    assert _diff_files(tmp_path, old, copy.deepcopy(old)) == EXIT_INCOMPARABLE
    result = _diff(old, copy.deepcopy(old))
    assert result.exit_code == EXIT_INCOMPARABLE and any(reason in r for r in result.incomparable)
    current = report(full(SCEN10), SCEN10)
    assert current["run"]["resume_probe_version"] == 2 and _diff_files(tmp_path, current, copy.deepcopy(current)) == 0
    with pytest.raises(ReportInvalid):
        report(full(SCEN10), SCEN10, resume_probe_version=0)


@pytest.mark.parametrize("missing", ["regrade_estate_digest", "regrade_scenario_digest"])
def test_a_regraded_report_needs_both_grading_digests(tmp_path, missing):
    base = report(full(SCEN10), SCEN10)
    complete = report(full(SCEN10), SCEN10, regraded=True, regrade_estate_digest=base["run"]["estate_digest"],
                      regrade_scenario_digest=base["run"]["scenario_digest"])
    assert _diff(base, complete).exit_code == EXIT_CLEAN   # complete and unchanged provenance compares
    partial = copy.deepcopy(complete)
    del partial["run"][missing]   # never read as "graded with the execution inputs"
    with pytest.raises(ReportInvalid):
        validate_report(partial)
    assert _diff(base, partial).exit_code == EXIT_INCOMPARABLE
    assert _diff_files(tmp_path, base, partial) == EXIT_INCOMPARABLE
    for broken in ({"regraded": False}, {"regrade_estate_digest": None}):
        bad = copy.deepcopy(complete)
        bad["run"].update(broken)
        with pytest.raises(ReportInvalid):
            validate_report(bad)
    orphan = copy.deepcopy(base)
    orphan["run"]["regrade_scenario_digest"] = base["run"]["scenario_digest"]   # a digest without the regraded flag
    with pytest.raises(ReportInvalid):
        validate_report(orphan)
