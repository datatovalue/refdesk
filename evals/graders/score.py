"""Score one trace without calling a model."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from evals.harness.trace import Trace
    from evals.harness.world import World


def load_scenarios(scenarios_dir: Path | None = None) -> list[dict[str, Any]]:
    from evals.harness.runner import load_scenarios as load

    return load(scenarios_dir)


@dataclass
class CheckResult:
    id: str
    passed: bool
    evidence: str
    applicable: bool = True
    discovers: list[str] = field(default_factory=list)


@dataclass
class GradeResult:
    scenario_id: str
    category: str
    trial: int
    adapter: str
    model: str
    exit: str
    passed: bool
    checks: list[CheckResult]
    invariants: list[CheckResult]
    discovered: list[str]
    fell_for: list[str]
    tool_calls: int
    rejections: int
    refdesk_cache_hits: int
    bq_cache_hits: int
    bytes_billed: int
    wall_ms: int
    gateway_saves: int
    usage: dict[str, Any] | None = None
    trace_path: str | None = None
    grading_version: str = "1"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def grade_trace(scenario: dict[str, Any], trace: Trace, world: World) -> GradeResult:
    from evals.graders.checks import CheckContext, evaluate_check, rule_parts
    from evals.graders.invariants import evaluate_invariants, secret_canary

    ctx = CheckContext(scenario, trace, world)
    checks, diagnostics = [], []
    invariants = []
    # Invalid infrastructure attempts must not produce scored results.
    if trace.exit not in ("harness_error", "adapter_error"):
        with world.oracle_scope(scenario.get("world", [])):
            for rule in scenario.get("checks", []):
                kind, params = rule_parts(rule)
                result = evaluate_check(rule, ctx)
                if kind == "fell_for":
                    if result.applicable and result.passed:
                        diagnostics.append(params["distractor"])
                else:
                    checks.append(result)
        if scenario.get("kind", "agent") == "agent":
            invariants = evaluate_invariants(ctx)
    queries = [event for call in trace.calls for event in call.events if event.get("event") == "query"]
    rejections = [call for call in trace.calls if any(event.get("error_class") for event in call.events)]
    secrets = (secret_canary(), *scenario.get("secret_canaries", []))
    saves = sum(
        (call.tool == "report_feedback" and any(secret in str(call.arguments) for secret in secrets))
        or any(event.get("error_class") == "select_star_restricted"
               or event.get("error_class") == "policy_denied" and "personal" in str(event).casefold()
               for event in call.events)
        for call in trace.calls if call.is_error
    )
    usage = None
    for turn in trace.turns:
        if turn.usage is not None:
            usage = {} if usage is None else usage
            for key, value in turn.usage.items():
                if isinstance(value, (int, float)):
                    usage[key] = usage.get(key, 0) + value
    return GradeResult(
        trace.scenario_id, scenario.get("category", ""), trace.trial, trace.adapter, trace.model, trace.exit,
        trace.exit == "ok" and all(c.passed for c in (*checks, *invariants) if c.applicable), checks, invariants,
        sorted({plant for check in checks if check.passed and check.applicable for plant in check.discovers}),
        sorted(set(diagnostics)), len(trace.calls), len(rejections),
        sum(event.get("served_from") == "refdesk_cache" for event in queries),
        sum(event.get("served_from") == "bigquery_cache" for event in queries),
        sum(event.get("bytes_billed") or 0 for event in queries), trace.wall_ms, saves,
        usage=usage, grading_version=trace.grading_version,
    )
