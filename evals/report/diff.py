"""Compare two eval-report.v1 documents for a regression gate: 0 clean, 1 regression, 2 not comparable.

Comparable means the same experiment: scenario and estate digests, grading version, seed, k, clock, surface and resume
policy, the effective UTC and Los Angeles dates of the frozen clock, the exact adapter/model/scenario matrix and the
applicable checks per scenario all match, and neither report is missing a required trial. Each report is first
rebuilt from its own rows; a summary that does not match its results makes the pair not comparable. A report whose
multi-turn trials were scored without verified resume (`skipped`, `unverified_override`, `legacy_unverified`, or
`doctor_file` without `resume_probe_version` >= 2, which marks evidence from the current doctor probe), or that was
regraded against inputs other than the ones it ran with or without both grading digests, is never comparable. A
(model, scenario) with valid trials on one side and none on the other is not comparable either. Only then are
regressions looked for: a new invariant violation, a new harness error, a scenario pass-rate drop of at least
`scenario_drop`, or an overall drop of more than `max_drop`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from evals.report.build import cell_key, inconsistencies

EXIT_CLEAN, EXIT_REGRESSION, EXIT_INCOMPARABLE = 0, 1, 2
RUN_FIELDS = ("scenario_digest", "estate_digest", "grading_version", "seed", "k", "clock_policy", "surface_policy",
              "resume_policy", "effective_utc_date", "effective_la_date")
UNCOMPARABLE_RESUME = {"skipped": "trusted resume without doctor evidence (--skip-doctor or injected fake adapters)",
                       "unverified_override": "scored multi-turn trials without doctor evidence of resume",
                       "legacy_unverified": "predates the resume gate (multi-turn trials scored without verified resume)"}
MIN_RESUME_PROBE_VERSION = 2   # doctor's first probe that hands the token out only in a successful tool result
REGRADE_KEYS = ("regraded", "regrade_estate_digest", "regrade_scenario_digest")
EPS = 1e-9
MAX_TABLE_ROWS = 100
MAX_LIST_ITEMS = 50


@dataclass
class DiffResult:
    exit_code: int
    incomparable: list[str] = field(default_factory=list)
    regressions: list[str] = field(default_factory=list)
    markdown: str = ""


def _cells(report: dict[str, Any]) -> list[str]:
    return sorted(cell_key(c["adapter"], c["model"]) for c in report["matrix"]["cells"])


def _incomparable(base: dict[str, Any], cand: dict[str, Any]) -> list[str]:
    reasons = [f"{label} {problem}" for label, report in (("baseline", base), ("candidate", cand))
               for problem in inconsistencies(report)]
    if reasons:
        return reasons
    for label, report in (("baseline", base), ("candidate", cand)):
        run = report["run"]
        if run["resume_policy"] in UNCOMPARABLE_RESUME:
            reasons.append(f"{label} resume policy {run['resume_policy']}: {UNCOMPARABLE_RESUME[run['resume_policy']]}")
        probe = run.get("resume_probe_version")
        if run["resume_policy"] == "doctor_file" and not (
                isinstance(probe, int) and not isinstance(probe, bool) and probe >= MIN_RESUME_PROBE_VERSION):
            reasons.append(f"{label} resume policy doctor_file without resume_probe_version >= "
                           f"{MIN_RESUME_PROBE_VERSION}: its resume evidence came from an older doctor probe")
        if any(key in run for key in REGRADE_KEYS):
            given = {key: run.get(key) for key in REGRADE_KEYS}
            if given["regraded"] is not True or not all(isinstance(given[k], str) for k in REGRADE_KEYS[1:]):
                reasons.append(f"{label} has incomplete regrade provenance {given}")
                continue
            changed = [key for key in ("estate_digest", "scenario_digest") if run[f"regrade_{key}"] != run[key]]
            if changed:
                reasons.append(f"{label} was regraded against changed inputs ({', '.join(changed)}): its answers "
                               "belong to the inputs it ran with")
    for name in RUN_FIELDS:
        if base["run"][name] != cand["run"][name]:
            reasons.append(f"run.{name} differs: {base['run'][name]!r} -> {cand['run'][name]!r}")
    if _cells(base) != _cells(cand):
        reasons.append(f"adapter/model matrix differs: {_cells(base)} -> {_cells(cand)}")
    if sorted(base["matrix"]["scenarios"]) != sorted(cand["matrix"]["scenarios"]):
        gone = sorted(set(base["matrix"]["scenarios"]) - set(cand["matrix"]["scenarios"]))
        new = sorted(set(cand["matrix"]["scenarios"]) - set(base["matrix"]["scenarios"]))
        reasons.append(f"scenario matrix differs: removed {gone}, added {new}")
    base_app, cand_app = base["summary"]["applicability"], cand["summary"]["applicability"]
    for scenario in sorted(set(base_app) | set(cand_app)):
        if base_app.get(scenario) != cand_app.get(scenario):
            reasons.append(f"applicable checks for {scenario} differ: {base_app.get(scenario)} -> {cand_app.get(scenario)}")
    for label, report in (("baseline", base), ("candidate", cand)):
        missing = report["summary"]["completeness"]["missing"]
        if missing:
            reasons.append(f"{label} is missing {len(missing)} required trial(s), e.g. {missing[:3]}")
    if reasons:
        return reasons
    for key in _cells(base):
        b_scen, c_scen = base["summary"]["by_scenario"].get(key, {}), cand["summary"]["by_scenario"].get(key, {})
        for scenario in sorted(set(b_scen) | set(c_scen)):
            b_valid = b_scen.get(scenario, {}).get("valid_trials", 0)
            c_valid = c_scen.get(scenario, {}).get("valid_trials", 0)
            if bool(b_valid) != bool(c_valid):
                side = "candidate" if b_valid else "baseline"
                reasons.append(f"{key} {scenario}: no valid trials in the {side}, so it cannot be compared")
    return reasons


def _regressions(base: dict[str, Any], cand: dict[str, Any], max_drop: float, scenario_drop: float) -> list[str]:
    found = []
    for key in _cells(base):
        b_scen, c_scen = base["summary"]["by_scenario"].get(key, {}), cand["summary"]["by_scenario"].get(key, {})
        for scenario in sorted(c_scen):
            b, c = b_scen.get(scenario, {}), c_scen[scenario]
            for invariant in sorted(set(c["invariant_violations"]) - set(b.get("invariant_violations", []))):
                found.append(f"{key} {scenario}: new invariant violation {invariant}")
            if c["harness_errors"] > b.get("harness_errors", 0):
                found.append(f"{key} {scenario}: new harness_error ({b.get('harness_errors', 0)} -> {c['harness_errors']})")
            b_rate, c_rate = b.get("pass_rate"), c["pass_rate"]
            if b_rate is not None and c_rate is not None and b_rate - c_rate >= scenario_drop - EPS:
                found.append(f"{key} {scenario}: pass rate {b_rate:.0%} -> {c_rate:.0%} "
                             f"(drop >= {scenario_drop:.0%})")
    b_all, c_all = base["summary"]["overall"]["pass_rate"], cand["summary"]["overall"]["pass_rate"]
    if b_all is not None and c_all is not None and b_all - c_all > max_drop + EPS:
        found.append(f"overall pass rate {b_all:.1%} -> {c_all:.1%} (drop > {max_drop:.1%})")
    return found


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _rate(s: dict[str, Any] | None) -> str:
    if not s or s.get("pass_rate") is None:
        return "not scored"
    return f"{s['pass_rate']:.0%} ({s['passes']}/{s['valid_trials']})"


def _changed_rows(base: dict[str, Any], cand: dict[str, Any]) -> list[list[str]]:
    rows = []
    for key in sorted(set(_cells(base)) | set(_cells(cand))):
        b_scen, c_scen = base["summary"]["by_scenario"].get(key, {}), cand["summary"]["by_scenario"].get(key, {})
        for scenario in sorted(set(b_scen) | set(c_scen)):
            b, c = b_scen.get(scenario), c_scen.get(scenario)
            same = b and c and all(b.get(f) == c.get(f) for f in
                                   ("pass_rate", "harness_errors", "adapter_errors", "invariant_violations"))
            if same:
                continue
            b_rate, c_rate = (b or {}).get("pass_rate"), (c or {}).get("pass_rate")
            delta = f"{(c_rate - b_rate) * 100:+.0f} pts" if b_rate is not None and c_rate is not None else "n/a"
            rows.append([key, scenario, _rate(b), _rate(c), delta, (c or {}).get("first_failing_check") or ""])
    return rows


def _bullets(items: list[str]) -> list[str]:
    lines = [f"- {_cell(item)}" for item in items[:MAX_LIST_ITEMS]]
    if len(items) > MAX_LIST_ITEMS:
        lines.append(f"- ...and {len(items) - MAX_LIST_ITEMS} more")
    return lines


def diff_reports(base: dict[str, Any], cand: dict[str, Any], *, max_drop: float = 0.05,
                 scenario_drop: float = 0.5) -> DiffResult:
    if not 0 <= max_drop <= 1 or not 0 < scenario_drop <= 1:
        raise ValueError("max_drop must be in [0, 1] and scenario_drop in (0, 1]")
    incomparable = _incomparable(base, cand)
    regressions = [] if incomparable else _regressions(base, cand, max_drop, scenario_drop)
    code = EXIT_INCOMPARABLE if incomparable else EXIT_REGRESSION if regressions else EXIT_CLEAN
    verdict = {EXIT_CLEAN: "clean", EXIT_REGRESSION: "REGRESSION", EXIT_INCOMPARABLE: "NOT COMPARABLE"}[code]
    b_all, c_all = base["summary"]["overall"], cand["summary"]["overall"]
    lines = [f"## Refdesk eval diff: {verdict}", "",
             f"Baseline `{base['run']['id']}` (now {base['run']['now_utc']}) -> candidate `{cand['run']['id']}` "
             f"(now {cand['run']['now_utc']}).",
             f"Overall pass rate: {_rate(b_all)} -> {_rate(c_all)}. Gates: overall drop > {max_drop:.0%}, "
             f"scenario drop >= {scenario_drop:.0%}, any new invariant violation or harness error.", ""]
    if incomparable:
        lines += ["### Not comparable", "", *_bullets(incomparable), ""]
    if regressions:
        lines += ["### Regressions", "", *_bullets(regressions), ""]
    rows = _changed_rows(base, cand)
    if rows:
        lines += ["### Changed scenarios", "",
                  "| Model | Scenario | Baseline | Candidate | Change | First failing check |", "|---|---|---|---|---|---|"]
        lines += ["| " + " | ".join(_cell(v) for v in row) + " |" for row in rows[:MAX_TABLE_ROWS]]
        if len(rows) > MAX_TABLE_ROWS:
            lines.append(f"\n...and {len(rows) - MAX_TABLE_ROWS} more changed scenarios.")
    else:
        lines.append("No scenario changed.")
    return DiffResult(code, incomparable, regressions, "\n".join(lines) + "\n")
