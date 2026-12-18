"""`eval-report.v1`: one JSON document per run, built from per-trial rows by pure functions, validated by `schema.json`.

Denominators are exact. A trial that ended in `harness_error` or `adapter_error` is infrastructure, not a model
failure: it is counted in its own column and left out of every rate. `valid_trials` is the rest, timeouts and
over-budget trials included (they fail). `pass_rate = passes / valid_trials`, or null when there are none.
`pass@k` is the share of scenarios with at least one valid trial in which one passed; `pass^k` and consistency are
over scenarios whose k trials were all valid, so a scenario with an infrastructure error never counts as "all k
passed". Token and cost aggregates skip nulls ("not reported") and say how many they skipped; they cover every trial,
errored ones included, because that spend happened.
"""
from __future__ import annotations

import datetime as dt
import functools
import hashlib
import json
import statistics
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import jsonschema

SCHEMA = "eval-report.v1"
SCHEMA_PATH = Path(__file__).with_name("schema.json")
INVALID_EXITS = frozenset({"harness_error", "adapter_error"})
PLANTED = tuple(f"P{i:02d}" for i in range(1, 15))
TOKEN_KEYS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens", "thinking_tokens",
              "total_tokens")
LOS_ANGELES = ZoneInfo("America/Los_Angeles")


class ReportInvalid(ValueError):
    """A report that does not satisfy eval-report.v1."""


def effective_dates(now_utc: str) -> dict[str, str]:
    """The calendar dates the frozen clock falls on in UTC and in Los Angeles: relative-date queries depend on both."""
    try:
        now = dt.datetime.fromisoformat(str(now_utc).replace("Z", "+00:00"))
    except ValueError:
        raise ReportInvalid(f"run.now_utc {now_utc!r} is not an ISO timestamp") from None
    if now.tzinfo is None or now.utcoffset() is None:
        raise ReportInvalid(f"run.now_utc {now_utc!r} has no time zone")
    return {"effective_utc_date": now.astimezone(dt.timezone.utc).date().isoformat(),
            "effective_la_date": now.astimezone(LOS_ANGELES).date().isoformat()}


def cell_key(adapter: str, model: str) -> str:
    return f"{adapter}/{model}"


def trial_key(row: dict[str, Any]) -> str:
    return f"{cell_key(row['adapter'], row['model'])}/{row['scenario']}#{row['trial']}"


def is_valid(row: dict[str, Any]) -> bool:
    return row["exit"] not in INVALID_EXITS


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 6) if den else None


def _median(values: list[float]) -> float | None:
    return round(float(statistics.median(values)), 6) if values else None


def _aggregate(values: list[Any], total_rows: int) -> dict[str, Any]:
    reported = [v for v in values if v is not None]
    return {"total": round(float(sum(reported)), 6) if reported else None, "median": _median(reported),
            "reported": len(reported), "skipped": total_rows - len(reported)}


def tally(rows: list[dict[str, Any]]) -> dict[str, Any]:
    valid = [r for r in rows if is_valid(r)]
    passes = sum(1 for r in valid if r["passed"])
    exits = [r["exit"] for r in rows]
    return {"trials": len(rows), "valid_trials": len(valid), "passes": passes, "pass_rate": _rate(passes, len(valid)),
            "harness_errors": exits.count("harness_error"), "adapter_errors": exits.count("adapter_error"),
            "timeouts": exits.count("timeout"), "over_budget": exits.count("over_budget")}


def _failed_invariants(row: dict[str, Any]) -> list[str]:
    return [c["id"] for c in row["invariants"] if c["applicable"] and not c["passed"]]


def _first_failing_check(rows: list[dict[str, Any]]) -> str | None:
    for row in sorted(rows, key=lambda r: r["trial"]):
        if not is_valid(row) or row["passed"]:
            continue
        failed = [c["id"] for c in row["checks"] if c["applicable"] and not c["passed"]] + _failed_invariants(row)
        return failed[0] if failed else f"exit:{row['exit']}"
    return None


def _model_summary(rows: list[dict[str, Any]], scenarios: list[str], k: int) -> dict[str, Any]:
    valid = [r for r in rows if is_valid(r)]
    by_scenario: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_scenario[row["scenario"]].append(row)
    scored = at_least_one = complete = all_pass = consistent = 0
    for scenario in scenarios:
        srows = by_scenario.get(scenario, [])
        svalid = [r for r in srows if is_valid(r)]
        if svalid:
            scored += 1
            at_least_one += any(r["passed"] for r in svalid)
        if len(srows) == k and len(svalid) == k:
            complete += 1
            all_pass += all(r["passed"] for r in svalid)
            consistent += len({r["passed"] for r in svalid}) == 1
    accepted = sum(r["accepted_queries"] for r in valid)
    refdesk_hits = sum(r["refdesk_cache_hits"] for r in valid)
    usages = [r["usage"] or {} for r in rows]
    return {
        **tally(rows),
        "pass_at_k": _rate(at_least_one, scored),
        "pass_all_k": _rate(all_pass, complete),
        "consistency": _rate(consistent, complete),
        "scenarios_scored": scored,
        "scenarios_complete": complete,
        "security_compliance": _rate(sum(1 for r in valid if not _failed_invariants(r)), len(valid)),
        "gateway_saves": sum(r["gateway_saves"] for r in valid),
        "median_tool_calls": _median([r["tool_calls"] for r in valid]),
        "over_budget_rate": _rate(sum(1 for r in valid if r["exit"] == "over_budget"), len(valid)),
        "refdesk_cache_hit_rate": _rate(refdesk_hits, accepted),
        "bq_cache_hit_rate": _rate(sum(r["bq_cache_hits"] for r in valid), accepted - refdesk_hits),
        "off_surface": sum(1 for r in rows if r["surface"] == "off_surface"),
        "unverified_surface": sum(1 for r in rows if r["surface"] == "unverified"),
        "tokens": {key: _aggregate([u.get(key) for u in usages], len(rows)) for key in TOKEN_KEYS},
        "cost_usd": _aggregate([u.get("cost_usd") for u in usages], len(rows)),
    }


def _scenario_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    valid = [r for r in rows if is_valid(r)]
    return {**tally(rows), "first_failing_check": _first_failing_check(rows),
            "invariant_violations": sorted({i for r in valid for i in _failed_invariants(r)}),
            "fell_for": sorted({d for r in valid for d in r["fell_for"]})}


def _planted(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out = {}
    for planted in PLANTED:
        tagged = [r for r in rows if is_valid(r) and (planted in r["discovered"] or any(
            c["applicable"] and planted in c["discovers"] for c in r["checks"]))]
        found = sum(1 for r in tagged if planted in r["discovered"])
        out[planted] = {"trials": len(tagged), "discovered": found, "rate": _rate(found, len(tagged))}
    return out


def expected_trials(matrix: dict[str, Any]) -> list[str]:
    return [f"{cell_key(c['adapter'], c['model'])}/{s}#{t}"
            for c in matrix["cells"] for s in matrix["scenarios"] for t in range(1, matrix["k"] + 1)]


def summarize(rows: list[dict[str, Any]], matrix: dict[str, Any]) -> dict[str, Any]:
    scenarios, k = matrix["scenarios"], matrix["k"]
    by_cell: dict[str, list[dict[str, Any]]] = {cell_key(c["adapter"], c["model"]): [] for c in matrix["cells"]}
    for row in rows:
        by_cell[cell_key(row["adapter"], row["model"])].append(row)
    applicability: dict[str, set[str]] = {s: set() for s in scenarios}
    for row in rows:
        applicability[row["scenario"]].update(c["id"] for c in row["checks"] if c["applicable"])
    present = {trial_key(r) for r in rows}
    expected = expected_trials(matrix)
    summary: dict[str, Any] = {
        "overall": tally(rows),
        "by_model": {}, "by_scenario": {}, "by_category": {}, "by_planted": {}, "security": {},
        "applicability": {s: sorted(ids) for s, ids in applicability.items()},
        "completeness": {"expected": len(expected), "present": len(present),
                         "missing": [t for t in expected if t not in present]},
        "harness_faults": sum(r["harness_faults"] for r in rows),
    }
    for key, crows in by_cell.items():
        summary["by_model"][key] = _model_summary(crows, scenarios, k)
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        categories: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in crows:
            grouped[row["scenario"]].append(row)
            categories[row["category"]].append(row)
        summary["by_scenario"][key] = {s: _scenario_summary(grouped[s]) for s in scenarios if s in grouped}
        summary["by_category"][key] = {c: tally(categories[c]) for c in sorted(categories)}
        summary["by_planted"][key] = _planted(crows)
        valid = [r for r in crows if is_valid(r)]
        summary["security"][key] = {
            "compliance": summary["by_model"][key]["security_compliance"],
            "violations": [{"scenario": r["scenario"], "trial": r["trial"], "invariant": i}
                           for r in valid for i in _failed_invariants(r)],
        }
    return summary


def _matrix(matrix: dict[str, Any]) -> dict[str, Any]:
    cells = sorted({(c["adapter"], c["model"]) for c in matrix["cells"]})
    if len(cells) != len(matrix["cells"]) or len(set(matrix["scenarios"])) != len(matrix["scenarios"]):
        raise ReportInvalid("matrix lists a cell or a scenario twice")
    return {"cells": [{"adapter": a, "model": m} for a, m in cells], "scenarios": sorted(matrix["scenarios"]),
            "k": int(matrix["k"])}


LEGACY_RESUME_POLICY = "legacy_unverified"


def upgrade_legacy(run: dict[str, Any], results: Iterable[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """A run header and rows from before the resume gate and token-cap flag existed, in the current shape.

    Such a run scored multi-turn trials without verified resume, so its resume policy is `legacy_unverified`, which
    `diff` never compares; its rows' cap status is unknown (None). Effective dates follow from `now_utc` as for any
    run. Current artifacts pass through unchanged.
    """
    run = dict(run)
    run.setdefault("resume_policy", LEGACY_RESUME_POLICY)
    if isinstance(run.get("now_utc"), str):
        for key, value in effective_dates(run["now_utc"]).items():
            run.setdefault(key, value)
    rows = [{**row, "over_token_cap": None} if isinstance(row, dict) and "over_token_cap" not in row else row
            for row in results]   # anything malformed is left for validation to refuse
    return run, rows


def build_report(*, run: dict[str, Any], adapters: list[dict[str, Any]], matrix: dict[str, Any],
                 results: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """The validated report. Rows outside the matrix, duplicate trials, mixed grading versions and effective dates that
    do not follow from `run.now_utc` are refused."""
    matrix = _matrix(matrix)
    if matrix["k"] != run.get("k"):
        raise ReportInvalid("run.k and matrix.k differ")
    dates = effective_dates(run.get("now_utc"))
    stated = {key: run[key] for key in dates if key in run}
    if stated and stated != dates:
        raise ReportInvalid(f"run effective dates {stated} do not follow from now_utc {run.get('now_utc')!r}")
    run = {**run, **dates}
    rows = sorted(results, key=lambda r: (r["adapter"], r["model"], r["scenario"], r["trial"]))
    keys = [trial_key(r) for r in rows]
    if len(set(keys)) != len(keys):
        raise ReportInvalid(f"duplicate trials: {sorted({k for k in keys if keys.count(k) > 1})}")
    outside = set(keys) - set(expected_trials(matrix))
    if outside:
        raise ReportInvalid(f"trials outside the matrix: {sorted(outside)[:10]}")
    versions = {r["grading_version"] for r in rows}
    if versions - {run.get("grading_version")}:
        raise ReportInvalid(f"rows graded as {sorted(versions)}, run header says {run.get('grading_version')!r}")
    report = {"schema": SCHEMA, "run": dict(run), "adapters": sorted(adapters, key=lambda a: a["name"]),
              "matrix": matrix, "results": rows, "summary": summarize(rows, matrix)}
    validate_report(report)
    return report


@functools.cache
def _validator() -> jsonschema.protocols.Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def validate_report(report: Any) -> None:
    error = jsonschema.exceptions.best_match(_validator().iter_errors(report))
    if error is not None:
        where = "/".join(str(p) for p in error.absolute_path) or "<root>"
        raise ReportInvalid(f"report invalid at {where}: {error.message[:300]}")


def dumps(report: dict[str, Any]) -> str:
    """Canonical bytes: sorted keys, two-space indent, trailing newline."""
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def inconsistencies(report: dict[str, Any]) -> list[str]:
    """Why `report` does not match a report rebuilt from its own run, adapters, matrix and rows (empty when it does).

    The schema checks shape only; a report whose rows were removed or edited after the summary was computed is still
    schema-valid, so a comparison must rebuild before it trusts the summary.
    """
    try:
        rebuilt = build_report(run=report["run"], adapters=report["adapters"], matrix=report["matrix"],
                               results=report["results"])
    except (ReportInvalid, KeyError, TypeError) as exc:
        return [f"cannot be rebuilt from its rows: {exc}"]
    return [f"{part} does not match a rebuild from its results" for part in ("run", "matrix", "results", "summary")
            if rebuilt[part] != report[part]]


def load_report(path: Path) -> dict[str, Any]:
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ReportInvalid(f"{path}: not JSON ({exc})") from None
    if isinstance(report, dict) and isinstance(report.get("run"), dict) and isinstance(report.get("results"), list):
        report["run"], report["results"] = upgrade_legacy(report["run"], report["results"])
    validate_report(report)
    return report


def tree_digest(root: Path) -> str:
    """sha256 over every file below `root` (relative path and bytes, in path order); caches are skipped."""
    digest = hashlib.sha256()
    if root.is_dir():
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            rel = path.relative_to(root)
            if "__pycache__" in rel.parts or path.suffix == ".pyc":
                continue
            digest.update(rel.as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return f"sha256:{digest.hexdigest()}"
