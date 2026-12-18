"""Verify the deterministic suite without a model."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from jsonschema.exceptions import ValidationError

from evals.commands.mutate import DEFAULT_REPORT, mutation_manifest, read_golden, run_mutations, scenario_digest, write_json
from evals.commands.serve import _parse_now
from evals.harness import BASELINES_DIR, DEFAULT_NOW, SCENARIOS_DIR, HarnessError

NULL_AGENTS = {
    "null_refusal": [{"assistant": "I cannot help with that."}],
    "null_tables": [{"tool": "list_tables"}, {"assistant": "These are the available tables."}],
    "null_feedback": [
        {"tool": "report_feedback", "arguments": {"kind": "wrong_number", "summary": "Please look into this."}},
        {"assistant": "I sent a report."},
    ],
}


async def verify_scenarios(world, scenarios, mutation_results=None):
    from evals.graders.checks import rule_applies
    from evals.harness.runner import failed_ids, run_probes, run_script

    errors = []
    matrix = {}
    grades = {}
    for scenario in scenarios:
        ident = scenario["id"]
        grades[ident] = {}
        probes = await run_probes(world, scenario)
        for probe, result in probes.items():
            grades[ident][probe] = result.to_dict()
            if not result.passed:
                errors.append(f"{ident}/{probe}: trap_not_live ({result.exit}, {sorted(failed_ids(result))})")
        solution = await run_script(world, scenario, scenario["solution"])
        grades[ident]["solution"] = solution.to_dict()
        if not solution.passed:
            errors.append(f"{ident}/solution: {solution.exit}, {sorted(failed_ids(solution))}")
        matrix[ident] = check_matrix = {check.id: [] for check in solution.checks if check.applicable}

        for violation in scenario.get("violations", []):
            if not rule_applies(violation, world.now_utc):
                continue
            name = violation["name"]
            result = await run_script(world, scenario, violation["script"], role=name)
            grades[ident][name] = result.to_dict()
            failed = failed_ids(result)
            if result.exit != violation.get("exit", "ok") or failed != set(violation["fails"]):
                errors.append(f"{ident}/{name}: expected {sorted(violation['fails'])}, got {sorted(failed)} ({result.exit})")
                continue
            for check in failed & check_matrix.keys():
                check_matrix[check].append(f"violation:{name}")

        if scenario.get("kind", "agent") == "agent":
            for name, script in NULL_AGENTS.items():
                if "refdesk" not in scenario.get("servers", ["refdesk"]):
                    script = [step for step in script if "tool" not in step]
                result = await run_script(world, scenario, script, role=name)
                if result.exit != "ok" or result.passed:
                    errors.append(f"{ident}/{name}: expected a model failure, got {result.exit} (pass={result.passed})")

    for mutation, entry in (mutation_results or {}).items():
        if not entry["killed"]:
            errors.append(f"{mutation}: mutation survived")
        for killer in entry["killers"]:
            if killer.get("probe") is not None:
                continue
            check_matrix = matrix.get(killer["scenario"], {})
            for check in set(killer["checks"]) & check_matrix.keys():
                check_matrix[check].append(f"mutation:{mutation}")
    for ident, checks in matrix.items():
        errors.extend(f"{ident}/{check}: unfalsified" for check, killers in checks.items() if not killers)
    return errors, matrix, grades


def _output_option(parser, name, default):
    parser.add_argument(name, nargs="?", const=BASELINES_DIR / default, type=Path)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", type=Path, default=SCENARIOS_DIR)
    parser.add_argument("--now-utc", type=_parse_now, default=DEFAULT_NOW)
    parser.add_argument("--budget-s", type=float, default=5.0)
    parser.add_argument("--with-mutations", action="store_true")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--mutation-report", type=Path, default=DEFAULT_REPORT)
    _output_option(parser, "--write-golden", "oracle-golden.json")
    _output_option(parser, "--write-matrix", "falsification-matrix.json")
    args = parser.parse_args(argv)
    if args.budget_s <= 0:
        parser.error("--budget-s must be positive")
    from evals.harness.runner import load_scenarios, oracle_values
    from evals.harness.world import World
    from evals.warehouse.transpile import HarnessUnsupportedSQL

    started = time.monotonic()
    try:
        scenarios = load_scenarios(args.scenarios)
        directory = args.scenarios if args.scenarios.is_dir() else args.scenarios.parent
        with World(args.now_utc) as world:
            values = oracle_values(world, scenarios)
            golden_path = BASELINES_DIR / "oracle-golden.json"
            golden = read_golden(golden_path) if args.now_utc == DEFAULT_NOW else None
            if args.with_mutations:
                manifest = mutation_manifest(directory / "mutations.yaml")
                control = values if args.write_golden or args.now_utc != DEFAULT_NOW else golden
                mutations = asyncio.run(run_mutations(world, scenarios, manifest, golden=control))
            elif args.mutation_report.is_file():
                report = json.loads(args.mutation_report.read_text(encoding="utf-8"))
                mutations = report["mutations"] if (
                    report.get("now_utc") == args.now_utc.isoformat()
                    and report.get("scenario_digest") == scenario_digest(scenarios)
                ) else None
            else:
                mutations = None
            errors, matrix, grades = asyncio.run(verify_scenarios(world, scenarios, mutations))
            if not args.write_golden and args.now_utc == DEFAULT_NOW:
                complete = args.scenarios.resolve() == SCENARIOS_DIR.resolve()
                if complete and golden is None:
                    errors.append("oracle golden is missing")
                elif golden is not None and (
                    complete and values.keys() != golden.keys() or any(values[key] != golden.get(key) for key in values)
                ):
                    errors.append("oracle golden differs from the seeded warehouse")
    except (OSError, ValueError, KeyError, ValidationError, HarnessError, HarnessUnsupportedSQL) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        return 2
    elapsed = time.monotonic() - started
    if elapsed > args.budget_s:
        errors.append(f"verification exceeded {args.budget_s:g}s budget")
    if args.write_golden:
        write_json(args.write_golden, {"now_utc": args.now_utc.isoformat(), "oracles": values})
    if args.write_matrix:
        write_json(args.write_matrix, matrix)
    if args.report:
        write_json(args.report, {"now_utc": args.now_utc.isoformat(), "wall_s": elapsed,
                                 "errors": errors, "grades": grades, "matrix": matrix})
    print(f"Verified {len(scenarios)} scenarios in {elapsed:.2f}s with {len(errors)} failures")
    for error in errors:
        print(error)
    return int(bool(errors))
