"""Run the declared mutation killers without a model."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

from jsonschema.exceptions import ValidationError

from evals.commands.serve import _parse_now
from evals.harness import BASELINES_DIR, DEFAULT_NOW, EVAL_ROOT, SCENARIOS_DIR, HarnessError

DEFAULT_REPORT = EVAL_ROOT.parent / ".eval-runs" / "mutation-report.json"


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def scenario_digest(scenarios):
    return hashlib.sha256(json.dumps(scenarios, sort_keys=True, default=str).encode()).hexdigest()


async def _killer(world, scenario, killer):
    from evals.harness.runner import failed_ids, run_probes, run_script

    if "probe" in killer:
        ident = killer["probe"]
        results = await run_probes(world, scenario, {ident})
        grade = results[ident]
    elif "violation" in killer:
        violation = next(v for v in scenario["violations"] if v["name"] == killer["violation"])
        grade = await run_script(world, scenario, violation["script"], role=violation["name"])
    else:
        grade = await run_script(world, scenario, scenario["solution"])
    if grade.exit != "ok":
        raise HarnessError(f"{scenario['id']} mutation killer exited {grade.exit}")
    applicable = {c.id for c in (*grade.checks, *grade.invariants) if c.applicable}
    return failed_ids(grade), applicable


async def run_mutations(world, scenarios, mutations, *, golden=None):
    from evals.harness.mutations import apply_mutation
    from evals.harness.runner import oracle_values

    by_id = {scenario["id"]: scenario for scenario in scenarios}
    summary = {}
    seen = set()
    for mutation in mutations:
        ident = mutation["id"]
        if ident in seen:
            raise ValueError(f"Duplicate mutation {ident}")
        seen.add(ident)
        killers = mutation["killers"]
        baseline = []
        for killer in killers:
            if "golden" in killer:
                if golden is None or oracle_values(world, scenarios) != golden:
                    raise HarnessError("Golden mutation killer needs a matching unmutated oracle baseline")
                baseline.append((set(), {"oracle_golden"}))
            else:
                baseline.append(await _killer(world, by_id[killer["scenario"]], killer))
        killed = []
        restore_index = 0
        with apply_mutation(world, ident):
            for index, (killer, (prior, applicable)) in enumerate(zip(killers, baseline, strict=True)):
                if "golden" in killer:
                    observed = {"oracle_golden"} if oracle_values(world, scenarios) != golden else set()
                    current = applicable
                    named = applicable
                else:
                    observed, current = await _killer(world, by_id[killer["scenario"]], killer)
                    named = set(killer.get("checks", []))
                    if not named and "probe" in killer:
                        named = applicable
                    if not named or named - applicable:
                        raise ValueError(f"{ident} killer must name applicable checks or a probe")
                failures = sorted((observed - prior) & named & current)
                if failures:
                    restore_index = index
                    killed.append({"scenario": killer.get("scenario", ""), "probe": killer.get("probe"), "checks": failures})
        if killers:
            restored_killer = killers[restore_index]
            if "golden" in restored_killer:
                restored = (set(), {"oracle_golden"}) if oracle_values(world, scenarios) == golden else None
            else:
                restored = await _killer(world, by_id[restored_killer["scenario"]], restored_killer)
            if restored != baseline[restore_index]:
                raise HarnessError(f"{ident} failed to restore its baseline")
        summary[ident] = {"killed": bool(killed), "killers": killed}
    return summary


def mutation_manifest(path: Path):
    from evals.harness.mutations import MUTATION_IDS
    from evals.harness.runner import read_yaml

    doc = read_yaml(path)
    items = doc["mutations"] if isinstance(doc, dict) else doc
    if {item["id"] for item in items} != set(MUTATION_IDS):
        raise ValueError("Mutation manifest must declare M01–M12 and HM1–HM3")
    return items


def read_golden(path):
    if not path.is_file():
        return None
    doc = json.loads(path.read_text(encoding="utf-8"))
    return doc.get("oracles", doc)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", type=Path, default=SCENARIOS_DIR)
    parser.add_argument("--mutations", type=Path)
    parser.add_argument("--now-utc", type=_parse_now, default=DEFAULT_NOW)
    parser.add_argument("--golden", type=Path, default=BASELINES_DIR / "oracle-golden.json")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(argv)
    from evals.harness.runner import load_scenarios, oracle_values
    from evals.harness.world import World
    from evals.warehouse.transpile import HarnessUnsupportedSQL

    started = time.monotonic()
    try:
        scenarios = load_scenarios(args.scenarios)
        directory = args.scenarios if args.scenarios.is_dir() else args.scenarios.parent
        manifest = mutation_manifest(args.mutations or directory / "mutations.yaml")
        with World(args.now_utc) as world:
            golden = read_golden(args.golden) if args.now_utc == DEFAULT_NOW else oracle_values(world, scenarios)
            results = asyncio.run(run_mutations(world, scenarios, manifest, golden=golden))
    except (OSError, ValueError, KeyError, ValidationError, HarnessError, HarnessUnsupportedSQL) as exc:
        print(f"Mutation run failed: {exc}", file=sys.stderr)
        return 2
    killed = sum(entry["killed"] for entry in results.values())
    if args.report:
        write_json(args.report, {"now_utc": args.now_utc.isoformat(), "scenario_digest": scenario_digest(scenarios),
                                 "mutations": results})
    print(f"{killed}/{len(results)} mutations killed in {time.monotonic() - started:.2f}s")
    for ident, entry in results.items():
        if not entry["killed"]:
            print(f"{ident} survived")
    return 0 if killed == len(results) else 1
