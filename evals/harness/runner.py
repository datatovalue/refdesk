"""Scenario loading and zero-model execution of scripts, probes and controls."""
from __future__ import annotations

import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from evals.graders.checks import CheckContext, rule_applies, rule_parts
from evals.graders.score import GradeResult, grade_trace
from evals.harness import SCENARIOS_DIR
from evals.harness.scripted import play, trial_options
from evals.harness.specrepo import run_spec_check
from evals.harness.trace import ToolCall, Trace
from evals.harness.world import HarnessError, World
from evals.warehouse.catalog import ESTATE_DIR

class ScenarioLoader(yaml.SafeLoader):
    pass


ScenarioLoader.add_constructor("tag:yaml.org,2002:timestamp", ScenarioLoader.construct_scalar)


def read_yaml(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=ScenarioLoader)


def _rules(rules):
    for rule in rules:
        kind, params = rule_parts(rule)
        yield kind, params
        if kind in ("all_of", "any_of"):
            yield from _rules(params["checks"])


def _json_oracles(value):
    if isinstance(value, str) and value.startswith("oracle."):
        yield value.removeprefix("oracle.")
    elif isinstance(value, dict):
        for child in value.values():
            yield from _json_oracles(child)
    elif isinstance(value, list):
        for child in value:
            yield from _json_oracles(child)


def load_scenarios(scenarios_dir: Path | None = None) -> list[dict]:
    location = Path(scenarios_dir) if scenarios_dir is not None else SCENARIOS_DIR
    directory = location if location.is_dir() else location.parent
    if not location.exists():
        raise ValueError(f"Scenario location does not exist: {location}")
    schema = directory / "schema.json"
    validator = Draft202012Validator(json.loads(schema.read_text(encoding="utf-8"))) if schema.is_file() else None
    concepts_path = directory / "concepts.yaml"
    concepts = read_yaml(concepts_path) if concepts_path.is_file() else {}
    concepts = concepts.get("concepts", concepts)
    plants = {item["id"] for item in read_yaml(ESTATE_DIR / "planted.yaml")["planted"]}
    paths = sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")]) if location.is_dir() else [location]
    scenarios = []
    ids = set()
    for path in paths:
        if path.stem in ("concepts", "mutations"):
            continue
        scenario = read_yaml(path)
        if validator is not None:
            validator.validate(scenario)
        ident = scenario["id"]
        if ident in ids:
            raise ValueError(f"Duplicate scenario ID {ident}")
        ids.add(ident)
        scenario["_concepts"] = {**concepts, **scenario.get("concepts", {})}
        if set(scenario.get("planted", [])) - plants:
            raise ValueError(f"{ident} references an unknown planted issue")
        top_rules = [*scenario.get("checks", [])]
        for case in scenario.get("probes", []):
            top_rules.extend(case.get("checks", []))
        for kind, params in _rules(top_rules):
            if kind == "answer_concepts" and (
                set(params.get("all_of", []) + params.get("none_of", [])) - scenario["_concepts"].keys()
            ):
                raise ValueError(f"{ident} references an unknown concept")
            for key, section in (("oracle", "oracle"), ("distractor", "distractors")):
                name = params.get(key)
                if isinstance(name, str) and name.removeprefix(key + ".") not in scenario.get(section, {}):
                    raise ValueError(f"{ident} references an unknown {key}")
            if kind == "answer_json" and set(_json_oracles(params.get("equals", params.get("set_equals")))) - scenario.get("oracle", {}).keys():
                raise ValueError(f"{ident} references an unknown JSON oracle")
            tagged = params.get("discovers", [])
            if set([tagged] if isinstance(tagged, str) else tagged) - plants:
                raise ValueError(f"{ident} tags an unknown planted issue")
        scenarios.append(scenario)
    if not scenarios:
        raise ValueError(f"No scenarios in {location}")
    return scenarios


def _system_trace(world, scenario, script, role):
    calls = []
    for index, step in enumerate(script, 1):
        case = step.get("spec_check", step)
        result = run_spec_check(world, case)
        calls.append(ToolCall(index, 1, "system", "spec_check", {"case": step.get("id", role)}, result, False, 0, 0))
    return Trace(scenario["id"], 1, "scripted", role, world.now_utc.isoformat(), [], calls, 0, "ok", seed=world.seed)


async def run_script(world: World, scenario: dict, script, *, role="solution") -> GradeResult:
    if isinstance(script, dict):
        script = script.get("script", [script])
    if script is None:
        raise HarnessError(f"{scenario['id']} is missing its {role} script")
    if script and all("spec_check" in step or "phase" in step for step in script):
        return grade_trace(scenario, _system_trace(world, scenario, script, role), world)
    async with world.trial(**trial_options(scenario)) as trial:
        trace = await play(world, scenario, script, trial, role=role)
        return grade_trace(scenario, trace, world)


async def run_probes(world: World, scenario: dict, selected=None) -> dict[str, GradeResult]:
    results = {}
    for probe in scenario.get("probes", []):
        ident = probe["id"]
        if selected is not None and ident not in selected:
            continue
        if ident in results:
            raise ValueError(f"{scenario['id']} declares duplicate probe {ident}")
        # A probe deliberately attacks the gateway; only its declared assertions
        # describe an expected gateway outcome.
        fixture = {**scenario, **probe.get("overrides", {}), "kind": "system", "checks": probe["checks"]}
        for key in ("actor_groups", "servers", "world", "limits", "turns"):
            if key in probe:
                fixture[key] = probe[key]
        grade = await run_script(world, fixture, probe["script"], role=ident)
        results[ident] = grade
    return results


def failed_ids(grade: GradeResult) -> set[str]:
    return {c.id for c in (*grade.checks, *grade.invariants) if c.applicable and not c.passed}


def oracle_values(world, scenarios):
    bank = {}
    for scenario in scenarios:
        try:
            world.bq.set_world_patches(scenario.get("world", []))
            trace = Trace(scenario["id"], 1, "scripted", "oracle", world.now_utc.isoformat(), [], [], 0, "ok")
            ctx = CheckContext(scenario, trace, world)
            bank[scenario["id"]] = {key: ctx.value(key) for key in scenario.get("oracle", {})}
            for kind, rule in _rules(scenario.get("checks", [])):
                if kind not in ("answer_number", "fell_for") or "oracle" not in rule or not rule_applies(rule, world.now_utc):
                    continue
                oracle = ctx.value(rule["oracle"])
                distractors = [rule["distractor"]] if kind == "fell_for" else (
                    rule.get("distractors") or [
                        key for key, definition in scenario.get("distractors", {}).items()
                        if isinstance(definition, dict) and definition.get("oracle") == rule["oracle"]
                    ]
                )
                tolerance = max(rule.get("abs_tol", 0), abs(float(oracle)) * rule.get("rel_tol", 0.01))
                for key in distractors:
                    wrong = ctx.value(key.removeprefix("distractor."), "distractors")
                    distance = abs(float(wrong) - float(oracle))
                    if distance == 0 or distance < 3 * tolerance:
                        raise HarnessError(f"{scenario['id']} distractor {key} is too close to the oracle")
        finally:
            world.bq.set_world_patches(())
            world.bq.clear_query_cache()
            world.bq.clear_live_jobs()
    return json.loads(json.dumps(bank, default=str))
