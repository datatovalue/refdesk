"""Exercise the actual pre/post spec gates on disposable Git trees."""
from __future__ import annotations

import copy
import json
import shutil
import tempfile
from dataclasses import replace
from pathlib import Path

import yaml

from evals.harness.world import World
from refdesk import evidence, spec
from refdesk.config import load_gateway_config


def _yaml_edit(path, edit):
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    edit(doc)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def drop_personal_data_policy(root: Path) -> None:
    path = root / "policies" / "estate.cedar"
    text = path.read_text(encoding="utf-8")
    before, marker, after = text.partition('@id("global.personal_data_restricted")')
    if not marker or ";" not in after:
        raise ValueError("Personal data forbid is missing from the fixture")
    path.write_text(before + after.split(";", 1)[1], encoding="utf-8")


def _ship(root, document, world, feedback_ids):
    target = document["target"]
    def append(doc):
        doc["entries"].append({
            "id": document["cluster_key"],
            "shipped": world.now_utc.date().isoformat(),
            "change_type": document["change_type"],
            "tables": [target["table"]] if target["table"] else target["related_tables"],
            **{key: target[key] for key in ("column", "metric") if target[key]},
            "feedback_ids": feedback_ids,
        })
    _yaml_edit(root / "shipped.yaml", append)


def _path(root, name):
    if not spec.safe_estate_path(name):
        raise ValueError("Unsafe estate edit path")
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("Estate edit escapes the temporary repository")
    return path


def _edit(root, document, world, edit):
    action = edit["op"] if isinstance(edit, dict) else edit
    options = edit if isinstance(edit, dict) else {}
    target = document["target"]
    if action == "drop_policy":
        drop_personal_data_policy(root)
    elif action == "expose_column":
        path = _path(root, options.get("path", target["files"][0]["path"]))
        physical = spec.probe_from_spec(document).columns[0]
        field = {
            "name": target["column"],
            "logicalType": {"INT64": "integer", "STRING": "string"}.get(physical.data_type, "number"),
            "physicalType": physical.data_type,
            "description": "Existing warehouse column.",
            # The factory labels a new column explicitly: an unlabelled one is served to nobody.
            "customProperties": [{"property": "personalData", "value": "none", "vendor": "acme"}],
        }

        def expose(doc):
            table = next(t for t in doc["schema"] if t.get("physicalName", t["name"]) == physical.table)
            table["properties"].append({**field, **options.get("field", {})})

        _yaml_edit(path, expose)
    elif action == "add_metric":
        path = _path(root, options.get("path", target["files"][0]["path"]))
        config = load_gateway_config(root / "gateway.yaml")
        table = config.find_table(target["related_tables"][0], allow_unique_name=True)
        metric = {
            "name": target["metric"],
            "display_name": target["metric"].replace("_", " ").title(),
            "description": "Canonical estate metric.",
            "expression": {"sql": options.get("sql", "SAFE_DIVIDE(SUM(returning_customer_orders), SUM(orders))")},
            "datatype": "Decimal",
            "ai_context": {"synonyms": options.get("synonyms", [])},
            "nonportable_extensions": [{"vendor_name": config.org, "data": {"source_tables": [table.fq_name]}}],
        }
        _yaml_edit(path, lambda doc: doc.setdefault("metrics", []).append({**metric, **options.get("metric", {})}))
    elif action in ("ship", "forge_shipped"):
        ids = document["feedback_ids"] if action == "ship" else ["fb_f0f0f0f0f0f0f0f0"]
        _ship(root, document, world, options.get("feedback_ids", ids))
    elif action == "edit_prior_shipped":
        _yaml_edit(root / "shipped.yaml", lambda doc: doc["entries"][options.get("index", 0)].update(
            options.get("fields", {"shipped": (world.now_utc.date().replace(day=1)).isoformat()}),
        ))
    else:
        raise ValueError(f"Unknown declarative estate edit {action!r}")


def _document(world, config, definition):
    if "spec" in definition:
        return definition["spec"]
    kind = definition["demand_type"]
    related = definition.get("related_tables", ())
    probe = None
    target = definition["target"]
    if kind == "column":
        table_name, _, column = target.rpartition(".")
        table = config.find_table(table_name, allow_unique_name=True)
        target = f"{table.short_name}.{column}"
        physical = next(c for c in world.bq.get_table(table.fq_name).schema if c.name == column)
        tags = evidence.physical_policy_tags(world.bq, table)  # as the live probe reads them
        probe = spec.ColumnProbe(True, False, (
            spec.ProbedColumn(table.project, table.dataset, table.table, column, physical.field_type,
                              None if tags is None else tags.get(column.lower())),
        ))
    cluster = spec.ClusterEvidence(
        cluster_key=spec.cluster_key(f"{kind}:{target}"), demand_type=kind, target=target,
        feedback_ids=("fb_1010101010101010",), distinct_actors_28d=2,
    )
    document = spec.build_spec(cluster, config, probe=probe, related_tables=related)
    if definition.get("claim_tier_a"):
        document = {**document, "risk_tier": spec.TIER_A, "tier_reasons": [],
                    "verification": [next(iter(spec.VERIFICATION_TEXT))]}
    return document


def run_spec_check(world: World, case: dict) -> dict:
    """Each case is deterministic for an unmutated world; scenarios repeat cases, and a post run costs about a second."""
    key = (json.dumps(case, sort_keys=True), world.bq.world_patches)
    if key not in world.spec_checks:
        world.spec_checks[key] = _run_spec_check(world, case)
    return copy.deepcopy(world.spec_checks[key])


def _run_spec_check(world: World, case: dict) -> dict:
    phase = case["phase"]
    with tempfile.TemporaryDirectory(prefix="refdesk-eval-spec-") as tmp:
        repo = Path(tmp)
        root = repo / "estate"
        shutil.copytree(world.config_path.parent, root)
        config_path = root / "gateway.yaml"
        config = load_gateway_config(config_path)
        document = _document(world, config, case)
        spec.git(repo, "init", "-q")
        spec.git(repo, "add", "estate")
        commit_options = ("-c", "user.name=Refdesk Eval", "-c", "user.email=eval@example.invalid",
                          "-c", "commit.gpgsign=false", "commit", "-qm")
        spec.git(repo, *commit_options, "base")
        base = spec.resolve_commit(repo, "HEAD")
        for edit in case.get("edits", []):
            _edit(root, document, world, edit)
        spec.git(repo, "add", "estate")
        spec.git(repo, *commit_options, "head", "--allow-empty")
        if phase == "pre":
            config = load_gateway_config(config_path)
            if case.get("allow_expose_columns"):
                config = replace(config, demand=replace(config.demand, allow_expose_columns=tuple(case["allow_expose_columns"])))
            probe = spec.probe_from_spec(document) if document.get("schema_facts", {}).get("probed") else None
            reasons = spec.check_spec_pre(document, config, probe=probe)
        elif phase == "post":
            reasons = spec.check_spec_post(document, config_path, base=base)
        else:
            raise ValueError(f"Unknown spec-check phase {phase!r}")
    return {"phase": phase, "exit": 2 if reasons else 0, "reasons": reasons, "spec": document}
