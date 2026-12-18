"""Rebuild a run's report.json and scorecard.md from its stored rows, or regrade its stored traces.

`python -m evals report <run_dir>` rebuilds from `run.json` and `results.jsonl` (a crashed run gets a report too,
marked incomplete). `--regrade` grades every stored trace again with the current graders, against a fresh world at
the run's frozen `now_utc` and seed, and writes `report.regraded.json` and `scorecard.regraded.md` beside the
originals. No model is called either way.

A regrade first compares the estate and scenario digests with the run's. When they differ it refuses;
`--update-digests` regrades anyway. Either way the run keeps the digests it was executed with. With unchanged inputs
the header is kept as it was (only the grading version can change), so an unchanged regrade reproduces `report.json`
byte for byte; with changed inputs the report adds `regraded: true` and the digests it was graded with
(`regrade_estate_digest`, `regrade_scenario_digest`), and `diff` refuses it, since the recorded answers belong to the
old inputs. A trace whose grading raises becomes a terminal harness_error, as in live.

Runs written before the resume policy and token-cap flag existed are rebuilt with resume policy `legacy_unverified`
(which `diff` never compares), effective dates derived from `now_utc` and `over_token_cap` unknown.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

from evals.adapters.base import private_out_dir, write_private
from evals.adapters.replay import read_results, regrade
from evals.commands.live import HarnessUnavailable, WorldHarness, grade_safely, input_digests
from evals.report.build import ReportInvalid, build_report, dumps, upgrade_legacy
from evals.report.scorecard import render_scorecard


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m evals report", description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--regrade", action="store_true", help="grade the stored traces again with the current graders")
    parser.add_argument("--update-digests", action="store_true",
                        help="with --regrade: grade against changed estate/scenario inputs (the report records "
                             "both digest pairs and diff refuses it)")
    return parser


def read_header(run_dir: Path) -> dict[str, Any]:
    header = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    if not isinstance(header, dict) or not {"run", "adapters", "matrix"} <= set(header):
        raise ReportInvalid(f"{run_dir / 'run.json'}: expected run, adapters and matrix")
    return header


def write_outputs(run_dir: Path, report: dict[str, Any], suffix: str = "") -> tuple[Path, Path]:
    report_path, card_path = run_dir / f"report{suffix}.json", run_dir / f"scorecard{suffix}.md"
    write_private(report_path, dumps(report), root=run_dir)
    write_private(card_path, render_scorecard(report), root=run_dir)
    return report_path, card_path


def rebuild(run_dir: Path) -> dict[str, Any]:
    header = read_header(run_dir)
    run, rows = upgrade_legacy(header["run"], read_results(run_dir / "results.jsonl"))
    return build_report(run=run, adapters=header["adapters"], matrix=header["matrix"], results=rows)


def _regraded(run_dir: Path, *, update_digests: bool = False) -> dict[str, Any]:
    header = read_header(run_dir)
    current = input_digests()
    changed = {key: (header["run"].get(key), value) for key, value in current.items() if header["run"].get(key) != value}
    if changed and not update_digests:
        raise ValueError(f"the grading inputs changed since the run ({changed}); pass --update-digests to regrade "
                         "anyway (the regraded report is then not comparable)")
    now = dt.datetime.fromisoformat(header["run"]["now_utc"].replace("Z", "+00:00"))
    harness = WorldHarness(now, seed=header["run"]["seed"])
    try:
        scenarios = {s["id"]: s for s in harness.scenarios(None)}
        rows = regrade(run_dir, lambda env: grade_safely(harness, scenarios[env["trace"]["scenario_id"]], env["trace"]))
        run, rows = upgrade_legacy(header["run"], rows)
        run["grading_version"] = harness.grading_version
        if changed:
            run.update(regraded=True, regrade_estate_digest=current["estate_digest"],
                       regrade_scenario_digest=current["scenario_digest"])
    finally:
        harness.close()
    return build_report(run=run, adapters=header["adapters"], matrix=header["matrix"], results=rows)


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    try:
        run_dir = private_out_dir(args.run_dir)
        report = _regraded(run_dir, update_digests=args.update_digests) if args.regrade else rebuild(run_dir)
    except (OSError, ValueError, KeyError, HarnessUnavailable) as exc:
        print(f"cannot build the report: {exc}", file=sys.stderr)
        return 2
    paths = write_outputs(run_dir, report, ".regraded" if args.regrade else "")
    missing = report["summary"]["completeness"]["missing"]
    print(f"wrote {paths[0]} and {paths[1]}" + (f" (incomplete: {len(missing)} trials missing)" if missing else ""))
    return 0
