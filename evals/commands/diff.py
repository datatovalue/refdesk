"""Gate a candidate report against a baseline: exit 0 clean, 1 regression, 2 not comparable.

`python -m evals diff <baseline.json> <candidate.json> [--max-drop 0.05] [--scenario-drop 0.5] [--out diff.md]`
prints a Markdown summary for a pull-request comment. An unreadable or invalid report is "not comparable" (2).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from evals.report.build import ReportInvalid, load_report
from evals.report.diff import EXIT_INCOMPARABLE, diff_reports


def _fraction(low_inclusive: bool):
    def parse(text: str) -> float:
        value = float(text)
        if not (0 <= value <= 1 if low_inclusive else 0 < value <= 1):
            raise argparse.ArgumentTypeError(f"must be in {'[' if low_inclusive else '('}0, 1]")
        return value
    return parse


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m evals diff", description=__doc__.splitlines()[0])
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--max-drop", type=_fraction(True), default=0.05,
                        help="largest allowed drop of the overall pass rate (default: %(default)s)")
    parser.add_argument("--scenario-drop", type=_fraction(False), default=0.5,
                        help="a (model, scenario) pass-rate drop of at least this is a regression (default: %(default)s)")
    parser.add_argument("--out", type=Path, help="also write the Markdown here")
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    try:
        baseline, candidate = load_report(args.baseline), load_report(args.candidate)
    except (OSError, ReportInvalid) as exc:
        print(f"not comparable: {exc}", file=sys.stderr)
        return EXIT_INCOMPARABLE
    result = diff_reports(baseline, candidate, max_drop=args.max_drop, scenario_drop=args.scenario_drop)
    print(result.markdown, end="")
    if args.out:
        args.out.write_text(result.markdown, encoding="utf-8")
    return result.exit_code
