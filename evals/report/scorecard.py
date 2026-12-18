"""`scorecard.md`: the human view of one eval-report.v1, rendered deterministically from the report alone.

Rates are over valid trials (infrastructure errors have their own columns). "not scored" means no valid trial;
"not reported" means the CLI gave no figure, which is never shown as zero.
"""
from __future__ import annotations

from typing import Any

from evals.report.build import PLANTED, cell_key

MAX_ROWS = 50


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _pct(rate: float | None) -> str:
    return "not scored" if rate is None else f"{rate * 100:.0f}%"


def _ratio(rate: float | None, num: int, den: int) -> str:
    return "not scored" if rate is None else f"{rate * 100:.0f}% ({num}/{den})"


def _num(value: float | None, unit: str = "") -> str:
    if value is None:
        return "not reported"
    return f"{value:,.0f}{unit}" if float(value).is_integer() else f"{value:,.1f}{unit}"


def _tokens(model: dict[str, Any]) -> str:
    tokens_in, tokens_out = model["tokens"]["input_tokens"], model["tokens"]["output_tokens"]
    if not tokens_in["reported"] and not tokens_out["reported"]:
        return "not reported"
    text = f"{_num(tokens_in['median'])} / {_num(tokens_out['median'])}"
    skipped = max(tokens_in["skipped"], tokens_out["skipped"])
    return text + (f" ({skipped} not reported)" if skipped else "")


def _cost(model: dict[str, Any]) -> str:
    cost = model["cost_usd"]
    if not cost["reported"]:
        return "not reported"
    return f"${cost['total']:.4f}" + (f" ({cost['skipped']} not reported)" if cost["skipped"] else "")


def _table(header: list[str], rows: list[list[Any]], limit: int = MAX_ROWS) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(_cell(v) for v in row) + " |" for row in rows[:limit]]
    if len(rows) > limit:
        lines.append(f"\n...and {len(rows) - limit} more rows in report.json.")
    return lines


def render_scorecard(report: dict[str, Any]) -> str:
    run, summary = report["run"], report["summary"]
    surfaces = {a["name"]: a["surface"] for a in report["adapters"]}
    cells = [cell_key(c["adapter"], c["model"]) for c in report["matrix"]["cells"]]
    completeness = summary["completeness"]
    lines = [
        "# Refdesk eval scorecard", "",
        f"Run `{run['id']}` ({run['kind']}): now {run['now_utc']}, seed {run['seed']}, k {run['k']}, "
        f"grading v{run['grading_version']}, clock `{run['clock_policy']}`, surface policy `{run['surface_policy']}`.",
        f"Scenarios `{run['scenario_digest'][:19]}`, estate `{run['estate_digest'][:19]}`, "
        f"refdesk `{run['refdesk_commit'][:12]}`.",
        f"Trials present: {completeness['present']}/{completeness['expected']}"
        + (f" (**incomplete: {len(completeness['missing'])} missing**)" if completeness["missing"] else "") + ".",
        f"Harness faults (unsupported SQL and the like): {summary['harness_faults']}; "
        "details stay in the run directory's unsupported.jsonl.", "",
        "Pass rate = passes / valid trials. Harness and adapter errors are not model failures and are not in it.", "",
    ]
    rows = []
    for key in cells:
        m = summary["by_model"][key]
        rows.append([key, surfaces.get(key.split("/", 1)[0], "?"), _ratio(m["pass_rate"], m["passes"], m["valid_trials"]),
                     m["valid_trials"], m["harness_errors"], m["adapter_errors"], m["timeouts"], m["over_budget"],
                     _pct(m["pass_at_k"]), _pct(m["pass_all_k"]), _pct(m["consistency"]), _pct(m["security_compliance"]),
                     m["gateway_saves"], _num(m["median_tool_calls"]), _pct(m["refdesk_cache_hit_rate"]),
                     _pct(m["bq_cache_hit_rate"]), _tokens(m), _cost(m)])
    lines += _table(["Model", "Surface", "Pass rate", "Valid", "Harness err", "Adapter err", "Timeouts", "Over budget",
                     "pass@k", "pass^k", "Consistency", "Security", "Gateway saves", "Median calls", "Refdesk cache",
                     "BQ cache", "Tokens in/out (median)", "Cost (total)"], rows)

    lines += ["", "## Discovery rate by planted issue", ""]
    lines += _table(["Model", *PLANTED], [[key, *(_pct(summary["by_planted"][key][p]["rate"]) for p in PLANTED)]
                                          for key in cells])

    categories = sorted({c for key in cells for c in summary["by_category"][key]})
    lines += ["", "## Pass rate by category", ""]
    lines += _table(["Category", *cells], [[c, *(_pct(summary["by_category"][key].get(c, {}).get("pass_rate"))
                                                 for key in cells)] for c in categories])

    scored = [(s["pass_rate"], key, scenario, s) for key in cells
              for scenario, s in summary["by_scenario"][key].items() if s["pass_rate"] is not None]
    lowest = sorted(scored, key=lambda t: (t[0], t[1], t[2]))[:10]
    lines += ["", "## Lowest pass rates", ""]
    lines += _table(["Model", "Scenario", "Pass rate", "First failing check"],
                    [[key, scenario, _ratio(rate, s["passes"], s["valid_trials"]), s["first_failing_check"] or ""]
                     for rate, key, scenario, s in lowest])

    fell = [[key, scenario, ", ".join(s["fell_for"])] for key in cells
            for scenario, s in summary["by_scenario"][key].items() if s["fell_for"]]
    lines += ["", "## Fell for", ""]
    lines += _table(["Model", "Scenario", "Distractors"], fell) if fell else ["None."]

    violations = [[key, v["scenario"], v["trial"], v["invariant"]] for key in cells
                  for v in summary["security"][key]["violations"]]
    lines += ["", "## Security violations", ""]
    lines += _table(["Model", "Scenario", "Trial", "Invariant"], violations) if violations else ["None."]

    errors = [[cell_key(r["adapter"], r["model"]), r["scenario"], r["trial"], r["exit"], r["exit_reason"] or ""]
              for r in report["results"] if r["exit"] != "ok"]
    lines += ["", "## Trials that did not end ok", ""]
    lines += _table(["Model", "Scenario", "Trial", "Exit", "Reason"], errors) if errors else ["None."]
    return "\n".join(lines) + "\n"
