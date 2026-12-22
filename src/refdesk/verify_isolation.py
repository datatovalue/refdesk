"""`refdesk verify-isolation`: read-only proof that each declared view is readable while the physical tables behind it
stay refused, both by BigQuery IAM and by the gateway's own guard.

Run it as the gateway's service account. For each view (every declared `physical_type: view`, or each `--view`), with
BigQuery's cache off and every job capped at `bigquery.limits.max_bytes_billed_gib`:

1. view: `SELECT 1 FROM <view> [WHERE <bounded partition filter>] LIMIT 1` runs as a dry run and as a real job; both
   must run (both denied is FAIL `view_unreadable`). The dry run's `referenced_tables` lists the base tables behind the
   view, the tables checked next. They are found afresh on every run, so a run right after a snapshot swap (SQLMesh
   publishing `v_orders__<new hash>`) checks the newly published table; no snapshot name is ever configured.
2. direct: each base table, and each `--forbid-table`, gets `SELECT 1 FROM <table> LIMIT 1` as a dry run and a job.
   Both must be denied access. Either one running is FAIL `direct_table_readable`; any other error is INDETERMINATE.
3. gateway: the same SQL through the gateway's guard (Layers 1-4, as the configured `default_groups` or `--groups`)
   must be refused as `outside_dataset` or `policy_denied`. Allowed is FAIL `gateway_allowed_underlying`.

No row value and no provider message is ever reported. Refdesk never changes a view, a table or an IAM binding.
"""
from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlglot import exp

from refdesk.config import GatewayConfig, TableSpec
from refdesk.policy import PolicyEngine
from refdesk.query_guard import (
    DryRunFacts,
    QueryRejected,
    analyze_sql_ast,
    check_ast_and_policies,
    check_dry_run,
    check_sql_text,
    check_table_name,
)
from refdesk.triage import _partition_filter, _partition_type
from refdesk.verify_tags import DENIED, OK, Phases, _error_detail, phase_text, probe

PASS, INDETERMINATE, FAIL = "PASS", "INDETERMINATE", "FAIL"
STATUSES = (PASS, INDETERMINATE, FAIL)
# The guard's refusals that mean "this table is not served here"; any other refusal (a missing partition filter, an
# uncontracted column) would let a differently written query through.
_ISOLATING_REFUSALS = ("outside_dataset", "policy_denied")
TableKey = tuple[str, str, str]


@dataclass(frozen=True)
class Check:
    kind: str                # "view" | "direct" | "gateway" | "client"
    view: str                # the view a table was found behind; "" for a `--forbid-table` or a "client" finding
    table: str               # the table probed (the view itself for a "view" check); "" for a "client" finding
    status: str              # one of STATUSES
    reason: str
    outcome: str = ""        # a probe's phases: `ok`, `denied`, `error`, or `<dry run>/<job>` when they differ
    error_class: str = ""    # the guard's refusal class
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        always = ("kind", "view", "table", "status", "reason")
        return {key: value for key, value in dataclasses.asdict(self).items() if key in always or value}


def client_unavailable(exc: BaseException) -> list[Check]:
    """The report of a run whose BigQuery client could not be built (no ADC, a bad project): nothing was verified."""
    return [Check("client", "", "", INDETERMINATE, "client_unavailable", detail=_error_detail(exc))]


def _fq(key: TableKey) -> str:
    return ".".join(key)


def probe_sql(key: TableKey, where: str = "") -> str:
    """`SELECT 1 FROM <project>.<dataset>.<table> [WHERE <where>] LIMIT 1`, every identifier quoted."""
    project, dataset, table = key
    name = exp.Table(
        this=exp.to_identifier(table, quoted=True),
        db=exp.to_identifier(dataset, quoted=True),
        catalog=exp.to_identifier(project, quoted=True),
    ).sql(dialect="bigquery")
    return f"SELECT 1 FROM {name}" + (f" WHERE {where}" if where else "") + " LIMIT 1"


def views_to_verify(config: GatewayConfig, names: Sequence[str]) -> tuple[list[TableSpec], list[str]]:
    """(declared tables to verify, names that match no declared table). With no `names`, every declared view; else
    each declared table whose `project.dataset.table`, `dataset.table` or `dataset_id` is one of `names`."""
    declared = list(config.physical_tables().values())
    if not names:
        return [t for t in declared if t.physical_type == "view"], []
    found: list[TableSpec] = []
    unknown: list[str] = []
    for name in names:
        match = next((t for t in declared if name.strip("`") in (t.fq_name, t.short_name, t.dataset_id)), None)
        if match is None:
            unknown.append(name)
        elif match not in found:
            found.append(match)
    return found, unknown


def _table_key(name: str) -> TableKey | None:
    """`name` as (project, dataset, table); None unless it is a safe, fully qualified table name."""
    try:
        parts = tuple(check_table_name(name).split("."))
    except QueryRejected:
        return None
    return parts if len(parts) == 3 else None  # type: ignore[return-value]


def direct_verdict(phases: Phases) -> tuple[str, str]:
    """(status, reason) of a direct read of a base table: only denied in both the dry run and the job passes."""
    if OK in phases:
        return FAIL, "direct_table_readable"
    if phases == (DENIED, DENIED):
        return PASS, "direct_denied"
    return INDETERMINATE, "probe_error"


def gateway_verdict(config: GatewayConfig, engine: PolicyEngine, groups: tuple[str, ...], key: TableKey) -> tuple[str, str, str]:
    """(status, reason, refusal class) of the guard's answer to `SELECT 1 FROM <key> LIMIT 1`, run through the same
    layers as the gateway's `run_query`; Layer 4 gets the dry-run facts such a query would report."""
    sql = probe_sql(key)
    try:
        check_sql_text(sql, max_chars=config.limits.max_sql_chars)
        ast = analyze_sql_ast(sql, config.data_project, config.default_dataset)
        check_ast_and_policies(ast, config, engine, groups)
        check_dry_run(DryRunFacts("SELECT", [key], [], 0, (("f0_", "INT64", "NULLABLE"),)), config, ast_facts=ast)
    except QueryRejected as exc:
        if exc.error_class in _ISOLATING_REFUSALS:
            return PASS, "gateway_refused", exc.error_class
        return INDETERMINATE, "gateway_refused_other", exc.error_class
    return FAIL, "gateway_allowed_underlying", ""


def _view_check(view: TableSpec, phases: Phases, detail: str, underlying: list[TableKey]) -> Check:
    if phases == (OK, OK):
        status, reason = (PASS, "view_readable") if underlying else (INDETERMINATE, "no_underlying_tables")
    elif phases == (DENIED, DENIED):
        status, reason = FAIL, "view_unreadable"   # the gateway's own identity cannot read a view it serves
    else:
        status, reason = INDETERMINATE, "probe_error"
    return Check("view", view.fq_name, view.fq_name, status, reason, outcome=phase_text(phases), detail=detail)


def verify_isolation(
    bq: Any,
    config: GatewayConfig,
    *,
    views: Sequence[str] = (),
    forbid_tables: Sequence[str] = (),
    groups: Sequence[str] | None = None,
) -> list[Check]:
    """Every check of every view and `--forbid-table`, the guard's as `groups` (default: `auth.default_groups`)."""
    groups = tuple(groups) if groups is not None else config.default_groups
    engine = PolicyEngine(config)
    cap = config.limits.max_bytes_billed
    targets, unknown = views_to_verify(config, views)
    checks = [Check("view", "", name, INDETERMINATE, "view_not_declared") for name in unknown]
    if not targets and not unknown:
        checks.append(Check("view", "", "", INDETERMINATE, "no_views",
                            detail="no declared table has `physical_type: view`; name one with --view"))
    probed: dict[TableKey, tuple[Phases, str]] = {}  # each table is read once, however many views it backs

    def isolation(view: str, key: TableKey) -> list[Check]:
        if key not in probed:
            phases, detail, _dry = probe(bq, probe_sql(key), cap=cap, purpose="verify_isolation")
            probed[key] = (phases, detail)
        phases, detail = probed[key]
        status, reason = direct_verdict(phases)
        g_status, g_reason, g_class = gateway_verdict(config, engine, groups, key)
        return [
            Check("direct", view, _fq(key), status, reason, outcome=phase_text(phases), detail=detail),
            Check("gateway", view, _fq(key), g_status, g_reason, error_class=g_class),
        ]

    for view in targets:
        own: TableKey = (view.project, view.dataset, view.table)
        if _table_key(view.fq_name) is None:
            checks.append(Check("view", view.fq_name, view.fq_name, INDETERMINATE, "unsafe_identifier"))
            continue
        if view.require_partition_filter and view.partition_field and _partition_type(view) == "INT64":
            # No integer range follows from the contract; a guessed one could read nothing or too much.
            checks.append(Check("view", view.fq_name, view.fq_name, INDETERMINATE, "partition_filter_unknown"))
            continue
        phases, detail, dry = probe(bq, probe_sql(own, _partition_filter(view, config)), cap=cap,
                                    purpose="verify_isolation")
        underlying: list[TableKey] = []
        for ref in getattr(dry, "referenced_tables", None) or ():
            key = (str(ref.project), str(ref.dataset_id), str(ref.table_id))
            if key != own and key not in underlying:
                underlying.append(key)
        checks.append(_view_check(view, phases, detail, underlying))
        for key in underlying:
            checks.extend(isolation(view.fq_name, key))
    for name in forbid_tables:
        key = _table_key(name)
        if key is None:
            checks.append(Check("direct", "", name, INDETERMINATE, "unsafe_identifier",
                                detail="name a fully qualified project.dataset.table"))
            continue
        checks.extend(isolation("", key))
    return checks


def summarize(checks: list[Check], groups: tuple[str, ...]) -> tuple[int, dict[str, Any]]:
    """(exit code, report). Exit 0 only when every check passed; 2 on any FAIL; 1 otherwise (some INDETERMINATE)."""
    counts = {status: sum(c.status == status for c in checks) for status in STATUSES}
    if counts[FAIL]:
        code, status = 2, "fail"
    elif counts[INDETERMINATE] or not checks:  # never empty: no target is itself an INDETERMINATE finding
        code, status = 1, "indeterminate"
    else:
        code, status = 0, "pass"
    return code, {"status": status, "groups": list(groups), "counts": counts, "checks": [c.to_dict() for c in checks]}


def render_text(report: dict[str, Any]) -> str:
    lines = [f"{'STATUS':<14}{'KIND':<9}{'TABLE':<64}REASON"]
    for check in report["checks"]:
        extra = [
            f"{key}={value}" for key in ("view", "outcome", "error_class", "detail")
            if (value := check.get(key)) and not (key == "view" and value == check["table"])
        ]
        lines.append(f"{check['status']:<14}{check['kind']:<9}{check['table']:<64}{check['reason']}  {' '.join(extra)}".rstrip())
    counts = ", ".join(f"{n} {status}" for status, n in report["counts"].items())
    lines.append(f"verify-isolation: {report['status']} ({counts}) as groups {', '.join(report['groups']) or '(none)'}")
    return "\n".join(lines) + "\n"
