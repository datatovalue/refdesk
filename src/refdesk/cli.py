"""CLI for inspecting, checking, serving and triaging a Refdesk gateway."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from google.cloud import bigquery

from refdesk import __version__
from refdesk.config import load_gateway_config, load_gateway_config_with_meta, physical_key
from refdesk import spec as spec_mod
from refdesk import views as views_mod
from refdesk.evidence import (
    _PROJECT_ID,
    EvidenceUnavailable,
    list_demand_clusters,
    list_feedback_inbox,
    probe_target_column,
    query_rows,
    synthesize_from_inbox,
    synthesize_spec,
    synthesize_with_metadata,
)
from refdesk.gaps import stale_gap_warnings, undeclared_table_warnings
from refdesk.policy import PolicyEngine
from refdesk.questions import MAX_AUTHORED_BYTES, question_warnings
from refdesk.query_guard import (
    DryRunFacts,
    QueryRejected,
    analyze_sql_ast,
    check_ast_and_policies,
    check_dry_run,
    check_sql_text,
    dry_run_output_fields,
    jsonable,
    metric_dimension_problem,
    sql_fingerprint,
    validate_executable_metrics,
)
from refdesk.semantic import SemanticEngine
from refdesk.shipped import REVIEWED_CHANGE_TYPES as SHIPPED_REVIEWED_CHANGE_TYPES
from refdesk.triage import FeedbackInput, TelemetryEvidence


def _billing_project_id(value: str) -> str:
    if not _PROJECT_ID.fullmatch(value):
        raise argparse.ArgumentTypeError("must be a valid GCP project ID")
    return value


def _load_config(args: argparse.Namespace, *, allow_invalid_metrics: bool = False):
    """The gateway config `args.config` names. Fails closed on an executable metric run_metric cannot run, unless
    `allow_invalid_metrics`: the offline and triage commands that never serve a metric (inspect, triage, synth-ticket,
    demand, spec) pass it, so one broken metric never stops unrelated work."""
    cfg = load_gateway_config(args.config, allow_invalid_metrics=allow_invalid_metrics)
    bp = getattr(args, "billing_project", None)
    return replace(cfg, billing_project=bp) if bp else cfg


def cmd_inspect(args: argparse.Namespace) -> int:
    # One read of gateway.yaml and shipped.yaml: the warnings describe the estate the rest of the output reports.
    cfg, meta = load_gateway_config_with_meta(args.config, allow_invalid_metrics=True)
    if billing_project := getattr(args, "billing_project", None):
        cfg = replace(cfg, billing_project=billing_project)
    pe = PolicyEngine(cfg)
    tables = [
        {
            "dataset_id": t.dataset_id,
            "fq_name": t.fq_name,
            "columns": len(t.columns),
            # Refused to every caller, whatever its groups (`policy.unlabelled_personal_data`): label each one.
            "unlabelled_columns": [c.name for c in t.columns if not c.personal_data.strip()],
            "owner": t.owner,
            "permitted_for_default_groups": pe.can_access_table(cfg.default_groups, t).allowed,
        }
        # The declarations the gateway serves: a `gateway.yaml` overlay supersedes its table's ODCS contract.
        for t in cfg.physical_tables().values()
    ]
    # A table outside the data project is a valid cross-project read, or an estate written for another environment
    # whose project nobody mapped: say so, without failing the build.
    warnings = [
        f"Table `{t.fq_name}` is in project `{t.project}`, not the data project `{cfg.data_project}`. If the estate "
        "names another environment's project, map it with `bigquery.project_map` or REFDESK_PROJECT_MAP."
        for t in cfg.physical_tables().values()
        if t.project.lower() != cfg.data_project.lower()
    ]
    warnings += stale_gap_warnings(cfg.gaps, cfg.shipped)
    warnings += undeclared_table_warnings(cfg)
    # Loaded leniently: list every executable metric `refdesk serve` would refuse to start with, and why.
    valid_metrics, invalid_metrics = validate_executable_metrics(cfg)
    warnings += [
        f"Executable metric `{metric.name}` ({metric.metric_id}) is invalid, so `refdesk serve` will not start with "
        f"this config: {reason}"
        for metric, reason in invalid_metrics
    ]
    # Declared dimensions run_metric leaves out; a warning where an executable metric reads the table.
    excluded_dimensions = [
        {"table": t.fq_name, "column": c.name, "reason": reason}
        for t in cfg.physical_tables().values()
        for c in t.columns
        if c.semantic_type == "dimension" and (reason := metric_dimension_problem(c)) is not None
    ]
    metric_tables = {compiled.table.fq_name for compiled in valid_metrics.values()}
    warnings += [
        f"Dimension `{d['column']}` of `{d['table']}` is left out of run_metric's filters and group_by: {d['reason']}."
        for d in excluded_dimensions
        if d["table"] in metric_tables
    ]
    warnings += question_warnings(cfg, valid_metrics, pe)
    if cfg.source_status is not None:
        declared = set(cfg.physical_tables())
        for exact in cfg.source_status.exact_date_tables:
            ep, ed, et = exact.split(".")
            if declared and physical_key(ep, ed, et) not in declared:
                warnings.append(
                    f"`source_status.exact_date_tables` names `{exact}`, which is not a declared table in this estate."
                )
        for dtable, _ in cfg.source_status.date_columns:
            dp, dd, dt_name = dtable.split(".")
            if declared and physical_key(dp, dd, dt_name) not in declared:
                warnings.append(
                    f"`source_status.date_columns` names `{dtable}`, which is not a declared table in this estate."
                )
        sp, sd, _ = cfg.source_status.table_key
        in_allowed = any(p.lower() == sp.lower() and d == sd for p, d in cfg.allowed_datasets)
        if cfg.strict_flat_schema and in_allowed:
            warnings.append(
                f"`source_status.table` (`{cfg.source_status.table}`) is inside `allowed_datasets` with "
                "`bigquery.strict_flat_schema: true`; use flat comma-separated STRING columns (not ARRAY) if callers "
                "query it, or move it outside `allowed_datasets`."
            )
    # The loader reads shipped.yaml beside the resolved config, and an absent file is valid: say so only when the
    # config sets `whats_new` itself, so a minimal config stays quiet.
    if meta.whats_new_configured and meta.shipped_missing:
        warnings.append(
            f"`whats_new` is configured in {Path(args.config).name}, but `shipped.yaml` was not found next to it; "
            "`list_tables.whats_new` will be empty."
        )
    hints: list[str] = []
    if not cfg.covers:
        hints.append(
            "Set `server.covers` in gateway.yaml to one short line saying what this estate covers "
            '(for example "Acme\'s orders, repairs, stock and ads"), so clients know to '
            "check these tools even when the user does not name the data."
        )
    payload = {
        "server_name": cfg.server_name,
        "covers": cfg.covers,
        "org": cfg.org,
        "stringline_root": cfg.stringline_root,
        "billing_project": cfg.billing_project,
        "data_project": cfg.data_project,
        "location": cfg.location,
        "allowed_datasets": [f"{p}.{d}" for p, d in cfg.allowed_datasets],
        "project_map": dict(cfg.project_map),
        # The limits this config resolves to, defaults included, so a build log shows the caps the image enforces.
        "effective_limits": {
            "max_bytes_billed_gib": cfg.limits.max_bytes_billed / 2**30,
            "max_bytes_billed": cfg.limits.max_bytes_billed,
            "max_dry_run_bytes": cfg.limits.max_dry_run_bytes,
            "max_rows": cfg.limits.max_rows,
            "default_rows": cfg.limits.default_rows,
            "query_timeout_s": cfg.limits.query_timeout_s,
            "max_sql_chars": cfg.limits.max_sql_chars,
            "result_cache_s": cfg.limits.result_cache_s,
            "max_partition_span_days": cfg.limits.max_partition_span_days,
            "actor_requests_per_minute": cfg.limits.actor_requests_per_minute,
            "strict_flat_schema": cfg.strict_flat_schema,
            "disable_run_query": cfg.disable_run_query,
        },
        "tables": tables,
        "unlabelled_column_count": sum(len(t["unlabelled_columns"]) for t in tables),
        "metrics": [{"id": m.metric_id, "name": m.name, "synonyms": list(m.synonyms)} for m in cfg.metrics],
        "invalid_executable_metrics": [
            {"id": metric.metric_id, "name": metric.name, "reason": reason} for metric, reason in invalid_metrics
        ],
        "excluded_metric_dimensions": excluded_dimensions,
        "concepts": [c.concept_id for c in cfg.concepts],
        "policies": [r.rule_id for r in cfg.policies],
        "questions": len(cfg.questions),
        "source_status": (
            {
                "table": cfg.source_status.table,
                "exact_date_tables": list(cfg.source_status.exact_date_tables),
                "date_columns": dict(cfg.source_status.date_columns),
                "cache_ttl_s": cfg.source_status.cache_ttl_s,
                "max_age_s": cfg.source_status.max_age_s,
                "max_bytes_billed_mib": cfg.source_status.max_bytes_billed_mib,
            }
            if cfg.source_status is not None
            else None
        ),
        "warnings": warnings,
        "hints": hints,
    }
    for warning in warnings:
        print(f"Warning: {warning}", file=sys.stderr)
    for hint in hints:
        print(f"Hint: {hint}", file=sys.stderr)
    print(json.dumps(payload, indent=2))
    return 0


def cmd_export_skill(args: argparse.Namespace) -> int:
    cfg = load_gateway_config(args.config)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    groups = tuple(g.strip() for g in args.groups.split(",") if g.strip()) if args.groups is not None else None
    if groups is None and cfg.policies:
        print(
            "Warning: no --groups given, so this skill lists every configured metric and concept and every declared "
            "table in allowed_datasets without applying group policies. Pass --groups to export what those groups "
            "may use.",
            file=sys.stderr,
        )
    if args.zip:
        sem.export_claude_skill_zip(args.zip, actor_groups=groups)
        print(f"Wrote Claude skill to {args.zip}")
        return 0
    md = sem.export_claude_skill(actor_groups=groups)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"Wrote Claude skill to {args.out}")
    else:
        print(md)
    return 0


def cmd_check_query(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    pe = PolicyEngine(cfg)
    groups = tuple(g.strip() for g in args.groups.split(",") if g.strip()) if args.groups else cfg.default_groups

    try:
        check_sql_text(args.sql, max_chars=cfg.limits.max_sql_chars)
        ast = analyze_sql_ast(args.sql, cfg.data_project, cfg.default_dataset)
        check_ast_and_policies(ast, cfg, pe, groups)
        out = {
            "status": "allowed_local_guards",
            "groups": list(groups),
            "sql_fingerprint": sql_fingerprint(args.sql),
            "direct_tables": [f"{p}.{d}.{t}" for p, d, t in ast.direct_tables],
            "referenced_columns": list(ast.referenced_columns),
            "has_select_star": ast.has_select_star,
            "has_date_filter": ast.has_date_filter,
        }
        if args.dry_run:
            bq = bigquery.Client(project=cfg.billing_project, location=cfg.location)
            default_ds = bigquery.DatasetReference(cfg.data_project, cfg.default_dataset)
            dry_sql = ast.qualified_sql if cfg.billing_project != cfg.data_project and ast.qualified_sql else args.sql
            dry = bq.query(
                dry_sql,
                job_config=bigquery.QueryJobConfig(dry_run=True, use_query_cache=False, default_dataset=default_ds),
            )
            stats = (getattr(dry, "_properties", None) or {}).get("statistics", {}).get("query", {})
            facts = DryRunFacts(
                statement_type=dry.statement_type,
                referenced_tables=[(t.project, t.dataset_id, t.table_id) for t in (dry.referenced_tables or [])],
                referenced_routines=[str(r) for r in stats.get("referencedRoutines", [])],
                bytes_processed=int(dry.total_bytes_processed or 0),
                output_fields=dry_run_output_fields(getattr(dry, "schema", None)),
            )
            check_dry_run(facts, cfg, ast_facts=ast)
            out["status"] = "allowed_live_dry_run"
            out["dry_run_bytes"] = facts.bytes_processed
            out["dry_run_referenced_tables"] = [f"{p}.{d}.{t}" for p, d, t in facts.referenced_tables]
        print(json.dumps(out, indent=2))
        return 0
    except QueryRejected as exc:
        print(
            json.dumps(
                {
                    "status": "rejected",
                    "error_class": exc.error_class,
                    "policy_rule": exc.policy_rule,
                    "denied_resource": exc.denied_resource,
                    "reason": str(exc),
                },
                indent=2,
            )
        )
        return 1


def _read_feedback_json(path: str) -> tuple[FeedbackInput, TelemetryEvidence]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    fb_data = raw.get("data", raw)
    related_tables = fb_data.get("related_tables")
    related_tables = [] if related_tables is None else related_tables
    if not isinstance(related_tables, list) or not all(isinstance(t, str) for t in related_tables):
        # tuple() of a string is its characters; refuse it instead of keying the report on them.
        raise SystemExit(f"{path}: `related_tables` must be a JSON array of table names.")
    fb = FeedbackInput(
        feedback_id=raw.get("id") or fb_data.get("feedback_id") or "fb_manual000001",
        kind=fb_data["kind"],
        urgency=fb_data.get("urgency", "normal"),
        summary=fb_data["summary"],
        client=fb_data.get("client", "claude_ai"),
        actor_id=fb_data.get("actor_id", ""),
        actor_groups=tuple(fb_data.get("actor_groups", [])),
        impact=fb_data.get("impact", ""),
        goal=fb_data.get("goal", ""),
        missing_entity=fb_data.get("missing_entity", ""),
        stuck_metric=fb_data.get("stuck_metric", ""),
        expected_vs_actual=fb_data.get("expected_vs_actual", ""),
        related_tables=tuple(related_tables),
        related_job_id=fb_data.get("related_job_id", ""),
        suggested_grain=fb_data.get("suggested_grain", ""),
    )

    tel_raw = raw.get("telemetry", {})
    tel = TelemetryEvidence(
        unique_actors=int(tel_raw.get("unique_actors", 1)),
        related_events_30d=int(tel_raw.get("related_events_30d", 1)),
        failed_query_count=int(tel_raw.get("failed_query_count", 0)),
        error_classes=tuple(tel_raw.get("error_classes", [])),
        sql_fingerprints=tuple(tel_raw.get("sql_fingerprints", [])),
        related_job_ids=tuple(tel_raw.get("related_job_ids", [])),
        failed_sql_sample=str(tel_raw.get("failed_sql_sample", "")),
        policy_rules_hit=tuple(tel_raw.get("policy_rules_hit", [])),
        actor_provenance=tel_raw.get("actor_provenance", ""),
    )
    return fb, tel


def cmd_triage(args: argparse.Namespace) -> int:
    cfg = _load_config(args, allow_invalid_metrics=True)
    bq = bigquery.Client(project=cfg.billing_project, location=cfg.location)
    try:
        rows = list_feedback_inbox(bq, cfg, days=args.days, limit=args.limit)
    except EvidenceUnavailable as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(jsonable(rows), indent=2))
    else:
        print("feedback_id\ttimestamp\tkind\turgency\tfollows_up\tsummary")
        for row in rows:
            summary = " ".join((row["summary"] or "").split())[:80]
            print(
                f"{row['feedback_id']}\t{jsonable(row['timestamp'])}\t{row['kind']}\t{row['urgency']}\t"
                f"{row.get('follows_up') or ''}\t{summary}"
            )
    return 0


def cmd_synth_ticket(args: argparse.Namespace) -> int:
    cfg = _load_config(args, allow_invalid_metrics=True)
    bq = None
    if args.live_bq or not args.feedback_json:
        bq = bigquery.Client(project=cfg.billing_project, location=cfg.location)
    if args.feedback_json:
        fb, tel = _read_feedback_json(args.feedback_json)
        if args.create_github_issue:
            # Refused SQL may contain literals; a published issue carries its metadata only, as the inbox path does.
            tel = replace(tel, failed_sql_sample="")
        ticket = synthesize_with_metadata(cfg, fb, tel, bq)
    else:
        try:
            ticket = synthesize_from_inbox(
                bq, cfg, feedback_id=args.feedback_id, days=args.days, live_bq=args.live_bq,
            )
        except EvidenceUnavailable as exc:
            print(exc, file=sys.stderr)
            return 1

    if args.out or not args.create_github_issue:
        output = json.dumps(ticket.to_dict(), indent=2) + "\n" if args.format == "json" else ticket.to_markdown()
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
        else:
            print(output, end="")
    if args.create_github_issue:
        markdown = ticket.to_markdown()
        command = ["gh", "issue", "create"]
        if args.repo:
            command.extend(["--repo", args.repo])
        command.extend(["--title", ticket.markdown_title(), "--body-file", "-"])
        if args.dry_run:
            print(shlex.join(command))
            print(markdown, end="")
        else:
            try:
                subprocess.run(command, input=markdown, text=True, check=True)
            except (OSError, subprocess.CalledProcessError) as exc:
                print(f"Could not create GitHub issue: {exc}", file=sys.stderr)
                return 1
    return 0


def cmd_triage_mcp(args: argparse.Namespace) -> int:
    from refdesk.triage_mcp import create_triage_mcp_server

    cfg = _load_config(args)
    flags = {
        name: True for name in ("enable_github_preview", "enable_issue_writes", "read_only") if getattr(args, name)
    }
    if args.toolsets is not None:
        flags["toolsets"] = args.toolsets
    try:
        server = create_triage_mcp_server(cfg, cache_ttl_s=args.cache_ttl, **flags)
    except ValueError as exc:
        print(f"refdesk triage-mcp: {exc}", file=sys.stderr)
        return 2
    server.run(transport="stdio")
    return 0


def _bq(cfg) -> bigquery.Client:
    return bigquery.Client(project=cfg.billing_project, location=cfg.location)


def cmd_demand(args: argparse.Namespace) -> int:
    cfg = _load_config(args, allow_invalid_metrics=True)
    try:
        rows = list_demand_clusters(_bq(cfg), cfg, limit=args.limit, demand_type=args.demand_type)
    except EvidenceUnavailable as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(jsonable(rows), indent=2))
        return 0
    print("cluster_key\tdemand_type\tdemand_score\tactors\tfeedback\tdenials\truns\tlast_seen")
    for row in rows:
        print(
            f"{row['cluster_key']}\t{row['demand_type']}\t{row['demand_score']}\t{row['distinct_actors_28d']}\t"
            f"{row['feedback_count_28d']}\t{row['denial_count_28d']}\t{row['runs_28d']}\t{jsonable(row['last_seen'])}"
        )
    return 0


def cmd_questions(args: argparse.Namespace) -> int:
    """questions.yaml with every answer that counts (read as a triage viewer), or with --share a data-free nudge."""
    from google.api_core.exceptions import GoogleAPIError, NotFound
    from google.auth.exceptions import GoogleAuthError

    from refdesk import question_report
    from refdesk.verify_tags import _API_ERRORS, reason_code

    cfg = _load_config(args, allow_invalid_metrics=True)
    if not cfg.questions:
        print("refdesk questions: no questions are configured (questions.yaml next to gateway.yaml).", file=sys.stderr)
        return 1
    if args.share:  # authored text only: no BigQuery read, so nothing an answer said can leak into the nudge
        for note in question_report.share_notes(cfg):
            print(f"Note: {note}", file=sys.stderr)
        sys.stdout.write(question_report.render_share(cfg))
        return 0
    ids = sorted(question.id for question in cfg.questions)
    try:
        rows = query_rows(
            _bq(cfg), cfg, question_report.latest_answers_sql(cfg),
            [bigquery.ArrayQueryParameter("question_ids", "STRING", ids)],
        )
    except NotFound:
        print(f"refdesk questions: {question_report.missing_view_message(cfg)}", file=sys.stderr)
        return 1
    except _API_ERRORS as exc:  # building the client or reading (RetryError and TimeoutError included): one line
        name = type(exc).__name__  # with the error's type and BigQuery reason code, never its message or a traceback
        if isinstance(exc, GoogleAuthError):
            print(f"refdesk questions: no usable Google credentials ({name}); sign in with gcloud auth "
                  "application-default login and try again.", file=sys.stderr)
            return 1
        code = reason_code(exc)
        reason = name if code == "unknown" else f"{name}, {code}"
        hint = "check access as a triage viewer" if isinstance(exc, GoogleAPIError) else "check the network"
        print(f"refdesk questions: reading the answers failed ({reason}); {hint} and try again.", file=sys.stderr)
        return 1
    report = question_report.build_report(cfg, rows, args.status)
    if args.format == "json":
        print(json.dumps(jsonable(report), indent=2, ensure_ascii=False))
    else:
        sys.stdout.write(question_report.render_table(report))
    return 0


def cmd_spec(args: argparse.Namespace) -> int:
    from refdesk import issues

    cfg = _load_config(args, allow_invalid_metrics=True)
    feedback = _read_feedback_json(args.feedback_json)[0] if args.feedback_json else None
    bq = _bq(cfg) if args.cluster_key or args.live_bq else None
    try:
        build = synthesize_spec(
            bq, cfg, cluster_key=args.cluster_key or "", feedback=feedback, live_bq=args.live_bq,
        )
    except (EvidenceUnavailable, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.out or not args.create_issue:
        output = spec_mod.dumps_spec(build.spec) if args.format == "json" else spec_mod.render_issue(build.spec)
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
        else:
            print(output, end="")
    if args.create_issue:
        try:
            result = issues.create_spec_issue(build.spec, cfg, repo=args.repo or "", dry_run=args.dry_run)
        except (issues.IssuePublishError, ValueError) as exc:
            print(f"Could not publish the spec issue: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2))
    return 0


def _spec_check_result(status: str, stage: str, cluster: str, reasons: list[str]) -> None:
    print(json.dumps({"status": status, "stage": stage, "cluster_key": cluster, "reasons": reasons}, indent=2))


def cmd_spec_check(args: argparse.Namespace) -> int:
    """Exit 0 pass, 2 refuse, 1 error (the guard could not evaluate)."""
    try:
        spec = spec_mod.load_spec_file(args.spec)
    except (OSError, ValueError):
        _spec_check_result("refused", args.stage, "", ["invalid_spec"])
        return 2
    cluster = spec["cluster_key"]
    try:
        if args.stage == "pre":
            cfg = _load_config(args)
            probe = None
            if args.live_bq and spec["change_type"] == "expose_existing_column":
                target = spec["target"]
                table, column = spec_mod.resolve_column_target(cfg, f"{target['table']}.{target['column']}")
                probe = probe_target_column(_bq(cfg), cfg, table, column) if table else spec_mod.ColumnProbe()
            reasons = spec_mod.check_spec_pre(spec, cfg, probe=probe, offline_trust_spec=args.offline_trust_spec)
        else:
            reasons = spec_mod.check_spec_post(spec, args.config, base=args.base, head=args.head)
    except (spec_mod.SpecCheckError, EvidenceUnavailable, OSError, ValueError) as exc:
        print(f"spec-check could not evaluate: {str(exc)[:500]}", file=sys.stderr)
        _spec_check_result("error", args.stage, cluster, [])
        return 1
    _spec_check_result("refused" if reasons else "pass", args.stage, cluster, reasons)
    return 2 if reasons else 0


def cmd_shipped_add(args: argparse.Namespace) -> int:
    import datetime as dt

    from refdesk.shipped import add_entry

    try:
        spec = spec_mod.load_spec_file(args.spec)
    except (OSError, ValueError) as exc:
        print(f"Invalid spec: {exc}", file=sys.stderr)
        return 2
    target = spec["target"]
    change_type = spec["change_type"]
    if args.change_type:
        if spec["risk_tier"] == spec_mod.TIER_A:
            # A Tier A entry must say exactly what spec-check --stage post verified: its own change type.
            print(
                f"--change-type is only for {spec_mod.TIER_B} specs; this spec is {spec_mod.TIER_A} and records its "
                f"verified change type ({change_type}).",
                file=sys.stderr,
            )
            return 2
        # A person reviewed what shipped, whatever change the spec proposed: record it as named, tables only.
        change_type = args.change_type
        tables = list(args.table or ()) or ([target["table"]] if target["table"] else list(target["related_tables"]))
    elif change_type == "expose_existing_column":
        tables = [target["table"]]
    elif change_type == "add_canonical_metric":
        tables = list(target["related_tables"])
    else:
        change_type = change_type if change_type == "materialize_recurring_query" else "other"
        tables = list(args.table or ())
    if args.table and tables != list(args.table):
        print(
            f"--table is only for specs without a target table, or with --change-type on a {spec_mod.TIER_B} spec.",
            file=sys.stderr,
        )
        return 2
    if not tables:
        print("This spec names no table; pass --table DATASET.TABLE for what shipped.", file=sys.stderr)
        return 2
    try:
        entry = add_entry(
            Path(args.config).parent / "shipped.yaml",
            entry_id=spec["cluster_key"],
            change_type=change_type,
            tables=tables,
            shipped=dt.date.fromisoformat(args.shipped) if args.shipped else None,
            column=target["column"] if change_type == "expose_existing_column" else "",
            metric=target["metric"] if change_type == "add_canonical_metric" else "",
            issue=args.issue,
            feedback_ids=spec["feedback_ids"],
        )
    except ValueError as exc:
        print(f"Could not add the shipped entry: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(entry.to_doc(), indent=2))
    return 0


def cmd_notify_shipped(args: argparse.Namespace) -> int:
    """Exit 0 sent (or dry run), 2 refused, 1 error or a failed delivery. Prints counts, never addresses."""
    from refdesk import notify

    try:
        result = notify.notify_shipped(
            args.config,
            base=args.base,
            head=args.head,
            allow_initial=args.allow_initial,
            max_posts=args.max_posts,
            slack_webhook_env=args.slack_webhook_env or "",
            dm=args.dm_requesters,
            slack_token_env=args.slack_token_env or "",
            dry_run=args.dry_run,
            billing_project=args.billing_project or "",
        )
    except notify.NotifyRefused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2
    except notify.NotifyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 1 if result["status"] == "partial_failure" else 0


def cmd_notify_question_resolved(args: argparse.Namespace) -> int:
    """Exit 0 sent (or dry run, or nothing newly resolved), 2 refused, 1 error or a failed delivery. Prints counts,
    question ids and reason codes, never addresses."""
    from refdesk import notify, notify_questions

    try:
        result = notify_questions.notify_question_resolved(
            args.config,
            base=args.base,
            head=args.head,
            allow_initial=args.allow_initial,
            max_posts=args.max_posts,
            slack_token_env=args.slack_token_env,
            repo_url=args.repo_url or "",
            dry_run=args.dry_run,
            billing_project=args.billing_project or "",
        )
    except notify.NotifyRefused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2
    except notify.NotifyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(result, indent=2) + "\n" if args.format == "json" else notify_questions.render_text(result))
    return 1 if result["status"] == "partial_failure" else 0


def _estate_for_draft(config_path: str | Path):
    """The estate at `config_path` that `question-draft` checks a draft against. A load failure becomes a DraftError
    naming a field path and reason code, a YAML line, or the error type: never the files' text, a file name they give
    (an `instructions_file`, say) or the `--config` path itself, which can hold addresses or secrets."""
    import yaml

    from refdesk import question_draft
    from refdesk import questions as questions_mod

    hint = "run `refdesk inspect --config <gateway.yaml>` to see why"
    try:
        return load_gateway_config(config_path, allow_invalid_metrics=True)
    except questions_mod.QuestionsError as exc:
        raise question_draft.DraftError(
            f"questions.yaml is {question_draft.problem(exc, prefix='')[:-1]}; fix it before adding a question."
        ) from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = f" (line {mark.line + 1})" if isinstance(getattr(mark, "line", None), int) else ""
        raise question_draft.DraftError(f"an estate file is not valid YAML{line}; {hint}.") from None
    except RecursionError:
        raise question_draft.DraftError(f"an estate file is nested too deeply; {hint}.") from None
    # A ValueError can quote a line of a file, an OSError a file name the estate gives, and a KeyError or TypeError is
    # a required field that is missing or of the wrong type (`bigquery: {}`).
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise question_draft.DraftError(f"the estate does not load ({type(exc).__name__}); {hint}.") from None


def cmd_question_draft(args: argparse.Namespace) -> int:
    """Print one questions.yaml entry checked as the loader and the estate check it (YAML, or JSON with its revision,
    digest, size and warnings); with --write, also add it to the questions.yaml next to gateway.yaml. Exit 1 with a
    one-line error, and no file changed, when anything refuses it."""
    from refdesk import question_draft

    dir_fd = None
    try:
        params = question_draft.read_params(args.from_json) if args.from_json else {}
        flags = {
            "question_id": args.id, "owner": args.owner, "audience_groups": args.audience, "tables": args.table,
            "prompt": args.prompt, "who_can_answer": args.who_can_answer, "metrics": args.metric, "issue": args.issue,
            "choices": [question_draft.parse_choice(text) for text in args.choice] if args.choice else None,
            "allow_other": True if args.allow_other else None,
        }
        params.update({key: value for key, value in flags.items() if value is not None})
        config_path, identity = args.config, None
        if args.write:  # one directory, checked before the config loads and after: the estate checked is the one written
            config_path, dir_fd, identity = question_draft.open_estate(args.config)
        cfg = _estate_for_draft(config_path)
        result = question_draft.draft_question(cfg, params)
        if dir_fd is not None:
            question_draft.confirm_estate(config_path, identity)
            path = Path(args.config).with_name("questions.yaml")
            question_draft.write_draft(path, result["entry"], issue_repo=cfg.demand.issue_repo, dir_fd=dir_fd)
            result["written"] = str(path)
    except (OSError, ValueError) as exc:
        print(f"Error: {' '.join(str(exc).split())}", file=sys.stderr)
        return 1
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    if args.format == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
        return 0
    sys.stdout.write(result["yaml"])
    print(
        f"Question `{result['entry']['id']}`: {result['revision']}, {result['authored_bytes']} of "
        f"{MAX_AUTHORED_BYTES} authored bytes.", file=sys.stderr,
    )
    for warning in result["warnings"]:
        print(f"Warning: {warning}", file=sys.stderr)
    if "written" in result:
        print(f"Added it to {result['written']}.", file=sys.stderr)
    return 0


def _non_negative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return number


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def cmd_verify_tags(args: argparse.Namespace) -> int:
    """Read-only: compare declared `expected_policy_tag`s (and, under the strict profile, every physical column)
    with the live schema; with --canary, prove the tags deny this identity while a sibling column stays readable."""
    from refdesk import verify_tags

    cfg = _load_config(args)
    try:
        bq = bigquery.Client(project=cfg.billing_project, location=cfg.location)
    except Exception as exc:  # no ADC, a bad project: an INDETERMINATE report, never a traceback
        checks = verify_tags.client_unavailable(exc)
    else:
        checks = verify_tags.verify_tags(bq, cfg, canary=args.canary)
    code, report = verify_tags.summarize(checks, cfg, canary=args.canary)
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if args.json else verify_tags.render_text(report))
    return code


def cmd_verify_isolation(args: argparse.Namespace) -> int:
    """Read-only: prove each declared view is readable while the physical tables behind it (found from the view's
    own dry run and job, so a snapshot swap is followed) are refused by BigQuery IAM and by the gateway's guard, for
    every group the estate names and each `--groups` group. Then warn, without changing the exit code, about each
    `authorized_view_upstream_datasets` entry whose metadata it cannot read (no `data_as_of_utc` for those views).
    With questions configured, --check-questions or --require-question-views, also prove the answers storage isolated
    (`question_checks`)."""
    from refdesk import verify_isolation

    cfg = _load_config(args)
    extra = tuple(g.strip() for g in (args.groups or "").split(",") if g.strip())
    warnings: list[str] = []
    try:
        bq = bigquery.Client(project=cfg.billing_project, location=cfg.location)
    except Exception as exc:  # no ADC, a bad project: an INDETERMINATE report, never a traceback
        checks = verify_isolation.client_unavailable(exc)
    else:
        checks = verify_isolation.verify_isolation(
            bq, cfg, views=args.view, forbid_tables=args.forbid_table, groups=extra,
        )
        warnings = verify_isolation.upstream_metadata_warnings(bq, cfg, checks)
        if cfg.questions or args.check_questions or args.require_question_views:
            answers_checks, answers_warnings = verify_isolation.question_checks(
                bq, cfg, require_views=args.require_question_views,
            )
            checks += answers_checks
            warnings += answers_warnings
        if cfg.source_status is not None:
            ss_checks, ss_warnings = verify_isolation.source_status_checks(bq, cfg)
            checks += ss_checks
            warnings += ss_warnings
    code, report = verify_isolation.summarize(checks, verify_isolation.phase3_groups(cfg, extra), warnings)
    if args.json:
        for warning in warnings:  # the text report prints them itself
            print(f"Warning: {warning}", file=sys.stderr)
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if args.json else verify_isolation.render_text(report))
    return code


def cmd_views(args: argparse.Namespace) -> int:
    # The config is read for the billing project, and with --include-questions for questions.dataset/read_dataset.
    config = (
        load_gateway_config(args.config, allow_invalid_metrics=True)
        if args.config and (not args.billing_project or args.include_questions) else None
    )
    billing_project = args.billing_project or config.billing_project
    questions = config.questions_config if config else None
    try:
        sql = views_mod.create_view_statements(
            billing_project, telemetry_dataset=args.telemetry_dataset, feedback_dataset=args.feedback_dataset,
            views=args.view or (), include_questions=args.include_questions,
            questions_dataset=args.questions_dataset or (questions.dataset if questions else
                                                         views_mod.DEFAULT_QUESTIONS_DATASET),
            questions_read_dataset=args.questions_read_dataset or (questions.read_dataset if questions else
                                                                   views_mod.DEFAULT_QUESTIONS_READ_DATASET),
        )
    except ValueError as exc:
        print(f"refdesk views: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(sql)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn
    from refdesk.server import build_asgi_app

    cfg = load_gateway_config(args.config)
    app, _ = build_asgi_app(cfg)
    # Proxy headers set only the scheme and client address (never Host); trust them from loopback unless told otherwise.
    forwarded = os.environ.get("REFDESK_FORWARDED_ALLOW_IPS", "127.0.0.1")
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=True, forwarded_allow_ips=forwarded)
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="refdesk", description="Governed BigQuery MCP gateway, feedback triage, and demand CLI")
    parser.add_argument("-V", "--version", action="version", version=f"refdesk {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect loaded Stringline / YAML catalog")
    p_ins.add_argument("--config", required=True)
    p_ins.set_defaults(func=cmd_inspect)

    p_sk = sub.add_parser("export-skill", help="Export companion Claude SKILL.md from catalog")
    p_sk.add_argument("--config", required=True)
    p_sk.add_argument("--groups", help="Comma-separated actor groups")
    skill_output = p_sk.add_mutually_exclusive_group()
    skill_output.add_argument("--out")
    skill_output.add_argument("--zip", help="Write an uploadable Claude skill zip")
    p_sk.set_defaults(func=cmd_export_skill)

    p_chk = sub.add_parser("check-query", help="Test a SQL query against safety, policy, and optional live BQ dry-run")
    p_chk.add_argument("--config", required=True)
    p_chk.add_argument("--sql", required=True)
    p_chk.add_argument("--groups", default="")
    p_chk.add_argument("--dry-run", action="store_true")
    p_chk.set_defaults(func=cmd_check_query)

    p_triage = sub.add_parser("triage", help="List recent feedback in the BigQuery inbox")
    p_triage.add_argument("--config", required=True)
    p_triage.add_argument("--days", type=_positive_int, default=7)
    p_triage.add_argument("--limit", type=_positive_int, default=20)
    p_triage.add_argument("--format", choices=["table", "json"], default="table")
    p_triage.set_defaults(func=cmd_triage)

    p_triage_mcp = sub.add_parser("triage-mcp", help="Run the maintainer MCP server over stdio")
    p_triage_mcp.add_argument("--config", required=True)
    p_triage_mcp.add_argument(
        "--cache-ttl", type=_non_negative_int, default=300,
        help="In-process TTL cache seconds for read-only triage queries (default: 300; 0 disables)",
    )
    p_triage_mcp.add_argument(
        "--enable-github-preview", action="store_true",
        help="Add read-only GitHub issue previews in demand.issue_repo",
    )
    p_triage_mcp.add_argument(
        "--enable-issue-writes", action="store_true",
        help="Add GitHub preview and confirmed issue publishing in demand.issue_repo",
    )
    p_triage_mcp.add_argument(
        "--read-only", action="store_true", help="Require a read-only surface (incompatible with --enable-issue-writes)",
    )
    p_triage_mcp.add_argument(
        "--toolsets", help="Select enabled toolsets from triage,issues.preview,issues.publish (comma-separated)",
    )
    p_triage_mcp.set_defaults(func=cmd_triage_mcp)

    p_demand = sub.add_parser("demand", help="List demand clusters from v_demand_clusters")
    p_demand.add_argument("--config", required=True)
    p_demand.add_argument("--limit", type=_positive_int, default=20)
    p_demand.add_argument("--demand-type", choices=["", *spec_mod.DEMAND_TYPES], default="")
    p_demand.add_argument("--format", choices=["table", "json"], default="table")
    p_demand.set_defaults(func=cmd_demand)

    p_q = sub.add_parser(
        "questions", help="Show data-team questions with every answer that counts (run as a triage viewer), or a "
        "data-free nudge with --share",
    )
    p_q.add_argument("--config", required=True)
    p_q.add_argument(
        "--status", choices=("open", "answered", "resolved", "dismissed", "all"), default="all",
        help="Questions to show (answered: open with an answer to its current revision; default all)",
    )
    p_q.add_argument("--format", choices=("table", "json"), default="table")
    p_q.add_argument(
        "--share", action="store_true",
        help="Print a ready-to-paste Slack or email nudge listing the open questions (ids, prompts, who can answer); "
        "reads no answers",
    )
    p_q.set_defaults(func=cmd_questions)

    p_qd = sub.add_parser(
        "question-draft",
        help="Print a questions.yaml entry checked as the gateway loads it and against the estate (--write adds it)",
    )
    p_qd.add_argument("--config", required=True)
    p_qd.add_argument("--from-json", metavar="PATH", help="A JSON object of draft fields (- reads stdin); flags win")
    p_qd.add_argument("--id", help="The new question id")
    p_qd.add_argument("--owner", help="The group that asks")
    p_qd.add_argument("--audience", action="append", help="A group asked to answer (repeat for more)")
    p_qd.add_argument("--table", action="append", help="A declared table the question is about (repeat for more)")
    p_qd.add_argument("--prompt", help="The question, 10-300 characters")
    p_qd.add_argument("--choice", action="append", metavar="ID|LABEL|WHAT_IT_CHANGES",
                      help="An answer (repeat for 2-6)")
    p_qd.add_argument("--who-can-answer", help="Who should answer, e.g. a role")
    p_qd.add_argument("--metric", action="append", help="A metric the question is about (repeat for more)")
    p_qd.add_argument("--issue", type=_positive_int, help="Tracking issue number")
    p_qd.add_argument("--allow-other", action="store_true", help="Also accept an answer that is none of the choices")
    p_qd.add_argument("--write", action="store_true",
                      help="Also add the entry to questions.yaml next to gateway.yaml (atomic, validated first)")
    p_qd.add_argument("--format", choices=("yaml", "json"), default="yaml")
    p_qd.set_defaults(func=cmd_question_draft)

    p_spec = sub.add_parser("spec", help="Build the spec v1 of a demand cluster or a feedback report")
    p_spec.add_argument("--config", required=True)
    spec_source = p_spec.add_mutually_exclusive_group(required=True)
    spec_source.add_argument("--cluster-key", help="A dc_<16 hex> key from `refdesk demand`")
    spec_source.add_argument("--feedback-json")
    p_spec.add_argument("--live-bq", action="store_true", help="Probe the target column's live metadata")
    p_spec.add_argument("--format", choices=["json", "md"], default="json", help="json: the spec; md: the issue body")
    p_spec.add_argument("--out", help="Write the spec (or issue body) to this file")
    p_spec.add_argument("--create-issue", action="store_true", help="File the spec as a GitHub issue (deduplicated)")
    p_spec.add_argument("--repo", metavar="OWNER/REPO", help="Issue destination (defaults to demand.issue_repo)")
    p_spec.add_argument("--dry-run", action="store_true", help="Preview the issue without creating it")
    p_spec.set_defaults(func=cmd_spec)

    p_sc = sub.add_parser("spec-check", help="Check a spec before (pre) or a change after (post) a factory run")
    p_sc.add_argument("--config", required=True)
    p_sc.add_argument("--spec", required=True)
    p_sc.add_argument("--stage", choices=["pre", "post"], required=True)
    p_sc.add_argument("--base", help="Base commit (post stage)")
    p_sc.add_argument("--head", default="HEAD", help="Head commit (post stage; HEAD requires a clean worktree)")
    p_sc.add_argument("--live-bq", action="store_true", help="Probe the target column live (pre stage)")
    p_sc.add_argument("--offline-trust-spec", action="store_true",
                      help="Pre stage without --live-bq: trust the spec's own probe facts")
    p_sc.set_defaults(func=cmd_spec_check)

    p_sa = sub.add_parser("shipped-add", help="Record a shipped spec in shipped.yaml next to gateway.yaml")
    p_sa.add_argument("--config", required=True)
    p_sa.add_argument("--spec", required=True)
    p_sa.add_argument("--issue", type=_positive_int)
    p_sa.add_argument("--shipped", metavar="YYYY-MM-DD", help="Ship date (default: today, UTC)")
    p_sa.add_argument(
        "--table", action="append",
        help="DATASET.TABLE, for specs without a target table or with --change-type (default: the spec's tables)",
    )
    p_sa.add_argument(
        "--change-type", choices=SHIPPED_REVIEWED_CHANGE_TYPES,
        help="What a tier_b_human spec shipped as, recorded as a tables-only entry (default: the spec's own type, "
             "materialize_recurring_query or other); refused for tier_a_safe specs",
    )
    p_sa.set_defaults(func=cmd_shipped_add)

    p_ns = sub.add_parser("notify-shipped", help="Announce shipped.yaml entries added between two commits")
    p_ns.add_argument("--config", required=True)
    p_ns.add_argument("--base", required=True, help="Base commit (an all-zero SHA needs --allow-initial)")
    p_ns.add_argument("--head", default="HEAD")
    p_ns.add_argument("--allow-initial", action="store_true", help="Treat an all-zero base as an empty shipped.yaml")
    p_ns.add_argument("--max-posts", type=_positive_int, default=10,
                      help="Refuse the run when more entries are new than this")
    p_ns.add_argument("--slack-webhook-env", metavar="ENV", help="Env var holding an https://hooks.slack.com/ URL")
    p_ns.add_argument("--dm-requesters", action="store_true", help="DM each entry's requesters through Slack")
    p_ns.add_argument("--slack-token-env", metavar="ENV", help="Env var holding the Slack bot token for DMs")
    p_ns.add_argument("--dry-run", action="store_true", help="Show what would be sent; send nothing")
    p_ns.add_argument("--billing-project", type=_billing_project_id,
                      help="Read requesters in this project instead of the head commit's bigquery.billing_project "
                           "(REFDESK_BILLING_PROJECT is not read)")
    p_ns.set_defaults(func=cmd_notify_shipped)

    p_nq = sub.add_parser(
        "notify-question-resolved",
        help="DM the respondents of questions.yaml entries resolved between two commits (identifiers only)",
    )
    p_nq.add_argument("--config", required=True)
    p_nq.add_argument("--base", required=True, help="Base commit (an all-zero SHA needs --allow-initial)")
    p_nq.add_argument("--head", default="HEAD")
    p_nq.add_argument("--allow-initial", action="store_true",
                      help="Treat an all-zero base as having no resolved question")
    p_nq.add_argument("--max-posts", type=_positive_int, default=10,
                      help="Refuse the run when more questions are newly resolved than this")
    p_nq.add_argument("--slack-token-env", "--slack-bot-token-env", dest="slack_token_env", metavar="ENV",
                      default="SLACK_BOT_TOKEN", help="Env var holding the Slack bot token (default: SLACK_BOT_TOKEN)")
    p_nq.add_argument("--repo-url", metavar="URL",
                      help="https:// repository URL for issue links (default: demand.issue_repo on GitHub)")
    p_nq.add_argument("--dry-run", action="store_true",
                      help="Read the respondents and show the messages; send nothing")
    p_nq.add_argument("--format", choices=("text", "json"), default="text")
    p_nq.add_argument("--billing-project", type=_billing_project_id,
                      help="Read respondents in this project instead of the head commit's bigquery.billing_project "
                           "(REFDESK_BILLING_PROJECT is not read)")
    p_nq.set_defaults(func=cmd_notify_question_resolved)

    p_tk = sub.add_parser("synth-ticket", help="Synthesize an engineering ticket from feedback + telemetry + BQ metadata")
    p_tk.add_argument("--config", required=True)
    feedback_source = p_tk.add_mutually_exclusive_group(required=True)
    feedback_source.add_argument("--feedback-json")
    feedback_source.add_argument("--feedback-id", help="Find a feedback event by ID within the last 30 days")
    feedback_source.add_argument("--latest", action="store_true", help="Use the most recent feedback event")
    p_tk.add_argument("--days", type=_positive_int, default=30, help="Lookback window for --latest")
    p_tk.add_argument("--live-bq", action="store_true", help="Probe live warehouse column metadata")
    p_tk.add_argument("--format", choices=["md", "json"], default="md")
    p_tk.add_argument("--out", help="Write the ticket to this file")
    p_tk.add_argument("--create-github-issue", action="store_true", help="Publish the ticket to GitHub")
    p_tk.add_argument("--repo", metavar="OWNER/REPO", help="GitHub issue destination (defaults to the current repository)")
    p_tk.add_argument("--dry-run", action="store_true", help="Preview GitHub issue creation without publishing")
    p_tk.set_defaults(func=cmd_synth_ticket)

    p_vt = sub.add_parser(
        "verify-tags",
        help="Read-only: check declared BigQuery policy tags against the live schema (--canary: prove enforcement)",
    )
    p_vt.add_argument("--config", required=True)
    p_vt.add_argument(
        "--canary", action="store_true",
        help="Also run paired reader canaries (dry run + LIMIT 1 job, cache off); run as the deployment reader",
    )
    p_vt.add_argument("--json", action="store_true", help="Print the report as JSON")
    p_vt.set_defaults(func=cmd_verify_tags)

    p_vi = sub.add_parser(
        "verify-isolation",
        help="Read-only: prove declared views are readable while their underlying tables are refused (run as the gateway SA)",
    )
    p_vi.add_argument("--config", required=True)
    p_vi.add_argument(
        "--view", action="append", default=[], metavar="VIEW",
        help="A declared view to verify, as project.dataset.table, dataset.table or its dataset_id (repeatable; "
             "default: every declared view)",
    )
    p_vi.add_argument(
        "--forbid-table", action="append", default=[], metavar="PROJECT.DATASET.TABLE",
        help="Also prove this table is refused directly and by the gateway (repeatable)",
    )
    p_vi.add_argument(
        "--groups",
        help="Comma-separated actor groups the guard also checks, besides every group the estate names (default "
             "groups, policy principals and unless groups)",
    )
    p_vi.add_argument(
        "--check-questions", action="store_true",
        help="Also check the answers storage of data-team questions when no questions are configured yet (always "
        "checked when they are)",
    )
    p_vi.add_argument(
        "--require-question-views", action="store_true",
        help="After Terraform Stage 2: FAIL, instead of warning, when v_question_answers_public does not exist "
        "(implies --check-questions)",
    )
    p_vi.add_argument("--json", action="store_true", help="Print the report as JSON")
    p_vi.set_defaults(func=cmd_verify_isolation)

    p_views = sub.add_parser(
        "views", help="Print CREATE OR REPLACE VIEW SQL for the telemetry and feedback views (what Terraform Stage 3 "
        "installs), and with --include-questions the four answers views"
    )
    p_views.add_argument("--config", help="gateway.yaml to read bigquery.billing_project from")
    p_views.add_argument("--print", action="store_true", help="Print the SQL to stdout (the default and only output)")
    p_views.add_argument("--telemetry-dataset", default=views_mod.DEFAULT_TELEMETRY_DATASET)
    p_views.add_argument("--feedback-dataset", default=views_mod.DEFAULT_FEEDBACK_DATASET)
    p_views.add_argument(
        "--include-questions", action="store_true",
        help="Also print the answers views of data-team questions (Terraform create_question_views) and the grants a "
        "deployment without Terraform must add by hand",
    )
    p_views.add_argument("--questions-dataset", help="Answers dataset (default: questions.dataset, or mcp_questions)")
    p_views.add_argument(
        "--questions-read-dataset", help="Dataset of v_question_answers_public (default: questions.read_dataset, or "
        "mcp_questions_read)",
    )
    p_views.add_argument(
        "--view", action="append", choices=views_mod.VIEW_NAMES + views_mod.QUESTION_VIEW_NAMES, metavar="NAME",
        help=f"Only this view (repeatable; printed in dependency order): {', '.join(views_mod.VIEW_NAMES)}; with "
        f"--include-questions also {', '.join(views_mod.QUESTION_VIEW_NAMES)}",
    )
    p_views.set_defaults(func=cmd_views)

    p_srv = sub.add_parser("serve", help="Run the MCP gateway locally")
    p_srv.add_argument("--config", required=True)
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.set_defaults(func=cmd_serve)

    for p_bq in (p_ins, p_chk, p_triage, p_triage_mcp, p_demand, p_q, p_spec, p_sc, p_tk, p_vt, p_vi, p_views):
        p_bq.add_argument(
            "--billing-project",
            type=_billing_project_id,
            help="Override bigquery.billing_project (also read from REFDESK_BILLING_PROJECT)",
        )

    args = parser.parse_args(argv)
    if args.command == "synth-ticket" and (args.repo or args.dry_run) and not args.create_github_issue:
        p_tk.error("--repo and --dry-run require --create-github-issue")
    if args.command == "spec" and (args.repo or args.dry_run) and not args.create_issue:
        p_spec.error("--repo and --dry-run require --create-issue")
    if args.command == "spec-check" and args.stage == "post" and not args.base:
        p_sc.error("--stage post requires --base")
    if args.command == "spec-check" and args.stage == "post" and args.billing_project:
        p_sc.error("--billing-project is only for --stage pre")
    if args.command == "views" and not (args.config or args.billing_project):
        env_project = os.environ.get("REFDESK_BILLING_PROJECT", "")
        if not env_project:
            p_views.error("--billing-project (or REFDESK_BILLING_PROJECT) is required without --config")
        if not _PROJECT_ID.fullmatch(env_project):
            p_views.error("REFDESK_BILLING_PROJECT must be a valid GCP project ID")
        args.billing_project = env_project
    if args.command == "verify-isolation" and args.groups is not None and not args.groups.replace(",", "").strip():
        p_vi.error("--groups needs at least one group name")  # never a vacuous pass as no group at all
    if args.command == "notify-shipped" and args.dm_requesters and not args.dry_run and not args.slack_token_env:
        p_ns.error("--dm-requesters requires --slack-token-env (or --dry-run)")
    sys.exit(args.func(args))
