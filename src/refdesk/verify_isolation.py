"""`refdesk verify-isolation`: read-only proof that each declared view is readable while the physical tables behind it
stay refused, both by BigQuery IAM and by the gateway's own guard.

Run it as the gateway's service account. For each view (every declared `physical_type: view`, or each `--view`), with
BigQuery's cache off and every real job capped at `bigquery.limits.max_bytes_billed_gib`:

1. view: `SELECT 1 FROM <view> [WHERE <bounded partition filter>] LIMIT 1` runs as a dry run and as a real job; both
   must run (both denied is FAIL `view_unreadable`). Each one's `referenced_tables` lists the base tables behind the
   view, the tables checked next. They are found afresh on every run, so a run right after a snapshot swap (SQLMesh
   publishing `v_orders__<new hash>`) checks the newly published table; no snapshot name is ever configured. A list of
   50 or more (BigQuery cuts it short past 50) is INDETERMINATE `referenced_tables_truncated`; a job that lists none, or
   other base tables than the dry run resolved, is INDETERMINATE `snapshot_changed_mid_probe`.
2. direct: each base table, and each `--forbid-table`, gets `SELECT 1 FROM <table> LIMIT 1` as a dry run and a job.
   Both must be denied access. Either one running is FAIL `direct_table_readable`; any other error is INDETERMINATE.
3. gateway: the same SQL through the gateway's guard (Layers 1-4) must be refused as `outside_dataset`, which holds
   for every caller, or else as `policy_denied` for every combination of the groups that decide the table's access
   (each principal and `unless` group of a dataset rule naming it) and any `--groups`. Allowed for any is FAIL
   `gateway_allowed_underlying`. Past 12 such groups only none, each alone and all together are asked: refused for
   all of them is INDETERMINATE `gateway_group_search_incomplete`, never PASS.

Then, for each `bigquery.authorized_view_upstream_datasets` entry, a non-fatal metadata check
(`upstream_metadata_warnings`): `tables.get` on each base table found behind a view in that dataset, or `datasets.get`
when this run found none there. Both are read-only metadata calls that bill nothing. A refusal is a warning, never a
check: isolation holds without `roles/bigquery.metadataViewer`, but `run_query` and `run_metric` cannot report
`data_as_of_utc` for views over a table whose metadata is refused. `datasets.get` reads the dataset's metadata only,
so its refusal says table freshness could not be verified, not that it will be missing.

With data-team questions configured (or `--check-questions`, or `--require-question-views`), the answers storage is
checked too (`question_checks`, kind `questions`):

- config: neither `questions.dataset` nor `questions.read_dataset` is in `allowed_datasets` or
  `authorized_view_upstream_datasets` (FAIL `questions_dataset_served`).
- read view: `v_question_answers_public` in the read dataset must be readable (dry run and job, cache off), the
  gateway's only answers read; denied is FAIL `answers_view_unreadable`. Not found in both phases is a warning that
  Terraform Stage 2 (`create_question_views`) is pending, never a check, so a Stage 1 deployment can still pass; with
  `--require-question-views` it is FAIL `answers_view_missing`. Each phase's reason is kept apart, so a dry run's
  `notFound` beside a job's denial is judged as a denial, never as Stage 2 pending.
- denied: the raw sink table, `v_question_answers`, `v_question_answers_latest` and `v_question_respondents` in the
  answers dataset must be denied in both phases (FAIL `answers_table_readable` when either runs).
- gateway: the public view and each of those four through the gateway's guard must be refused, as for any underlying
  table.

No row value and no provider message is ever reported. Refdesk never changes a view, a table or an IAM binding.
"""
from __future__ import annotations

import dataclasses
import itertools
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from google.api_core import exceptions as gexc
from google.cloud import bigquery
from sqlglot import exp

from refdesk.config import GatewayConfig, TableSpec, dataset_key, physical_key
from refdesk.policy import PolicyEngine
from refdesk.question_answers import PUBLIC_VIEW
from refdesk.query_guard import (
    DryRunFacts,
    QueryRejected,
    analyze_sql_ast,
    check_ast_and_policies,
    check_dry_run,
    check_sql_text,
    check_table_name,
)
from refdesk.source_status import (
    MAX_STATUS_ROWS,
    STATUS_READ_TIMEOUT_S,
    StatusValidationError,
    build_status_query,
    is_check_timestamp_stale,
    parse_status_rows,
)
from refdesk.spec import estate_groups
from refdesk.triage import _partition_filter, _partition_type
from refdesk.verify_tags import (
    _METADATA_RETRY,
    DENIED,
    METADATA_TIMEOUT_S,
    OK,
    Phases,
    _denied,
    _error_detail,
    phase_text,
    probe,
)

PASS, INDETERMINATE, FAIL = "PASS", "INDETERMINATE", "FAIL"
STATUSES = (PASS, INDETERMINATE, FAIL)
# The guard's refusals that mean "this table is not served here"; any other refusal (a missing partition filter, an
# uncontracted column) would let a differently written query through.
_ISOLATING_REFUSALS = ("outside_dataset", "policy_denied")
TableKey = tuple[str, str, str]
# BigQuery's job statistics list at most this many referenced tables; a query reading more gets an incomplete list.
REFERENCED_TABLES_LIMIT = 50
_ALL_COMBINATIONS_UP_TO = 12  # Phase 3 asks about every combination of up to 12 groups: 4,096 group sets
UPSTREAM_TABLE_METADATA_DENIED = (
    "Cannot read metadata on upstream table {table} (403); run_query and run_metric will omit data_as_of_utc for "
    "authorized views. Grant roles/bigquery.metadataViewer on {name} (no row-read permission) to enable freshness "
    "timestamps."
)
UPSTREAM_DATASET_METADATA_DENIED = (
    "Dataset metadata on upstream {name} was denied (403). No base table behind a view was found there in this run, so "
    "table freshness (data_as_of_utc) could not be verified. Grant roles/bigquery.metadataViewer on {name} (no row-read "
    "permission) if run_query and run_metric should report freshness timestamps for views over it."
)
QUESTIONS_STAGE_2_PENDING = (
    "{view} does not exist yet, so answers read back as unavailable. Terraform Stage 2 is pending: after the gateway "
    "has started once with enable_questions (its __schema_init__ record creates the sink table), apply "
    "create_question_views = true, or run `refdesk views --include-questions` and authorize the view. Pass "
    "--require-question-views to fail instead once Stage 2 should be done."
)
# The tables of the answers dataset the gateway's identity must never read: the sink table and the three private views.
ANSWERS_SINK_TABLE = "run_googleapis_com_stdout"
PRIVATE_ANSWER_TABLES = (
    ANSWERS_SINK_TABLE, "v_question_answers", "v_question_answers_latest", "v_question_respondents",
)
UPSTREAM_METADATA_UNCHECKED = (
    "Could not check metadata access on upstream {name} ({detail}); if it is not readable, run_query and run_metric "
    "omit data_as_of_utc for authorized views."
)


@dataclass(frozen=True)
class Check:
    kind: str                # "view" | "direct" | "gateway" | "questions" | "client"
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


def views_to_verify(config: GatewayConfig, names: Sequence[str]) -> tuple[list[TableSpec], list[Check]]:
    """(declared tables to verify, a finding for each name that resolves to no single one). With no `names`, every
    declared view. A name resolves by warehouse identity first, as the guard resolves a query's tables:
    `project.dataset.table` through `GatewayConfig.find_physical` (the project in any letter case, the dataset and table
    spelled exactly), `dataset.table` exactly; by `dataset_id` alias only when no physical table has that name, so one
    table's alias never shadows another table's name. Each is the effective declaration (`physical_tables`, overlays
    applied); a `dataset.table` that matches tables in more than one project is ambiguous, never the first one found."""
    declared = list(config.physical_tables().values())
    if not names:
        return [t for t in declared if t.physical_type == "view"], []
    found: list[TableSpec] = []
    problems: list[Check] = []
    for name in names:
        wanted = name.strip("`")
        parts = wanted.split(".")
        physical = config.find_physical(*parts) if len(parts) == 3 else None
        matches = [physical] if physical else [t for t in declared if t.short_name == wanted] or [
            t for t in declared if t.dataset_id == wanted
        ]
        if not matches:
            problems.append(Check("view", "", name, INDETERMINATE, "view_not_declared"))
        elif len(matches) > 1:
            problems.append(Check(
                "view", "", name, INDETERMINATE, "view_ambiguous",
                detail=f"matches {', '.join(t.fq_name for t in matches)}; name one as project.dataset.table",
            ))
        elif matches[0] not in found:
            found.append(matches[0])
    return found, problems


def _table_key(name: str) -> TableKey | None:
    """`name` as (project, dataset, table); None unless it is a safe, fully qualified table name."""
    try:
        parts = tuple(check_table_name(name).split("."))
    except QueryRejected:
        return None
    return parts if len(parts) == 3 else None  # type: ignore[return-value]


def _referenced(job: Any | None) -> list[TableKey] | None:
    """The tables a finished job's statistics reference, as BigQuery lists them (the view itself and repeats
    included); None when there is no job or it lists none."""
    refs = getattr(job, "referenced_tables", None) if job is not None else None
    return [(str(r.project), str(r.dataset_id), str(r.table_id)) for r in refs] if refs else None


def _underlying(refs: list[TableKey] | None, own: TableKey) -> dict[TableKey, TableKey]:
    """{normalized key: key as listed} of each referenced table other than the view itself. A project ID is
    case-insensitive in BigQuery, a dataset or table name is not (`config.physical_key`)."""
    found: dict[TableKey, TableKey] = {}
    for key in refs or ():
        normal = (key[0].lower(), key[1], key[2])
        if normal != (own[0].lower(), own[1], own[2]):
            found.setdefault(normal, key)
    return found


def direct_verdict(phases: Phases) -> tuple[str, str]:
    """(status, reason) of a direct read of a base table: only denied in both the dry run and the job passes."""
    if OK in phases:
        return FAIL, "direct_table_readable"
    if phases == (DENIED, DENIED):
        return PASS, "direct_denied"
    return INDETERMINATE, "probe_error"


def phase3_groups(config: GatewayConfig, groups: Sequence[str] = ()) -> tuple[str, ...]:
    """Every group Phase 3 may run the guard as: each group the estate names (`spec.estate_groups`: the default
    groups, every policy principal and every `unless` group) and each of `groups`. Each table combines only the ones
    that decide its access (`deciding_groups`)."""
    return tuple(sorted(set(estate_groups(config)) | set(groups)))


def deciding_groups(config: GatewayConfig, engine: PolicyEngine, key: TableKey,
                    groups: Sequence[str] = ()) -> tuple[str, ...]:
    """The groups Phase 3 combines for the table `key`: each group a dataset rule naming it mentions
    (`PolicyEngine.deciding_groups`, also for the declared table an undeclared spelling differs from in letter case
    only, which the guard checks too) and each of `groups`. `SELECT 1` reads no column, so of the guard's group rules
    it meets only `can_access_table`: a caller's other groups never change the answer."""
    spec = config.find_physical(*key) or TableSpec(
        dataset_id=f"{key[1]}.{key[2]}", project=key[0], dataset=key[1], table=key[2])  # as the guard builds it
    found = set(groups) | engine.deciding_groups(spec)
    if (variant := config.find_case_variant(*key)) is not None:
        found |= engine.deciding_groups(variant)
    return tuple(sorted(found))


def group_sets(groups: Sequence[str]) -> tuple[list[tuple[str, ...]], bool]:
    """(the group sets Phase 3 asks the guard about, in order; whether they are every combination of `groups`). First
    none (a caller in no named group), each alone and all together, which find a served table at any scale; then, for
    up to `_ALL_COMBINATIONS_UP_TO` groups, every other combination."""
    groups = tuple(groups)
    complete = len(groups) <= _ALL_COMBINATIONS_UP_TO
    every = [c for size in range(len(groups) + 1) for c in itertools.combinations(groups, size)] if complete else []
    return list(dict.fromkeys([(), *((g,) for g in groups), groups, *every])), complete


def gateway_verdict(
    config: GatewayConfig, engine: PolicyEngine, key: TableKey, groups: Sequence[str] = (),
) -> tuple[str, str, str, str]:
    """(status, reason, refusal class, detail) of the guard's answer to `SELECT 1 FROM <key> LIMIT 1` for each group
    set of the groups that decide the table's access and `groups` (`deciding_groups`), run through the same layers as
    the gateway's `run_query`; Layer 4 gets the dry-run facts such a query would report. `outside_dataset` holds for
    every caller, so it passes at once. Any other answer is per group set: one set allowed is FAIL, one refused for a
    reason that is not isolation is INDETERMINATE, and every set refused as `policy_denied` passes only when the sets
    were every combination; past `_ALL_COMBINATIONS_UP_TO` groups it is INDETERMINATE `gateway_group_search_incomplete`."""
    sql = probe_sql(key)
    try:
        check_sql_text(sql, max_chars=config.limits.max_sql_chars)
        ast = analyze_sql_ast(sql, config.data_project, config.default_dataset)
    except QueryRejected as exc:
        return INDETERMINATE, "gateway_refused_other", exc.error_class, ""

    def refusal(groups: tuple[str, ...]) -> str:
        """The guard's refusal class for these groups; "" when it allows the query."""
        try:
            check_ast_and_policies(ast, config, engine, groups)
            check_dry_run(DryRunFacts("SELECT", [key], [], 0, (("f0_", "INT64", "NULLABLE"),)), config, ast_facts=ast)
        except QueryRejected as exc:
            return exc.error_class
        return ""

    deciding = deciding_groups(config, engine, key, groups)
    sets, complete = group_sets(deciding)
    other: tuple[str, tuple[str, ...]] | None = None
    for combo in sets:
        error_class = refusal(combo)
        if error_class == "outside_dataset":
            return PASS, "gateway_refused", error_class, ""
        if not error_class:
            return FAIL, "gateway_allowed_underlying", "", f"allowed for groups {', '.join(combo) or '(none)'}"
        if error_class not in _ISOLATING_REFUSALS and other is None:
            other = (error_class, combo)
    if other is not None:
        return INDETERMINATE, "gateway_refused_other", other[0], f"for groups {', '.join(other[1]) or '(none)'}"
    if not complete:
        return INDETERMINATE, "gateway_group_search_incomplete", "policy_denied", (
            f"{len(deciding)} groups decide access to it, more than the {_ALL_COMBINATIONS_UP_TO} whose every "
            "combination is asked; refused for none, each alone and all together"
        )
    return PASS, "gateway_refused", "policy_denied", ""


def _view_check(view: TableSpec, phases: Phases, detail: str, dry_refs: list[TableKey] | None,
                job_refs: list[TableKey] | None) -> Check:
    """The view's own check. BigQuery lists at most `REFERENCED_TABLES_LIMIT` referenced tables, and the dry run and
    the job each resolve the view afresh: a list that may be cut short, or a job that read other base tables than the
    dry run resolved (a snapshot published between the two), never passes."""
    own: TableKey = (view.project, view.dataset, view.table)
    dry_under, job_under = _underlying(dry_refs, own), _underlying(job_refs, own)
    counts = f"referenced tables: dry run {len(dry_refs or ())}, job {len(job_refs or ())}"
    if phases == (DENIED, DENIED):
        status, reason = FAIL, "view_unreadable"   # the gateway's own identity cannot read a view it serves
    elif max(len(dry_refs or ()), len(job_refs or ())) >= REFERENCED_TABLES_LIMIT:
        status, reason, detail = INDETERMINATE, "referenced_tables_truncated", "; ".join(filter(None, [detail, counts]))
    elif phases != (OK, OK):
        status, reason = INDETERMINATE, "probe_error"
    elif not job_refs or job_under.keys() != dry_under.keys():
        status, reason, detail = INDETERMINATE, "snapshot_changed_mid_probe", counts
    elif not dry_under:
        status, reason = INDETERMINATE, "no_underlying_tables"
    else:
        status, reason = PASS, "view_readable"
    return Check("view", view.fq_name, view.fq_name, status, reason, outcome=phase_text(phases), detail=detail)


def verify_isolation(
    bq: Any,
    config: GatewayConfig,
    *,
    views: Sequence[str] = (),
    forbid_tables: Sequence[str] = (),
    groups: Sequence[str] = (),
) -> list[Check]:
    """Every check of every view and `--forbid-table`; the guard's for the group sets of each table's
    `deciding_groups` and `groups`."""
    engine = PolicyEngine(config)
    cap = config.limits.max_bytes_billed
    targets, checks = views_to_verify(config, views)
    if not targets and not checks:
        checks.append(Check("view", "", "", INDETERMINATE, "no_views",
                            detail="no declared table has `physical_type: view`; name one with --view"))
    probed: dict[TableKey, tuple[Phases, str, tuple[str, str, str, str]]] = {}  # each table once, however many views

    def isolation(view: str, key: TableKey) -> list[Check]:
        if key not in probed:
            result = probe(bq, probe_sql(key), cap=cap, purpose="verify_isolation")
            probed[key] = (result.phases, result.detail, gateway_verdict(config, engine, key, groups))
        phases, detail, (g_status, g_reason, g_class, g_detail) = probed[key]
        status, reason = direct_verdict(phases)
        return [
            Check("direct", view, _fq(key), status, reason, outcome=phase_text(phases), detail=detail),
            Check("gateway", view, _fq(key), g_status, g_reason, error_class=g_class, detail=g_detail),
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
        result = probe(bq, probe_sql(own, _partition_filter(view, config)), cap=cap, purpose="verify_isolation")
        dry_refs, job_refs = _referenced(result.dry), _referenced(result.job)
        checks.append(_view_check(view, result.phases, result.detail, dry_refs, job_refs))
        # Each base table either resolution named: one only the job read is checked too, which can only add a FAIL.
        dry_under = _underlying(dry_refs, own)
        job_only = [key for normal, key in _underlying(job_refs, own).items() if normal not in dry_under]
        for key in [*dry_under.values(), *job_only]:
            checks.extend(isolation(view.fq_name, key))
    for name in forbid_tables:
        key = _table_key(name)
        if key is None:
            checks.append(Check("direct", "", name, INDETERMINATE, "unsafe_identifier",
                                detail="name a fully qualified project.dataset.table"))
            continue
        checks.extend(isolation("", key))
    return checks


def question_checks(bq: Any, config: GatewayConfig, *, require_views: bool = False) -> tuple[list[Check], list[str]]:
    """(checks, warnings) of the answers storage, as the module docstring lists them. Every real job is capped at
    `limits.max_bytes_billed`, BigQuery's cache off.

    The public view counts as missing (Stage 2 pending) only when both its dry run and its job report `notFound`:
    then a warning, or with `require_views` a FAIL. Any other mix, a dry run's 404 beside a job's 403 included, is
    judged on its phases as usual."""
    settings, billing = config.questions_config, config.billing_project
    engine = PolicyEngine(config)
    cap = config.limits.max_bytes_billed
    checks: list[Check] = []
    served = [
        f"{project}.{dataset}"
        for project, dataset in (*config.allowed_datasets, *config.authorized_view_upstream_datasets)
        if project.lower() == billing.lower() and dataset in (settings.dataset, settings.read_dataset)
    ]
    checks.append(
        Check("questions", "", ", ".join(served), FAIL, "questions_dataset_served") if served else
        Check("questions", "", f"{billing}.{settings.dataset}, {billing}.{settings.read_dataset}", PASS,
              "questions_datasets_unserved")
    )
    warnings: list[str] = []
    public: TableKey = (billing, settings.read_dataset, PUBLIC_VIEW)
    result = probe(bq, probe_sql(public), cap=cap, purpose="verify_isolation")
    missing = result.reasons == ("notFound", "notFound")
    if missing and not require_views:
        warnings.append(QUESTIONS_STAGE_2_PENDING.format(view=_fq(public)))
    else:
        if result.phases == (OK, OK):
            status, reason = PASS, "answers_view_readable"
        elif missing:
            status, reason = FAIL, "answers_view_missing"
        elif DENIED in result.phases:
            status, reason = FAIL, "answers_view_unreadable"
        else:
            status, reason = INDETERMINATE, "probe_error"
        checks.append(Check("questions", "", _fq(public), status, reason, outcome=phase_text(result.phases),
                            detail=result.detail))
    for name in PRIVATE_ANSWER_TABLES:
        key: TableKey = (billing, settings.dataset, name)
        result = probe(bq, probe_sql(key), cap=cap, purpose="verify_isolation")
        if OK in result.phases:
            status, reason = FAIL, "answers_table_readable"
        elif result.phases == (DENIED, DENIED):
            status, reason = PASS, "answers_table_denied"
        else:
            status, reason = INDETERMINATE, "probe_error"
        checks.append(Check("questions", "", _fq(key), status, reason, outcome=phase_text(result.phases),
                            detail=result.detail))
    for key in (public, *((billing, settings.dataset, name) for name in PRIVATE_ANSWER_TABLES)):
        g_status, g_reason, g_class, g_detail = gateway_verdict(config, engine, key)
        checks.append(Check("gateway", "", _fq(key), g_status, g_reason, error_class=g_class, detail=g_detail))
    return checks, warnings


def source_status_checks(bq: Any, config: GatewayConfig) -> tuple[list[Check], list[str]]:
    """Live validation of `source_status.table` when configured: readability, schema/row parsing (including 1-part
    table name resolution), row cap (<= 500), freshness (`max_age_s`), and undeclared table warnings."""
    cfg = config.source_status
    if cfg is None:
        return [], []
    checks: list[Check] = []
    warnings: list[str] = []
    sql = build_status_query(cfg)
    try:
        job = bq.query(
            sql,
            job_config=bigquery.QueryJobConfig(
                maximum_bytes_billed=cfg.max_bytes_billed,
                use_query_cache=False,
                job_timeout_ms=int(STATUS_READ_TIMEOUT_S * 1000),
                labels={"source": "refdesk", "purpose": "verify_isolation"},
            ),
            timeout=STATUS_READ_TIMEOUT_S,
            retry=bigquery.DEFAULT_RETRY.with_deadline(STATUS_READ_TIMEOUT_S),
            job_retry=None,
        )
        raw_rows = [dict(row.items()) for row in job.result(max_results=MAX_STATUS_ROWS + 1, timeout=STATUS_READ_TIMEOUT_S)]
    except Exception as exc:
        unreadable = isinstance(exc, (gexc.Forbidden, gexc.NotFound)) or _denied(exc)
        status = FAIL if unreadable else INDETERMINATE
        reason = "source_status_unreadable" if unreadable else "source_status_probe_error"
        checks.append(Check("source_status", "", cfg.table, status, reason, detail=_error_detail(exc)))
        return checks, warnings

    checked_col = cfg.columns.checked_at_utc
    has_all_checked = (
        checked_col is not None
        and bool(raw_rows)
        and all(r.get(checked_col) is not None for r in raw_rows)
    )
    table_modified_utc: datetime | None = None
    is_view_without_checked = False
    if not has_all_checked:
        try:
            tbl = bq.get_table(cfg.table, retry=_METADATA_RETRY, timeout=METADATA_TIMEOUT_S)
            if str(getattr(tbl, "table_type", "TABLE") or "TABLE").upper() == "VIEW":
                is_view_without_checked = True
            elif getattr(tbl, "modified", None) is not None:
                mod = tbl.modified
                table_modified_utc = (mod if mod.tzinfo else mod.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        except Exception:
            table_modified_utc = None

    try:
        snapshot = parse_status_rows(
            raw_rows,
            config=cfg,
            data_project=config.data_project,
            default_dataset=config.default_dataset,
            project_map=config.project_map,
            table_modified_utc=table_modified_utc,
        )
    except StatusValidationError as exc:
        checks.append(Check("source_status", "", cfg.table, FAIL, f"source_status_{exc.reason}", detail=str(exc)[:200]))
        return checks, warnings

    now_utc = datetime.now(timezone.utc)
    if not snapshot.rows:
        checks.append(Check("source_status", "", cfg.table, FAIL, "source_status_empty"))
    elif is_view_without_checked:
        checks.append(Check("source_status", "", cfg.table, FAIL, "source_status_view_missing_checked_at"))
    elif any(
        is_check_timestamp_stale(r.checked_at_utc or snapshot.table_modified_utc, now_utc, cfg.max_age_s)
        for r in snapshot.rows
    ):
        checks.append(Check("source_status", "", cfg.table, FAIL, "source_status_stale"))
    else:
        checks.append(Check("source_status", "", cfg.table, PASS, "source_status_ok"))

    if snapshot.sanitized_count:
        warnings.append(
            f"source_status table `{cfg.table}` has {snapshot.sanitized_count} row(s) whose `source` value failed "
            "identifier validation and would be served as `unnamed_source`."
        )
    declared = set(config.physical_tables())
    if declared:
        unknown = sorted({
            ".".join(t)
            for row in snapshot.rows
            for t in row.tables
            if physical_key(*t) not in declared
        })
        if unknown:
            warnings.append(
                f"source_status table `{cfg.table}` references table(s) not declared in this estate: "
                f"{', '.join(unknown[:10])}{' (+more)' if len(unknown) > 10 else ''}."
            )
    return checks, warnings


def upstream_metadata_warnings(bq: Any, config: GatewayConfig, checks: Sequence[Check]) -> list[str]:
    """One warning per `authorized_view_upstream_datasets` entry whose metadata the gateway's identity cannot read, in
    configuration order; none, and no call, when there are no upstream datasets.

    The tables read are the base tables `checks` found behind a view (its "direct" checks naming a view; never a
    `--forbid-table`) in that dataset, each with `tables.get` as `run_query` reads them for `data_as_of_utc`; with none
    found there in this run, the dataset itself with `datasets.get`. A table's denial names that table; a dataset's
    says only that table freshness could not be verified. Any other error, even one no client library documents, is a
    warning that access could not be checked, naming only the error type and BigQuery reason code, never its message:
    the check is advisory, so it never costs the finished isolation report. A warning never changes a check or the exit
    code."""
    upstream = config.authorized_view_upstream_datasets
    if not upstream:
        return []
    behind: dict[tuple[str, str], list[str]] = {}
    for check in checks:
        if check.kind == "direct" and check.view:
            project, dataset, _ = check.table.rsplit(".", 2)  # a domain-scoped project ID has dots of its own
            tables = behind.setdefault(dataset_key(project, dataset), [])
            if check.table not in tables:
                tables.append(check.table)
    warnings: list[str] = []
    for project, dataset in upstream:
        name = f"{project}.{dataset}"
        tables = behind.get(dataset_key(project, dataset))
        reads = [(bq.get_table, table) for table in tables] if tables else [(bq.get_dataset, name)]
        denied, detail = "", ""
        for read, ref in reads:
            try:
                read(ref, retry=_METADATA_RETRY, timeout=METADATA_TIMEOUT_S)
            except Exception as exc:  # advisory: no error here may cost the isolation report already computed
                if _denied(exc):
                    denied = ref
                    break
                detail = detail or _error_detail(exc)
        if denied:
            template = UPSTREAM_TABLE_METADATA_DENIED if tables else UPSTREAM_DATASET_METADATA_DENIED
            warnings.append(template.format(table=denied, name=name))
        elif detail:
            warnings.append(UPSTREAM_METADATA_UNCHECKED.format(name=name, detail=detail))
    return warnings


def summarize(
    checks: list[Check], groups: tuple[str, ...], warnings: Sequence[str] = (),
) -> tuple[int, dict[str, Any]]:
    """(exit code, report). Exit 0 only when every check passed; 2 on any FAIL; 1 otherwise (some INDETERMINATE).
    `warnings` (`upstream_metadata_warnings`) are reported, always as a list, and never change the exit code."""
    counts = {status: sum(c.status == status for c in checks) for status in STATUSES}
    if counts[FAIL]:
        code, status = 2, "fail"
    elif counts[INDETERMINATE] or not checks:  # never empty: no target is itself an INDETERMINATE finding
        code, status = 1, "indeterminate"
    else:
        code, status = 0, "pass"
    return code, {
        "status": status, "groups": list(groups), "counts": counts, "checks": [c.to_dict() for c in checks],
        "warnings": list(warnings),
    }


def render_text(report: dict[str, Any]) -> str:
    lines = [f"{'STATUS':<14}{'KIND':<9}{'TABLE':<64}REASON"]
    for check in report["checks"]:
        extra = [
            f"{key}={value}" for key in ("view", "outcome", "error_class", "detail")
            if (value := check.get(key)) and not (key == "view" and value == check["table"])
        ]
        lines.append(f"{check['status']:<14}{check['kind']:<9}{check['table']:<64}{check['reason']}  {' '.join(extra)}".rstrip())
    lines.extend(f"Warning: {warning}" for warning in report["warnings"])
    counts = ", ".join(f"{n} {status}" for status, n in report["counts"].items())
    lines.append(f"verify-isolation: {report['status']} ({counts}) as groups {', '.join(report['groups']) or '(none)'}")
    return "\n".join(lines) + "\n"
