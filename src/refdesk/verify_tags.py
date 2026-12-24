"""`refdesk verify-tags`: read-only checks of the warehouse owner's BigQuery policy tags, and of their effect.

Metadata (always): every declared table that has a column with `expected_policy_tag` (and, with
`bigquery.strict_flat_schema`, every declared physical table in `allowed_datasets`) is read with `tables.get`. Each
checked field is PASS, DRIFT (missing table or field, a wiped or different tag, a served column that is tagged or
holds a container, an uncontracted field under the strict profile) or INDETERMINATE (unreadable metadata, a view
where a physical table is expected, a data policy refdesk cannot evaluate). `testIamPermissions` is never used: it
reports the caller's own permissions, not the deployment reader's.

Canary (`--canary`): under whatever credentials it runs with (run it as the deployment reader), each table with
tagged columns gets a paired probe with BigQuery's cache off, each a dry run and a real `LIMIT 1` job: a permitted
sibling column must be readable and every tagged column must be denied. Both denied is a broken grant (FAIL), a
readable tagged column is DRIFT (`tag_not_enforced`); only sibling readable and tagged denied passes. No cell value is
ever printed.

Refdesk never creates, changes or deletes a taxonomy, a policy tag, a schema or an IAM binding.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Any, NamedTuple

from google.api_core import exceptions as gexc
from google.auth import exceptions as gauth_exc
from google.cloud import bigquery
from sqlglot import exp

from refdesk.config import COLUMN_IDENTIFIER, ColumnSpec, GatewayConfig, TableSpec, dataset_key, is_flat_scalar_type
from refdesk.query_guard import QueryRejected, check_table_name

PASS, DRIFT, INDETERMINATE, FAIL = "PASS", "DRIFT", "INDETERMINATE", "FAIL"
STATUSES = (PASS, DRIFT, INDETERMINATE, FAIL)
METADATA_TIMEOUT_S = 30.0
_METADATA_RETRY = bigquery.DEFAULT_RETRY.with_deadline(METADATA_TIMEOUT_S)
CANARY_TIMEOUT_S = 30
# The outcome of one phase of a probe, its dry run or its job: it ran (OK), it was denied access (DENIED), or something
# else failed (ERROR). A probe keeps both: (dry run, job).
OK, DENIED, ERROR = "ok", "denied", "error"
Phases = tuple[str, str]
# Everything a BigQuery call may raise that is not a bug here: an API or auth error, or a transport failure (a dropped
# connection, DNS, TLS). `OSError` covers the last: `requests.RequestException`, the client's transport error, and
# `TimeoutError` are both OSErrors. Each is a finding, never a traceback carrying the provider's message.
_API_ERRORS = (gexc.GoogleAPIError, gauth_exc.GoogleAuthError, OSError)


@dataclass(frozen=True)
class Check:
    kind: str                                   # "metadata" | "canary" | "client"
    table: str                                  # fully qualified table name; "" for a "client" finding
    field: str                                  # column name; "" for a finding about the whole table
    status: str                                 # one of STATUSES
    reason: str
    expected_policy_tag: str = ""
    actual_policy_tags: tuple[str, ...] = ()
    table_etag: str = ""
    table_modified_utc: str = ""
    sibling: str = ""
    sibling_outcome: str = ""
    tagged_outcome: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        always = ("kind", "table", "field", "status", "reason")
        return {
            key: list(value) if isinstance(value, tuple) else value
            for key, value in dataclasses.asdict(self).items()
            if key in always or value not in ("", ())
        }


def _error_detail(exc: BaseException) -> str:
    """An API error as its type and BigQuery reason code, never its message."""
    errors = getattr(exc, "errors", None)
    code = errors[0].get("reason") if isinstance(errors, (list, tuple)) and errors and isinstance(errors[0], dict) else None
    return f"{type(exc).__name__} ({code if isinstance(code, str) and code.isalpha() else 'unknown'})"


def reason_code(exc: BaseException) -> str:
    """An API error's BigQuery reason code (`notFound`, `accessDenied`, ...): the first error's, else `notFound` for
    any 404, else `unknown`. Never its message."""
    errors = getattr(exc, "errors", None)
    code = errors[0].get("reason") if isinstance(errors, (list, tuple)) and errors and isinstance(errors[0], dict) else None
    if isinstance(code, str) and code.isalpha():
        return code
    return "notFound" if isinstance(exc, gexc.NotFound) else "unknown"


def client_unavailable(exc: BaseException) -> list[Check]:
    """The report of a run whose BigQuery client could not be built (no ADC, a bad project): nothing was verified."""
    return [Check("client", "", "", INDETERMINATE, "client_unavailable", detail=_error_detail(exc))]


def tables_to_verify(config: GatewayConfig) -> list[TableSpec]:
    """Declared tables with a column that expects a policy tag; under the strict profile, also every declared
    physical table in `allowed_datasets`. Each physical table once, in declaration order, as the declaration the
    gateway serves (`physical_tables`: the last one, so a `gateway.yaml` overlay over a Stringline table wins, and
    never another table whose `dataset_id` reads like this one's name), by its exact dataset and table spelling."""
    allowed = {dataset_key(p, d) for p, d in config.allowed_datasets}
    out: list[TableSpec] = []
    for table in config.physical_tables().values():
        tagged = any(c.expected_policy_tag for c in table.columns)
        strict = (
            config.strict_flat_schema and table.physical_type == "table"
            and dataset_key(table.project, table.dataset) in allowed
        )
        if tagged or strict:
            out.append(table)
    return out


def _field_tags(resource: dict[str, Any]) -> tuple[str, ...]:
    return tuple(str(name) for name in (resource.get("policyTags") or {}).get("names") or ())


def verify_metadata(bq: Any, config: GatewayConfig, table: TableSpec) -> tuple[list[Check], Any | None]:
    """The metadata checks of one table, and its `tables.get` resource when it is a readable physical table."""
    checked = [c for c in table.columns if c.expected_policy_tag or config.strict_flat_schema]

    def each(status: str, reason: str, **extra: Any) -> list[Check]:
        """One finding per checked column, or one for the whole table when none is declared."""
        targets = checked or [None]
        return [
            Check("metadata", table.fq_name, c.name if c else "", status, reason,
                  expected_policy_tag=c.expected_policy_tag if c else "", **extra)
            for c in targets
        ]

    try:
        live = bq.get_table(table.fq_name, retry=_METADATA_RETRY, timeout=METADATA_TIMEOUT_S)
    except gexc.NotFound:
        return each(DRIFT, "missing_table"), None
    except _API_ERRORS as exc:
        return each(INDETERMINATE, "metadata_unreadable", detail=_error_detail(exc)), None
    stamp = {
        "table_etag": str(getattr(live, "etag", "") or ""),
        "table_modified_utc": live.modified.isoformat() if getattr(live, "modified", None) else "",
    }
    if getattr(live, "table_type", None) != "TABLE":
        # Policy tags live on the physical table's schema; a view's schema carries none.
        return each(INDETERMINATE, "not_a_physical_table", detail=str(getattr(live, "table_type", None)), **stamp), None
    schema = list(live.schema or ())
    if not schema:
        return each(INDETERMINATE, "metadata_unreadable", detail="empty schema", **stamp), None

    fields = {f.name.lower(): f for f in schema}
    out: list[Check] = []
    for column in checked:
        found = fields.get(column.name.lower())

        def check(status: str, reason: str, actual: tuple[str, ...] = (), column: ColumnSpec = column) -> Check:
            return Check("metadata", table.fq_name, column.name, status, reason,
                         expected_policy_tag=column.expected_policy_tag, actual_policy_tags=actual, **stamp)

        if found is None:
            out.append(check(DRIFT, "missing_field"))
            continue
        resource = found.to_api_repr()
        actual = _field_tags(resource)
        if resource.get("dataPolicies"):
            out.append(check(INDETERMINATE, "unknown_data_policy", actual))
        elif column.expected_policy_tag:
            if actual == (column.expected_policy_tag,):
                out.append(check(PASS, "tag_present", actual))
            else:
                out.append(check(DRIFT, "wrong_tag" if actual else "tag_missing", actual))
        elif actual:
            out.append(check(DRIFT, "unexpected_tag", actual))  # served by the contract, protected in the warehouse
        elif not is_flat_scalar_type(column.data_type):
            out.append(check(PASS, "not_served"))  # the strict profile never serves a non-flat declared column
        elif not is_flat_scalar_type(found.field_type, getattr(found, "mode", None)):
            out.append(check(DRIFT, "container_field"))  # declared flat, a STRUCT/ARRAY/JSON in the warehouse
        else:
            out.append(check(PASS, "clear"))
    if config.strict_flat_schema:
        contracted = {c.name.lower() for c in table.columns}
        out.extend(
            Check("metadata", table.fq_name, f.name, DRIFT, "uncontracted_field",
                  actual_policy_tags=_field_tags(f.to_api_repr()), **stamp)
            for f in schema if f.name.lower() not in contracted
        )
    return out, live


# ---------------------------------------------------------------------------
# Canary
# ---------------------------------------------------------------------------

_DAY_AGO = {
    "DATE": "DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)",
    "TIMESTAMP": "TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)",
    "DATETIME": "DATETIME_SUB(CURRENT_DATETIME(), INTERVAL 1 DAY)",
}


def _quoted(name: str) -> str:
    return exp.to_identifier(name, quoted=True).sql(dialect="bigquery")


def _partition_filter(table: TableSpec, live: Any | None) -> str:
    """A WHERE condition limiting a probe to about the last day of partitions, or "" when the table is not known to
    be partitioned. Reads the live partitioning when available, else the contract's partition column."""
    field_type = ""
    if live is not None and getattr(live, "time_partitioning", None) is not None:
        field = live.time_partitioning.field
        if field is None:
            return f"_PARTITIONTIME >= {_DAY_AGO['TIMESTAMP']}"  # ingestion-time partitioning
        field_type = next((f.field_type for f in live.schema if f.name.lower() == field.lower()), "")
    elif live is not None and getattr(live, "range_partitioning", None) is not None:
        rng = live.range_partitioning
        start, interval = int(rng.range_.start), int(rng.range_.interval)
        return f"{_quoted(rng.field)} >= {start} AND {_quoted(rng.field)} < {start + interval}"
    elif table.partition_field:
        field = table.partition_field
        field_type = next((c.data_type for c in table.columns if c.name.lower() == field.lower()), "")
    else:
        return ""
    bound = _DAY_AGO.get(str(field_type).upper())
    return f"{_quoted(field)} >= {bound}" if bound else ""


def canary_sql(table: TableSpec, column: str, where: str) -> str:
    """`SELECT <column> FROM <table> [WHERE <where>] LIMIT 1`, every identifier the operator's own and quoted."""
    name = exp.Table(
        this=exp.to_identifier(table.table, quoted=True),
        db=exp.to_identifier(table.dataset, quoted=True),
        catalog=exp.to_identifier(table.project, quoted=True),
    ).sql(dialect="bigquery")
    return f"SELECT {_quoted(column)} FROM {name}" + (f" WHERE {where}" if where else "") + " LIMIT 1"


def _denied(exc: BaseException) -> bool:
    """An authorization denial (HTTP 403 `accessDenied`), not a quota, rate or billing refusal."""
    if isinstance(exc, gexc.PermissionDenied):
        return True
    if not isinstance(exc, gexc.Forbidden):
        return False
    errors = getattr(exc, "errors", None) or ()
    reasons = {e.get("reason") for e in errors if isinstance(e, dict)}
    if reasons:
        return reasons == {"accessDenied"}
    return str(getattr(exc, "message", "") or exc).lstrip().lower().startswith(("access denied", "403 access denied"))


def run_probe(bq: Any, config: GatewayConfig, sql: str) -> tuple[Phases, str]:
    """((dry run outcome, job outcome), detail) of one canary query, capped at `triage.max_bytes_billed_gib`."""
    result = probe(bq, sql, cap=int(config.triage.max_bytes_billed_gib * 2**30), purpose="verify_tags")
    return result.phases, result.detail


class Probe(NamedTuple):
    phases: Phases         # (dry run outcome, job outcome)
    detail: str            # each failed phase's error class and reason; never a provider message
    dry: Any | None        # the dry run's job; None when it failed
    job: Any | None        # the completed real job; None when it failed or was skipped
    # Each phase's reason, typed: "" when it ran, `skipped` for a job the byte cap stopped, else `reason_code`.
    reasons: tuple[str, str] = ("", "")


def probe(bq: Any, sql: str, *, cap: int, purpose: str) -> Probe:
    """One read-only probe query: a dry run, then a real job capped at `cap` bytes, both with BigQuery's cache off
    (a dry run bills nothing, so it carries no cap). The job's single row is read and discarded; a job skipped because
    the dry run reports more bytes than the cap is an ERROR."""
    labels = {"source": "refdesk", "purpose": purpose}
    steps: list[str] = []
    details: list[str] = []
    reasons: list[str] = []
    dry, done, dry_bytes = None, None, 0
    try:
        dry = bq.query(
            sql,
            job_config=bigquery.QueryJobConfig(
                dry_run=True, use_query_cache=False, use_legacy_sql=False,
            ),
            timeout=CANARY_TIMEOUT_S,
        )
        dry_bytes = int(getattr(dry, "total_bytes_processed", 0) or 0)
        steps.append(OK)
        reasons.append("")
    except _API_ERRORS as exc:
        steps.append(DENIED if _denied(exc) else ERROR)
        details.append(f"dry run: {_error_detail(exc)}")
        reasons.append(reason_code(exc))
    if steps[0] == OK and dry_bytes > cap:
        steps.append(ERROR)
        details.append(f"job: skipped, the dry run reports {dry_bytes} bytes over the {cap}-byte cap")
        reasons.append("skipped")
    else:
        try:
            job = bq.query(
                sql,
                job_config=bigquery.QueryJobConfig(
                    use_query_cache=False, use_legacy_sql=False, maximum_bytes_billed=cap, labels=labels,
                    job_timeout_ms=CANARY_TIMEOUT_S * 1000,
                ),
                timeout=CANARY_TIMEOUT_S,
            )
            for _row in job.result(timeout=CANARY_TIMEOUT_S, max_results=1):
                break  # readable is all a canary needs to know; the value is never kept or printed
            steps.append(OK)
            reasons.append("")
            done = job
        except _API_ERRORS as exc:
            steps.append(DENIED if _denied(exc) else ERROR)
            details.append(f"job: {_error_detail(exc)}")
            reasons.append(reason_code(exc))
    return Probe((steps[0], steps[1]), "; ".join(details), dry, done, (reasons[0], reasons[1]))


def phase_text(phases: Phases) -> str:
    """A probe's phases as the report shows them: one word when the dry run and the job agree, else `<dry run>/<job>`."""
    dry, job = phases
    return dry if dry == job else f"{dry}/{job}"


def _sibling(table: TableSpec, live: Any | None) -> ColumnSpec | None:
    """A column the reader should be able to read: contracted, no expected tag, flat; when the live schema is known,
    present there, untagged and flat. Non-personal columns first."""
    fields = {f.name.lower(): f for f in (live.schema if live is not None else ())}

    def readable(column: ColumnSpec) -> bool:
        if column.expected_policy_tag or not is_flat_scalar_type(column.data_type):
            return False
        if not COLUMN_IDENTIFIER.fullmatch(column.name):
            return False
        if live is None:
            return True
        found = fields.get(column.name.lower())
        return (
            found is not None and not _field_tags(found.to_api_repr()) and not found.to_api_repr().get("dataPolicies")
            and is_flat_scalar_type(found.field_type, getattr(found, "mode", None))
        )

    candidates = [c for c in table.columns if readable(c)]
    return next((c for c in candidates if c.personal_data.strip().lower() == "none"), None) or next(iter(candidates), None)


def canary_verdict(sibling: Phases | None, tagged: Phases) -> tuple[str, str]:
    """(status, reason) of one tagged column from the phases (dry run, job) of the sibling and tagged probes. Only a
    sibling whose dry run and job both ran, beside a tagged column denied in both, passes."""
    if tagged[1] == OK or tagged == (OK, DENIED):
        return DRIFT, "tag_not_enforced"       # the reader read the tagged column: its job ran, whatever the dry run did
    if sibling is None:
        return INDETERMINATE, "no_permitted_sibling"
    if tagged != (DENIED, DENIED) or sibling not in ((OK, OK), (DENIED, DENIED)):
        return INDETERMINATE, "probe_error"    # an error in any phase, or a sibling readable in one phase only
    if sibling == (DENIED, DENIED):
        return FAIL, "broken_grant"            # both denied: the denial proves nothing about the tag
    return PASS, "tag_enforced"


def verify_canary(bq: Any, config: GatewayConfig, table: TableSpec, live: Any | None) -> list[Check]:
    tagged = [c for c in table.columns if c.expected_policy_tag]
    if not tagged:
        return []
    try:
        check_table_name(table.fq_name)
    except QueryRejected:
        return [Check("canary", table.fq_name, c.name, INDETERMINATE, "unsafe_identifier") for c in tagged]
    where = _partition_filter(table, live)
    sibling = _sibling(table, live)
    sibling_phases, sibling_detail = run_probe(bq, config, canary_sql(table, sibling.name, where)) if sibling else (None, "")
    out = []
    for column in tagged:
        if not COLUMN_IDENTIFIER.fullmatch(column.name):
            out.append(Check("canary", table.fq_name, column.name, INDETERMINATE, "unsafe_identifier"))
            continue
        phases, detail = run_probe(bq, config, canary_sql(table, column.name, where))
        status, reason = canary_verdict(sibling_phases, phases)
        out.append(Check(
            "canary", table.fq_name, column.name, status, reason, expected_policy_tag=column.expected_policy_tag,
            sibling=sibling.name if sibling else "", sibling_outcome=phase_text(sibling_phases) if sibling_phases else "",
            tagged_outcome=phase_text(phases),
            detail="; ".join(d for d in (sibling_detail and f"sibling {sibling_detail}", detail and f"tagged {detail}") if d),
        ))
    return out


def verify_tags(bq: Any, config: GatewayConfig, *, canary: bool = False) -> list[Check]:
    checks: list[Check] = []
    for table in tables_to_verify(config):
        found, live = verify_metadata(bq, config, table)
        checks.extend(found)
        if canary:
            checks.extend(verify_canary(bq, config, table, live))
    return checks


def summarize(checks: list[Check], config: GatewayConfig, *, canary: bool) -> tuple[int, dict[str, Any]]:
    """(exit code, report). Exit 0 only when there is something to verify and every check passed; 2 on any DRIFT or
    FAIL; 1 otherwise (INDETERMINATE, or nothing to verify)."""
    counts = {status: sum(c.status == status for c in checks) for status in STATUSES}
    if counts[DRIFT] or counts[FAIL]:
        code, status = 2, "drift" if counts[DRIFT] else "fail"
    elif counts[INDETERMINATE] or not checks:
        code, status = 1, "indeterminate"
    else:
        code, status = 0, "pass"
    report: dict[str, Any] = {
        "status": status,
        "strict_flat_schema": config.strict_flat_schema,
        "canary": canary,
        "counts": counts,
        "checks": [c.to_dict() for c in checks],
    }
    if not checks:
        report["note"] = (
            "Nothing to verify: no declared column sets `expected_policy_tag`, and `bigquery.strict_flat_schema` is off."
        )
    return code, report


def render_text(report: dict[str, Any]) -> str:
    lines = [f"{'STATUS':<14}{'KIND':<10}{'FIELD':<60}REASON"]
    for check in report["checks"]:
        where = f"{check['table']}.{check['field']}" if check["field"] else check["table"]
        extra = [
            f"{key}={','.join(value) if isinstance(value, list) else value}"
            for key in ("expected_policy_tag", "actual_policy_tags", "sibling", "sibling_outcome", "tagged_outcome",
                        "table_etag", "table_modified_utc", "detail")
            if (value := check.get(key))
        ]
        lines.append(f"{check['status']:<14}{check['kind']:<10}{where:<60}{check['reason']}  {' '.join(extra)}".rstrip())
    counts = ", ".join(f"{n} {status}" for status, n in report["counts"].items())
    lines.append(f"verify-tags: {report['status']} ({counts})")
    if report.get("note"):
        lines.append(report["note"])
    return "\n".join(lines) + "\n"
