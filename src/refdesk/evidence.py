"""Read bounded telemetry, feedback and demand evidence from the billing project."""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

from google.api_core.exceptions import BadRequest, Forbidden, GoogleAPIError, NotFound
from google.auth.exceptions import GoogleAuthError
from google.cloud import bigquery

from refdesk import spec as spec_mod
from refdesk.config import GatewayConfig, TableSpec
from refdesk.triage import (
    FeedbackInput,
    SynthesizedTicket,
    TelemetryEvidence,
    extract_search_tokens,
    probe_bigquery_columns_live,
    synthesize_ticket,
)

_REPORT_COLUMNS = "timestamp, feedback_id, kind, urgency, summary"
_INBOX_COLUMNS = f"{_REPORT_COLUMNS}, follows_up"
_FEEDBACK_COLUMNS = (
    f"{_REPORT_COLUMNS}, client, actor_id, actor_groups, impact, goal, missing_entity, stuck_metric, "
    "expected_vs_actual, related_tables, related_job_id, suggested_grain"
)
_CANDIDATE_COLUMNS = (
    "client, sql_fingerprint, runs_28d, actors_28d, active_days_28d, first_seen, last_seen, sample_job_id, "
    "referenced_tables, est_usd_28d, p95_ms, cache_hit_rate, truncation_rate, empty_rate"
)
_CLUSTER_COLUMNS = (
    "cluster_key, demand_type, target, sources, feedback_ids, feedback_count_28d, denial_count_28d, runs_28d, "
    "distinct_actors_28d, shared_clients_28d, urgency_rank, max_urgency, blocked_count_28d, est_usd_28d, "
    "first_seen, last_seen, kinds, sample_feedback_id, sample_summary, sample_job_id, referenced_tables, demand_score"
)
_DEMAND_VIEW_MISSING = (
    "BigQuery view `mcp_telemetry.v_demand_clusters` not found. "
    "Run Terraform Stage 3 (`create_ri_views = true`) after both the telemetry and feedback sinks "
    "have exported their first event."
)
# BigQuery's 400 for a column the installed view does not have: `Unrecognized name: x`, or `Name x not found inside v`
# for a qualified reference. The name comes from Refdesk's own SQL; only an identifier is ever echoed.
_MISSING_VIEW_COLUMN = re.compile(
    r"\bUnrecognized name: ([A-Za-z_][A-Za-z0-9_]{0,127})\b|\bName ([A-Za-z_][A-Za-z0-9_]{0,127}) not found inside\b"
)
_PROJECT_ID = re.compile(r"(?:[a-z][a-z0-9.-]{0,61}[a-z0-9]:)?[a-z][a-z0-9-]{4,28}[a-z0-9]")
_LOCATION = re.compile(r"[a-z0-9-]{2,40}")
_SQL_SAMPLE_CHARS = 4_000
_SEMANTIC_DENIAL_RULES = {"policy.metric_source_denied", "policy.concept_source_denied"}
_MISSING_JOB_SQL_ROLE = (
    "Missing roles/bigquery.resourceViewer to read SQL text from INFORMATION_SCHEMA.JOBS_BY_PROJECT."
)


class EvidenceUnavailable(RuntimeError):
    """A required evidence view or feedback record was not found."""


def stale_views_error(exc: BadRequest) -> EvidenceUnavailable | None:
    """The friendly error for a 400 naming a column a Refdesk view lacks (views from an older release), else None."""
    match = _MISSING_VIEW_COLUMN.search(str(getattr(exc, "message", None) or exc))
    if match is None:
        return None
    return EvidenceUnavailable(
        "The telemetry/feedback views in BigQuery are from an older Refdesk version "
        f"(missing column `{match.group(1) or match.group(2)}`). "
        "Refresh them with `refdesk views --print` or Terraform Stage 3."
    )


def _view_rows(
    bq_client: bigquery.Client,
    config: GatewayConfig,
    sql: str,
    parameters: list[bigquery.ScalarQueryParameter | bigquery.ArrayQueryParameter],
    *,
    missing: str,
) -> list[dict[str, Any]]:
    """`query_rows` on a Refdesk view: a missing view raises `missing`, a view missing a column names the refresh."""
    try:
        return query_rows(bq_client, config, sql, parameters)
    except NotFound as exc:
        raise EvidenceUnavailable(missing) from exc
    except BadRequest as exc:
        stale = stale_views_error(exc)
        if stale is None:
            raise
        raise stale from exc


def escape_like(token: str) -> str:
    """Escape a bound GoogleSQL LIKE pattern using its implicit backslash escape."""
    return token.replace("\\", r"\\").replace("%", r"\%").replace("_", r"\_")


def like_patterns(tokens: list[str]) -> bigquery.ArrayQueryParameter:
    return bigquery.ArrayQueryParameter(
        "patterns", "STRING", [f"%{escape_like(token.lower())}%" for token in tokens if token],
    )


def start_query(
    bq_client: bigquery.Client,
    config: GatewayConfig,
    sql: str,
    parameters: list[bigquery.ScalarQueryParameter | bigquery.ArrayQueryParameter],
) -> Any:
    """Submit `sql` as a byte-capped query job (30 s timeouts). An error raised here came at job submission, before
    BigQuery read anything; `query_rows` then waits for the rows."""
    job_config = bigquery.QueryJobConfig(
        use_legacy_sql=False,
        maximum_bytes_billed=int(config.triage.max_bytes_billed_gib * 2**30),
        query_parameters=parameters,
        job_timeout_ms=30_000,
    )
    return bq_client.query(sql, job_config=job_config, timeout=30)


def query_rows(
    bq_client: bigquery.Client,
    config: GatewayConfig,
    sql: str,
    parameters: list[bigquery.ScalarQueryParameter | bigquery.ArrayQueryParameter],
) -> list[dict[str, Any]]:
    return [dict(row.items()) for row in start_query(bq_client, config, sql, parameters).result(timeout=30)]


def _feedback_rows(
    bq_client: bigquery.Client,
    config: GatewayConfig,
    days: int,
    limit: int,
    *,
    inbox: bool = False,
    feedback_id: str | None = None,
) -> list[dict[str, Any]]:
    params = [
        bigquery.ScalarQueryParameter("days", "INT64", days),
        bigquery.ScalarQueryParameter("limit", "INT64", limit),
    ]
    id_filter = ""
    if feedback_id is not None:
        params.append(bigquery.ScalarQueryParameter("feedback_id", "STRING", feedback_id))
        id_filter = "AND feedback_id = @feedback_id"
    columns = _INBOX_COLUMNS if inbox else _FEEDBACK_COLUMNS
    sql = f"""
        SELECT {columns}
        FROM `{config.billing_project}.mcp_feedback.v_feedback`
        WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY)
          AND timestamp <= CURRENT_TIMESTAMP()
          {id_filter}
        ORDER BY timestamp DESC, feedback_id
        LIMIT @limit
    """
    return _view_rows(bq_client, config, sql, params, missing=(
        "BigQuery view `mcp_feedback.v_feedback` not found. "
        "Run Terraform Stage 3 (`create_ri_views = true`) after the first feedback event."
    ))


def list_feedback_inbox(
    bq_client: bigquery.Client, config: GatewayConfig, days: int = 7, limit: int = 20,
) -> list[dict[str, Any]]:
    return _feedback_rows(bq_client, config, days, limit, inbox=True)


def list_gap_summary(
    bq_client: bigquery.Client, config: GatewayConfig, days: int = 7, limit: int = 25,
) -> list[dict[str, Any]]:
    sql = f"""
        SELECT day, event, requested_target, error_class, attempts, unique_actors
        FROM `{config.billing_project}.mcp_telemetry.v_metric_and_table_gaps`
        WHERE day > DATE_SUB(CURRENT_DATE(), INTERVAL @days DAY)
          AND day <= CURRENT_DATE()
        ORDER BY attempts DESC, day DESC, event, requested_target, error_class
        LIMIT @limit
    """
    return _view_rows(bq_client, config, sql, [
        bigquery.ScalarQueryParameter("days", "INT64", days),
        bigquery.ScalarQueryParameter("limit", "INT64", limit),
    ], missing=(
        "BigQuery view `mcp_telemetry.v_metric_and_table_gaps` not found. "
        "Run Terraform Stage 3 (`create_ri_views = true`) after the first telemetry event."
    ))


def _feedback_record(rows: list[dict[str, Any]]) -> tuple[FeedbackInput, datetime] | None:
    if not rows:
        return None
    row = rows[0]
    return FeedbackInput(
        feedback_id=row["feedback_id"],
        kind=row["kind"],
        urgency=row.get("urgency") or "normal",
        summary=row["summary"],
        client=row.get("client") or "",
        actor_id=row.get("actor_id") or "",
        actor_groups=tuple(row.get("actor_groups") or ()),
        impact=row.get("impact") or "",
        goal=row.get("goal") or "",
        missing_entity=row.get("missing_entity") or "",
        stuck_metric=row.get("stuck_metric") or "",
        expected_vs_actual=row.get("expected_vs_actual") or "",
        related_tables=tuple(row.get("related_tables") or ()),
        related_job_id=row.get("related_job_id") or "",
        suggested_grain=row.get("suggested_grain") or "",
    ), row["timestamp"]


def fetch_feedback_by_id(
    bq_client: bigquery.Client, config: GatewayConfig, feedback_id: str,
) -> tuple[FeedbackInput, datetime] | None:
    """Find a specific feedback event within the last 30 days."""
    return _feedback_record(_feedback_rows(bq_client, config, 30, 1, feedback_id=feedback_id))


def fetch_latest_feedback(
    bq_client: bigquery.Client, config: GatewayConfig, days: int = 30,
) -> tuple[FeedbackInput, datetime] | None:
    return _feedback_record(_feedback_rows(bq_client, config, days, 1))


def _denied_resource_matches(
    denied_resource: str,
    *,
    config: GatewayConfig,
    fb: FeedbackInput,
    target_tables: set[str],
    target_dataset_ids: set[str],
    tokens: list[str],
    policy_rule: str | None = None,
) -> bool:
    resource = denied_resource.strip().strip("`").lower()
    entity = fb.missing_entity.strip().strip("`").lower()
    entity_leaf = entity.rsplit(".", 1)[-1]
    terms = set(tokens)
    if entity_leaf:
        terms.add(entity_leaf)

    def requests_whole_table(table_names: set[str]) -> bool:
        return entity in table_names if entity else terms <= table_names

    # Semantic denials carry the original lookup text, which may contain table-like punctuation.
    if policy_rule in _SEMANTIC_DENIAL_RULES or ("." not in resource and not resource.startswith("dataset:")):
        def normalized(value: str) -> str:
            return re.sub(r"[^a-z0-9]+", "_", value).strip("_")

        normalized_resource = normalized(resource)
        return any(
            term in resource or ((clean := normalized(term)) and clean in normalized_resource)
            for term in (fb.stuck_metric.strip().lower(), *terms) if term
        )

    if resource.startswith("dataset:"):
        domain, _, table_resource = resource.rpartition("/")
        table_name, _, column = table_resource.partition(".")
        dataset_id = f"{domain}/{table_name}" if domain else table_name
        if target_tables and dataset_id not in target_dataset_ids:
            return False
        if not column or column == "*":
            return bool(target_tables) or table_name in terms
        if not terms:
            return bool(target_tables)
        if column in terms:
            return True
        spec = config.find_table(dataset_id)
        table_names = {dataset_id, table_name}
        if spec:
            table_names.update((spec.table.lower(), spec.short_name.lower(), spec.fq_name.lower()))
        return requests_whole_table(table_names)

    # An outside-allowlist denial can list several fully qualified tables.
    if "," in resource:
        tables = {name.strip().strip("`") for name in resource.split(",")}
        return bool(target_tables & tables) if target_tables else any(
            name.rsplit(".", 1)[-1] in terms for name in tables
        )

    table, _, leaf = resource.rpartition(".")
    if not target_tables:
        if leaf == "*":
            return table.rsplit(".", 1)[-1] in terms
        return leaf in terms

    # Three-part names can be a qualified table or a short table plus a column.
    if resource in target_tables:
        return True
    if table not in target_tables:
        return False
    if leaf == "*" or not terms or leaf in terms:
        return True
    table_parts = table.split(".")
    table_names = {table, ".".join(table_parts[-2:]), table_parts[-1]}
    if len(table_parts) == 2:
        spec = config.find_table(table)
        table_names.add(spec.fq_name.lower() if spec else f"{config.data_project.lower()}.{table}")
    return requests_whole_table(table_names)


_FAILED_QUERY_EVENTS = ("query_rejected", "query_error", "policy_denied")
_QUERY_TOOLS = ("run_query", "run_metric")
_LOOKUP_EVENTS = ("metric_lookup", "concept_lookup", "table_inspect")


def _is_failed_query(row: dict[str, Any]) -> bool:
    """A refused or failed query. A policy denial is one only when a query tool logged it: a denied describe_table,
    get_metric or get_concept is friction, not a failed query. run_query denials name their tool from 0.3.1 on; an
    older one without a tool counts when it carries a SQL fingerprint, which only query tools log."""
    event = row.get("event")
    if event != "policy_denied":
        return event in _FAILED_QUERY_EVENTS
    tool = row.get("tool")
    return tool in _QUERY_TOOLS if tool else bool(row.get("sql_fingerprint"))


def _is_friction(row: dict[str, Any], related_job_id: str) -> bool:
    event = row.get("event")
    return (
        event in _FAILED_QUERY_EVENTS
        or event == "feedback"
        or (event in _LOOKUP_EVENTS and row.get("found") is False)
        or bool(related_job_id and row.get("job_id") == related_job_id)
    )


def fetch_telemetry_evidence(
    bq_client: bigquery.Client,
    config: GatewayConfig,
    fb: FeedbackInput,
    fb_time: datetime | None = None,
    window_days: int = 30,
) -> TelemetryEvidence:
    anchor = fb_time if fb_time is not None else datetime.now(timezone.utc)
    related_tables: set[str] = set()
    target_tables: set[str] = set()
    target_dataset_ids: set[str] = set()
    table_anchors = list(fb.related_tables)
    entity = fb.missing_entity.strip().strip("`").lower()
    table_prefix, _, _ = entity.rpartition(".")
    if table_prefix:
        if config.find_table(entity):
            table_anchors.append(entity)
        elif config.find_table(table_prefix):
            table_anchors.append(table_prefix)
        elif re.fullmatch(r"(?:[a-z0-9_-]+\.){2,3}[a-z0-9_]+", entity):
            # An undeclared three-part name can be either project.dataset.table or dataset.table.column.
            if entity.count(".") == 2:
                table_anchors.append(entity)
            table_anchors.append(table_prefix)

    for table in table_anchors:
        name = table.strip().strip("`").lower()
        if not name:
            continue
        spec = config.find_table(name)
        parts = name.split(".")
        # Gateway telemetry records dataset.table, while feedback can use a qualified name.
        if spec:
            names = (spec.fq_name.lower(), spec.short_name.lower())
            target_dataset_ids.add(spec.dataset_id.lower())
        elif name.startswith("dataset:"):
            names = (name,)
            target_dataset_ids.add(name)
        elif len(parts) == 3:
            short_name = ".".join(parts[-2:])
            names = (name, short_name) if parts[0] == config.data_project.lower() else (name,)
            # Search legacy short references too, but preserve an explicit project when matching denials.
            related_tables.add(short_name)
        elif len(parts) == 2:
            names = (name, f"{config.data_project.lower()}.{name}")
        else:
            short_name = f"{config.default_dataset.lower()}.{name}"
            related_tables.add(short_name)
            target_tables.update((short_name, f"{config.data_project.lower()}.{short_name}"))
            continue
        target_tables.update(names)
        related_tables.update(names)
    tokens = extract_search_tokens(fb)
    has_specific_anchors = bool(fb.related_job_id or related_tables or tokens or entity or fb.stuck_metric.strip())
    # Use connector-wide matching only when feedback has no better anchor.
    predicates: list[str] = [
        "(job_id = @related_job_id AND @related_job_id != '')",
        (
            "EXISTS (SELECT 1 FROM UNNEST(referenced_tables) AS ref WHERE LOWER(ref) IN UNNEST(@related_tables))"
            " OR LOWER(table_name) IN UNNEST(@related_tables)"
            " OR EXISTS (SELECT 1 FROM UNNEST(SPLIT(LOWER(denied_resource), ',')) AS denied"
            " WHERE TRIM(denied) IN UNNEST(@related_tables))"
        ),
        (
            "EXISTS (SELECT 1 FROM UNNEST(@patterns) AS pat"
            " WHERE LOWER(metric_query) LIKE pat OR LOWER(table_name) LIKE pat OR LOWER(denied_resource) LIKE pat)"
        ),
    ]
    params: list[bigquery.ScalarQueryParameter | bigquery.ArrayQueryParameter] = [
        bigquery.ScalarQueryParameter("fb_time", "TIMESTAMP", anchor),
        bigquery.ScalarQueryParameter("window_days", "INT64", window_days),
        bigquery.ScalarQueryParameter("related_job_id", "STRING", fb.related_job_id),
        bigquery.ArrayQueryParameter("related_tables", "STRING", sorted(related_tables)),
        like_patterns(tokens),
    ]
    if fb.actor_id:
        predicates.insert(
            0,
            "(actor_id = @actor_id AND timestamp BETWEEN TIMESTAMP_SUB(@fb_time, INTERVAL 2 HOUR) AND TIMESTAMP_ADD(@fb_time, INTERVAL 2 HOUR))",
        )
        params.append(bigquery.ScalarQueryParameter("actor_id", "STRING", fb.actor_id))
    elif not has_specific_anchors:
        predicates.insert(
            0,
            "(client = @client AND @client != '' AND timestamp BETWEEN TIMESTAMP_SUB(@fb_time, INTERVAL 2 HOUR) AND TIMESTAMP_ADD(@fb_time, INTERVAL 2 HOUR))",
        )
        params.append(bigquery.ScalarQueryParameter("client", "STRING", fb.client))
    where_match = "\n            OR ".join(predicates)
    sql = f"""
        SELECT event, client, actor_id, job_id, error_class, sql_fingerprint, policy_rule, denied_resource, refused_sql,
          found, tool
        FROM `{config.billing_project}.mcp_telemetry.v_events`
        WHERE timestamp >= TIMESTAMP_SUB(@fb_time, INTERVAL @window_days DAY)
          AND timestamp <= TIMESTAMP_ADD(@fb_time, INTERVAL 2 HOUR)
          AND event NOT IN ('request', 'request_received')
          AND question_id IS NULL  -- get_question evidence is not demand; an older v_events without it names the refresh
          AND (
            {where_match}
          )
        ORDER BY timestamp DESC
    """
    rows = _view_rows(bq_client, config, sql, params, missing=(
        "BigQuery view `mcp_telemetry.v_events` not found. "
        "Run Terraform Stage 3 (`create_ri_views = true`) after the first telemetry event."
    ))
    if has_specific_anchors:
        rows = [
            row for row in rows
            if not row.get("denied_resource")
            or (fb.related_job_id and row.get("job_id") == fb.related_job_id)
            or _denied_resource_matches(
                row["denied_resource"], config=config, fb=fb, target_tables=target_tables,
                target_dataset_ids=target_dataset_ids, tokens=tokens, policy_rule=row.get("policy_rule"),
            )
        ]
    # Only friction is demand: a refused, failed or denied attempt, a lookup that found nothing, feedback, or the job
    # the feedback names. Healthy traffic on the same tables (answered queries, successful lookups) is not.
    rows = [row for row in rows if _is_friction(row, fb.related_job_id)]
    actors = set()
    shared_clients = set()
    for row in rows:
        actor_id = (row.get("actor_id") or "").strip()
        client = (row.get("client") or "").strip()
        if actor_id:
            actors.add(actor_id)
        elif client:
            shared_clients.add(client)

    def values(field: str) -> tuple[str, ...]:
        return tuple(dict.fromkeys(row[field] for row in rows if row.get(field)))

    return TelemetryEvidence(
        unique_actors=len(actors) + len(shared_clients),
        related_events_30d=len(rows),
        failed_query_count=sum(_is_failed_query(row) for row in rows),
        error_classes=values("error_class"),
        sql_fingerprints=values("sql_fingerprint"),
        related_job_ids=values("job_id"),
        policy_rules_hit=values("policy_rule"),
        failed_sql_sample=next((row["refused_sql"] for row in rows if row.get("refused_sql")), ""),
        actor_provenance="shared_connector" if shared_clients else "",
    )


def fetch_job_metadata(
    bq_client: bigquery.Client, config: GatewayConfig, job_ids: list[str], window_days: int = 30,
) -> list[dict[str, Any]]:
    if not job_ids:
        return []
    sql = f"""
        SELECT job_id, creation_time, state, error_result.reason AS error_reason, total_bytes_billed
        FROM `{config.billing_project}.region-{config.location.lower()}.INFORMATION_SCHEMA.JOBS_BY_PROJECT`
        WHERE creation_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY)
          AND job_id IN UNNEST(@job_ids)
        ORDER BY creation_time DESC, job_id
    """
    try:
        return query_rows(bq_client, config, sql, [
            bigquery.ScalarQueryParameter("days", "INT64", window_days),
            bigquery.ArrayQueryParameter("job_ids", "STRING", job_ids),
        ])
    except Forbidden:
        return []


def _is_access_denied(exc: Forbidden) -> bool:
    """True when a BigQuery 403 is a permission denial rather than a quota or billing limit."""
    reasons = {str(err.get("reason") or "") for err in (getattr(exc, "errors", None) or ()) if isinstance(err, dict)}
    reasons.discard("")
    if reasons:
        return "accessDenied" in reasons
    msg = str(exc).lower()
    return not any(term in msg for term in ("quota", "billing", "ratelimit", "rate limit"))


def _fetch_job_sql_result(
    bq_client: bigquery.Client, config: GatewayConfig, job_ids: list[str], window_days: int = 30,
) -> tuple[dict[str, str] | None, str | None]:
    if not job_ids:
        return {}, None
    sql = f"""
        SELECT job_id, LEFT(query, {_SQL_SAMPLE_CHARS}) AS query
        FROM `{config.billing_project}.region-{config.location.lower()}.INFORMATION_SCHEMA.JOBS_BY_PROJECT`
        WHERE creation_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY)
          AND job_id IN UNNEST(@job_ids)
        ORDER BY creation_time DESC, job_id
    """
    try:
        rows = query_rows(bq_client, config, sql, [
            bigquery.ScalarQueryParameter("days", "INT64", window_days),
            bigquery.ArrayQueryParameter("job_ids", "STRING", job_ids),
        ])
    except Forbidden as exc:
        if _is_access_denied(exc):
            return None, _MISSING_JOB_SQL_ROLE
        reasons = [str(err.get("reason")) for err in (getattr(exc, "errors", None) or ()) if isinstance(err, dict) and err.get("reason")]
        reason_tag = ", ".join(dict.fromkeys(reasons))
        detail = getattr(exc, "message", None) or str(exc)
        prefix = f" ({reason_tag})" if reason_tag else ""
        return None, f"Could not read SQL text from INFORMATION_SCHEMA.JOBS_BY_PROJECT{prefix}: {detail[:300]}"
    sql_by_job: dict[str, str] = {}
    for row in rows:
        if row.get("job_id") and row.get("query"):
            sql_by_job.setdefault(row["job_id"], row["query"][:_SQL_SAMPLE_CHARS])
    return sql_by_job, None


def fetch_job_sql(
    bq_client: bigquery.Client, config: GatewayConfig, job_ids: list[str], window_days: int = 30,
) -> dict[str, str] | None:
    """Map job IDs to their SQL text, truncated to `_SQL_SAMPLE_CHARS` characters in BigQuery.

    Returns None when the caller lacks `roles/bigquery.resourceViewer`, so a missing role is not
    mistaken for "no matching jobs"."""
    sql_by_job, _ = _fetch_job_sql_result(bq_client, config, job_ids, window_days=window_days)
    return sql_by_job


def _candidate_signals(row: dict[str, Any]) -> list[str]:
    checks = (
        ("high_adoption", (row.get("active_days_28d") or 0) >= 5 and (row.get("actors_28d") or 0) >= 3),
        ("high_cost", (row.get("est_usd_28d") or 0) >= 5.0),
        ("slow_uncached", (row.get("p95_ms") or 0) > 5000 and (row.get("cache_hit_rate") or 0) < 0.5),
        ("high_truncation", (row.get("truncation_rate") or 0) > 0.1),
        ("high_empty_rate", (row.get("empty_rate") or 0) > 0.3),
    )
    return [signal for signal, hit in checks if hit]


def list_dashboard_candidates(
    bq_client: bigquery.Client,
    config: GatewayConfig,
    *,
    limit: int = 10,
    include_sql: bool = False,
) -> list[dict[str, Any]]:
    """Rank recurring query fingerprints worth promoting into governed summary tables.

    Sample SQL is read from INFORMATION_SCHEMA.JOBS_BY_PROJECT only when `include_sql` is set,
    because it can carry the caller's filter literals."""
    sql = f"""
        SELECT {_CANDIDATE_COLUMNS}
        FROM `{config.billing_project}.mcp_telemetry.v_recurring_queries`
        ORDER BY (COALESCE(actors_28d, 0) * COALESCE(active_days_28d, 0)) DESC,
          COALESCE(est_usd_28d, 0) DESC, runs_28d DESC, client ASC, sql_fingerprint ASC
        LIMIT @limit
    """
    rows = _view_rows(bq_client, config, sql, [bigquery.ScalarQueryParameter("limit", "INT64", limit)], missing=(
        "BigQuery view `mcp_telemetry.v_recurring_queries` not found. "
        "Run Terraform Stage 3 (`create_ri_views = true`) after both the telemetry and feedback sinks "
        "have exported their first event (see `deploy-gcp.mdx`)."
    ))
    for row in rows:
        row["signals"] = _candidate_signals(row)
    if not include_sql:
        return rows
    job_ids = list(dict.fromkeys(row["sample_job_id"] for row in rows if row.get("sample_job_id")))
    sql_by_job, sql_note = _fetch_job_sql_result(bq_client, config, job_ids, window_days=30)
    for row in rows:
        if sql_by_job is None:
            row["sample_sql"] = None
            row["sql_note"] = sql_note or _MISSING_JOB_SQL_ROLE
        else:
            row["sample_sql"] = sql_by_job.get(row.get("sample_job_id") or "")
    return rows


def synthesize_with_metadata(
    config: GatewayConfig,
    feedback: FeedbackInput,
    telemetry: TelemetryEvidence,
    probe_client: bigquery.Client | None,
) -> SynthesizedTicket:
    tokens = extract_search_tokens(feedback)
    probe_executed = probe_client is not None and bool(tokens)
    matches, truncated, note = (
        probe_bigquery_columns_live(probe_client, config, tokens) if probe_executed else ([], False, "")
    )
    return synthesize_ticket(
        config=config, feedback=feedback, telemetry=telemetry, warehouse_matches=matches,
        probe_executed=probe_executed, probe_truncated=truncated, probe_note=note,
    )


def synthesize_from_inbox(
    bq_client: bigquery.Client,
    config: GatewayConfig,
    *,
    feedback_id: str | None = None,
    days: int = 30,
    live_bq: bool = True,
) -> SynthesizedTicket:
    if feedback_id is not None:
        days = 30
        record = fetch_feedback_by_id(bq_client, config, feedback_id)
    else:
        record = fetch_latest_feedback(bq_client, config, days=days)
    if record is None:
        raise EvidenceUnavailable(f"No matching feedback found in the last {days} days.")
    feedback, timestamp = record
    telemetry = fetch_telemetry_evidence(bq_client, config, feedback, timestamp)
    job_ids = list(dict.fromkeys(job_id for job_id in (feedback.related_job_id, *telemetry.related_job_ids) if job_id))
    jobs = fetch_job_metadata(bq_client, config, job_ids)
    job_errors = (job["error_reason"] for job in jobs if job.get("error_reason"))
    # Refused SQL may contain literals. Export its metadata without the SQL text.
    telemetry = replace(
        telemetry, error_classes=tuple(dict.fromkeys((*telemetry.error_classes, *job_errors))), failed_sql_sample="",
    )
    return synthesize_with_metadata(config, feedback, telemetry, bq_client if live_bq else None)


def list_demand_clusters(
    bq_client: bigquery.Client, config: GatewayConfig, *, limit: int = 20, demand_type: str = "",
) -> list[dict[str, Any]]:
    """Demand clusters of the last 28 days, highest `demand_score` first. `sample_summary` is user text."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be a whole number in [1, 100].")
    if demand_type not in ("", *spec_mod.DEMAND_TYPES):
        raise ValueError(f"demand_type must be empty or one of {', '.join(spec_mod.DEMAND_TYPES)}.")
    sql = f"""
        SELECT {_CLUSTER_COLUMNS}
        FROM `{config.billing_project}.mcp_telemetry.v_demand_clusters`
        WHERE (@demand_type = '' OR demand_type = @demand_type)
        ORDER BY demand_score DESC, last_seen DESC, cluster_key
        LIMIT @limit
    """
    return _view_rows(bq_client, config, sql, [
        bigquery.ScalarQueryParameter("demand_type", "STRING", demand_type),
        bigquery.ScalarQueryParameter("limit", "INT64", limit),
    ], missing=_DEMAND_VIEW_MISSING)


def fetch_demand_cluster(bq_client: bigquery.Client, config: GatewayConfig, cluster_key: str) -> dict[str, Any] | None:
    """One demand cluster by key; None when it is not in the 28-day window. A key matching two rows raises."""
    if not isinstance(cluster_key, str) or not spec_mod.CLUSTER_KEY.fullmatch(cluster_key):
        raise ValueError("cluster_key must match dc_<16 hex>.")
    sql = f"""
        SELECT {_CLUSTER_COLUMNS}
        FROM `{config.billing_project}.mcp_telemetry.v_demand_clusters`
        WHERE cluster_key = @cluster_key
        LIMIT 2
    """
    rows = _view_rows(bq_client, config, sql, [bigquery.ScalarQueryParameter("cluster_key", "STRING", cluster_key)],
                      missing=_DEMAND_VIEW_MISSING)
    if len(rows) > 1:
        raise EvidenceUnavailable(f"Demand cluster {cluster_key} matches more than one row; refusing to pick one.")
    return rows[0] if rows else None


def fetch_feedback_related_tables(
    bq_client: bigquery.Client, config: GatewayConfig, feedback_ids: list[str],
) -> tuple[str, ...]:
    """`related_tables` named by a cluster's feedback. Read over 180 days, the horizon `v_demand_clusters` follows a
    follow-up back to its root in, so an older root's tables count. The names are only looked up in the estate."""
    ids = [fid for fid in dict.fromkeys(feedback_ids) if spec_mod.FEEDBACK_ID.fullmatch(fid)][:50]
    if not ids:
        return ()
    sql = f"""
        SELECT feedback_id, related_tables
        FROM `{config.billing_project}.mcp_feedback.v_feedback`
        WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY)
          AND feedback_id IN UNNEST(@feedback_ids)
        ORDER BY timestamp DESC, feedback_id
        LIMIT 50
    """
    rows = _view_rows(bq_client, config, sql, [bigquery.ArrayQueryParameter("feedback_ids", "STRING", ids)],
                      missing="BigQuery view `mcp_feedback.v_feedback` not found.")
    names = (str(name)[:256] for row in rows for name in (row.get("related_tables") or ()) if name)
    return tuple(list(dict.fromkeys(names))[:spec_mod.MAX_RELATED_TABLES + 1])


def fetch_requester_emails(
    bq_client: bigquery.Client, config: GatewayConfig, feedback_ids: list[str],
) -> list[dict[str, Any]]:
    """`feedback_id, requester_email, cluster_key` from the least-privilege, 180-day `v_feedback_requesters` view. It
    returns only reports with an email, each keyed as `v_demand_clusters` keys it (a follow-up by its root report,
    found among all stored reports, not only these ids). Callers must check `cluster_key` before using an address."""
    ids = list(dict.fromkeys(feedback_ids))
    if len(ids) > 50 or not all(isinstance(fid, str) and spec_mod.FEEDBACK_ID.fullmatch(fid) for fid in ids):
        raise ValueError("feedback_ids must be at most 50 ids matching fb_<16 hex>.")
    if not ids:
        return []
    sql = f"""
        SELECT feedback_id, requester_email, cluster_key
        FROM `{config.billing_project}.mcp_feedback.v_feedback_requesters`
        WHERE feedback_id IN UNNEST(@feedback_ids)
        ORDER BY feedback_id
        LIMIT 200
    """
    return _view_rows(bq_client, config, sql, [bigquery.ArrayQueryParameter("feedback_ids", "STRING", ids)], missing=(
        "BigQuery view `mcp_feedback.v_feedback_requesters` not found. "
        "Run Terraform Stage 3 (`create_ri_views = true`)."
    ))


def probe_target_column(
    bq_client: bigquery.Client, config: GatewayConfig, table: TableSpec, column: str,
) -> spec_mod.ColumnProbe:
    """Metadata-only probe of one column on one table (zero table rows read). Anything it cannot establish,
    including a denied or missing INFORMATION_SCHEMA view, comes back as not probed."""
    location = config.location.lower()
    if not (_PROJECT_ID.fullmatch(table.project) and _LOCATION.fullmatch(location)
            and spec_mod.COLUMN_IDENTIFIER.fullmatch(column or "")):
        return spec_mod.ColumnProbe()
    sql = f"""
        SELECT table_catalog, table_schema, table_name, column_name, data_type
        FROM `{table.project}.region-{location}.INFORMATION_SCHEMA.COLUMNS`
        WHERE table_schema = @dataset AND table_name = @table AND LOWER(column_name) = @column
        ORDER BY column_name
        LIMIT 51
    """
    try:
        rows = query_rows(bq_client, config, sql, [
            bigquery.ScalarQueryParameter("dataset", "STRING", table.dataset),
            bigquery.ScalarQueryParameter("table", "STRING", table.table),
            bigquery.ScalarQueryParameter("column", "STRING", column.lower()),
        ])
    except (Forbidden, NotFound):
        return spec_mod.ColumnProbe()
    tags = physical_policy_tags(bq_client, table) if rows else {}
    columns = tuple(
        spec_mod.ProbedColumn(
            project=str(row["table_catalog"]), dataset=str(row["table_schema"]), table=str(row["table_name"]),
            column=str(row["column_name"]), data_type=str(row["data_type"]),
            policy_tags=tags.get(str(row["column_name"]).lower()) if tags is not None else None,
        )
        for row in rows[:50]
    )
    return spec_mod.ColumnProbe(probed=True, truncated=len(rows) > 50, columns=columns)


def physical_policy_tags(bq_client: bigquery.Client, table: TableSpec) -> dict[str, tuple[str, ...]] | None:
    """The policy tags on each top-level column of `table`'s physical schema (`tables.get`), by lowercased name, a
    RECORD's nested fields included: () for a column positively without one. None when that cannot be established:
    the table is unreadable or is not a physical TABLE (a view's schema carries no tags). A tag anywhere in a column
    is kept whatever its siblings carry, so the column stays protected; a column with no tag but a data policy
    anywhere in it is left out of the map, so it is not positively untagged either."""
    try:
        live = bq_client.get_table(table.fq_name, timeout=30)
    except (GoogleAPIError, GoogleAuthError, TimeoutError):
        return None
    if getattr(live, "table_type", None) != "TABLE":
        return None

    def tags(resource: dict[str, Any]) -> tuple[tuple[str, ...], bool]:
        """(every policy tag in this field and its nested fields, whether any of them carries a data policy)."""
        found = tuple(str(name) for name in (resource.get("policyTags") or {}).get("names") or ())
        governed = bool(resource.get("dataPolicies"))  # masked or otherwise governed: no evidence the field is clear
        for child in resource.get("fields") or ():
            child_tags, child_governed = tags(child)
            found, governed = found + child_tags, governed or child_governed
        return found, governed

    out: dict[str, tuple[str, ...]] = {}
    for field in live.schema or ():
        found, governed = tags(field.to_api_repr())
        if found or not governed:
            out[field.name.lower()] = found
    return out


@dataclass(frozen=True)
class SpecBuild:
    spec: dict[str, Any]
    cluster: dict[str, Any] | None   # the raw view row (local only: `sample_summary` is untrusted user text)


def synthesize_spec(
    bq_client: bigquery.Client | None,
    config: GatewayConfig,
    *,
    cluster_key: str = "",
    feedback: FeedbackInput | None = None,
    live_bq: bool = True,
) -> SpecBuild:
    """Build the spec v1 of a demand cluster (`cluster_key`) or of one feedback report (`feedback`).

    A cluster with no feedback (denials, recurring queries) is built from its own counts with `feedback_ids: []`.
    Column clusters are probed live only when `live_bq` is set; without a probe they stay Tier B (`not_probed`).
    """
    if bool(cluster_key) == (feedback is not None):
        raise ValueError("Pass exactly one of cluster_key or feedback.")
    row: dict[str, Any] | None = None
    if cluster_key:
        if bq_client is None:
            raise ValueError("A cluster_key needs a BigQuery client.")
        row = fetch_demand_cluster(bq_client, config, cluster_key)
        if row is None:
            raise EvidenceUnavailable(f"Demand cluster {cluster_key} was not found in the last 28 days.")
        try:
            cluster = spec_mod.cluster_from_row(row)
        except ValueError as exc:
            raise EvidenceUnavailable(str(exc)) from exc
    else:
        cluster = spec_mod.cluster_from_feedback(feedback)
    probe: spec_mod.ColumnProbe | None = None
    related: tuple[str, ...] = ()
    if cluster.demand_type == "column" and live_bq and bq_client is not None:
        table, column = spec_mod.resolve_column_target(config, cluster.target)
        if table is not None:
            probe = probe_target_column(bq_client, config, table, column)
    elif cluster.demand_type == "metric":
        if feedback is not None:
            related = tuple(feedback.related_tables)
        elif bq_client is not None and cluster.feedback_ids:
            related = fetch_feedback_related_tables(bq_client, config, list(cluster.feedback_ids))
    return SpecBuild(spec=spec_mod.build_spec(cluster, config, probe=probe, related_tables=related), cluster=row)
