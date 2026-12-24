from __future__ import annotations

import json
import logging
import re
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import jsonschema
import pytest
import requests
import sqlglot
from google.api_core.exceptions import BadRequest, Forbidden, NotFound, ServiceUnavailable
from google.auth.exceptions import RefreshError
from google.cloud import bigquery
from sqlglot import exp
from sqlglot.executor import execute

from refdesk.cli import main
from refdesk.config import ColumnSpec, ConceptSpec, GatewayConfig, PolicyRule, TableSpec, TriageConfig, load_gateway_config
from refdesk.triage import (
    ColumnLocation,
    FeedbackInput,
    TelemetryEvidence,
    classify_dataset_layer,
    probe_bigquery_columns_live,
    synthesize_ticket,
)

ROOT = Path(__file__).resolve().parents[1]
ACME_CONFIG = ROOT / "examples/acme-commerce/gateway.yaml"
NOW = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
TARGET = TableSpec(
    "curated.activity", "data-project", "curated", "activity",
    contract_file="contracts/activity.odcs.yaml", columns=(ColumnSpec("request_count", personal_data="none"),),
)
CONFIG = GatewayConfig(
    "Test Refdesk", "billing-project", TARGET.project, "EU", TARGET.dataset,
    allowed_datasets=((TARGET.project, TARGET.dataset),),
    tables=(TARGET,),
    triage=TriageConfig(max_bytes_billed_gib=10 / 1024, dataset_layers={"CuRaTeD": "staging"}),  # BigQuery's 10 MiB minimum
)
FEEDBACK = FeedbackInput(
    feedback_id="fb_'example", kind="data_gap", urgency="normal",
    summary="Need cache_hit_count for the activity report.",
    missing_entity="cache_hit_count", related_tables=(TARGET.fq_name,), related_job_id="job_'example",
)
ROW = {
    "timestamp": NOW, "feedback_id": FEEDBACK.feedback_id, "kind": FEEDBACK.kind,
    "urgency": FEEDBACK.urgency, "summary": FEEDBACK.summary, "missing_entity": FEEDBACK.missing_entity,
    "related_job_id": FEEDBACK.related_job_id, "related_tables": [TARGET.fq_name],
    "client": FEEDBACK.client, "actor_id": None, "actor_groups": None, "stuck_metric": None,
}
COLUMN = {
    "table_catalog": TARGET.project, "table_schema": TARGET.dataset, "table_name": TARGET.table,
    "column_name": "cache_hit_count", "data_type": "INT64",
}
RECURRING_VIEW = "billing-project.mcp_telemetry.v_recurring_queries"
JOBS_VIEW = "billing-project.region-eu.INFORMATION_SCHEMA.JOBS_BY_PROJECT"
MISSING_JOB_SQL_ROLE = "Missing roles/bigquery.resourceViewer to read SQL text from INFORMATION_SCHEMA.JOBS_BY_PROJECT."


def _candidate(fingerprint, *, client="shared", runs_28d=12, **metrics):
    unset = dict.fromkeys(
        ("actors_28d", "active_days_28d", "est_usd_28d", "p95_ms", "cache_hit_rate", "truncation_rate", "empty_rate"),
    )
    return {
        "client": client, "sql_fingerprint": fingerprint, "runs_28d": runs_28d, "first_seen": NOW, "last_seen": NOW,
        "sample_job_id": f"job_{fingerprint}", "referenced_tables": [TARGET.fq_name], **unset, **metrics,
    }


# A v_recurring_queries page in rank order: actors x active days, then cost, runs, client, fingerprint.
CANDIDATES = [
    _candidate("every_signal", actors_28d=3, active_days_28d=5, est_usd_28d=5.0, p95_ms=5001, cache_hit_rate=0.49,
               truncation_rate=0.11, empty_rate=0.31),
    _candidate("at_thresholds", actors_28d=5, active_days_28d=3, est_usd_28d=4.99, p95_ms=5000, cache_hit_rate=0.0,
               truncation_rate=0.1, empty_rate=0.3),
    _candidate("slow_unknown_cache", actors_28d=2, active_days_28d=7, p95_ms=9000),
    _candidate("four_days", actors_28d=3, active_days_28d=4, p95_ms=9000, cache_hit_rate=0.5),
    _candidate("more_runs", client="zeta", actors_28d=1, active_days_28d=9, runs_28d=13),
    _candidate("tie_a", client="acme", actors_28d=1, active_days_28d=9),
    _candidate("tie_b", client="acme", actors_28d=1, active_days_28d=9),
    _candidate("tie_shared", actors_28d=1, active_days_28d=9),
    _candidate("shared_connector_only", active_days_28d=28, est_usd_28d=50.0, runs_28d=400),
]
CANDIDATE_SIGNALS = {
    "every_signal": ["high_adoption", "high_cost", "slow_uncached", "high_truncation", "high_empty_rate"],
    "slow_unknown_cache": ["slow_uncached"],
    "shared_connector_only": ["high_cost"],
}


class FakeBigQuery:
    def __init__(self, *results, tables=None):
        self.results = iter(results)
        self.calls = []
        self.result_timeouts = []
        self.tables = tables or {}  # fully qualified name -> bigquery.Table (or an exception to raise)
        self.get_table_calls = []

    def get_table(self, table, *, retry=None, timeout=None):
        self.get_table_calls.append((str(table), timeout))
        found = self.tables.get(str(table))
        if found is None:
            raise NotFound(f"Not found: Table {table}")
        if isinstance(found, Exception):
            raise found
        return found

    def query(self, sql, *, job_config=None, timeout=None):
        self.calls.append((sql, job_config, timeout))
        rows = next(self.results)

        def result(*, timeout=None):
            self.result_timeouts.append(timeout)
            if isinstance(rows, Exception):
                raise rows
            return iter(rows)

        return SimpleNamespace(result=result)


def physical_table(fq_name, table_type="TABLE", tags=None, **columns):
    """A `tables.get` result: `columns` maps name to type; `tags` maps a name to its policy tag names."""
    project, dataset, table = fq_name.split(".")
    fields = []
    for name, field_type in columns.items():
        field = {"name": name, "type": field_type, "mode": "NULLABLE"}
        if tags and name in tags:
            field["policyTags"] = {"names": list(tags[name])}
        fields.append(field)
    return bigquery.Table.from_api_repr({
        "tableReference": {"projectId": project, "datasetId": dataset, "tableId": table},
        "type": table_type, "etag": "etag-1", "lastModifiedTime": "1766361600000", "schema": {"fields": fields},
    })


def _parameters(call, cap=10 * 2**20):
    sql, config, timeout = call
    assert isinstance(config, bigquery.QueryJobConfig)
    assert config.maximum_bytes_billed == cap
    assert int(config.job_timeout_ms) == 30_000
    assert timeout == 30
    params = {p.name: p for p in config.query_parameters}
    assert params
    assert all(f"@{name}" in sql for name in params)
    return sql, params


def _bigquery_select(sql, table):
    """Parse `sql` as a single BigQuery SELECT that reads only `table`."""
    (tree,) = sqlglot.parse(sql, read="bigquery")
    assert isinstance(tree, exp.Select)
    assert [".".join(part.name for part in ref.parts) for ref in tree.find_all(exp.Table)] == [table]
    return tree


def _execute_select(sql, params, table, rows):
    """Run a captured BigQuery SELECT in memory, binding its scalar parameters."""
    tree = _bigquery_select(sql, table).transform(
        lambda node: exp.convert(params[node.name].value) if isinstance(node, exp.Parameter) else node,
    )
    for ref in list(tree.find_all(exp.Table)):
        ref.replace(exp.to_table("source"))
    result = execute(tree, tables={"source": list(rows)})
    return [dict(zip(result.columns, values)) for values in result.rows]


def test_feedback_inbox_and_lookup_bind_values_and_bound_time():
    from refdesk.evidence import fetch_feedback_by_id, fetch_latest_feedback, list_feedback_inbox

    bq = FakeBigQuery([ROW], [ROW], [ROW], [])
    assert list_feedback_inbox(bq, CONFIG, days=8, limit=3) == [ROW]
    assert fetch_latest_feedback(bq, CONFIG, days=7) == (FEEDBACK, NOW)
    assert fetch_feedback_by_id(bq, CONFIG, FEEDBACK.feedback_id) == (FEEDBACK, NOW)
    assert fetch_latest_feedback(bq, CONFIG) is None

    for call in bq.calls:
        sql, params = _parameters(call)
        assert "`billing-project.mcp_feedback.v_feedback`" in sql
        assert "timestamp >=" in sql
        assert "ORDER BY timestamp DESC" in sql
        assert FEEDBACK.feedback_id not in sql
    assert {name: p.value for name, p in _parameters(bq.calls[0])[1].items()} == {"days": 8, "limit": 3}
    assert _parameters(bq.calls[1])[1]["days"].value == 7
    assert _parameters(bq.calls[2])[1]["feedback_id"].value == FEEDBACK.feedback_id
    assert bq.result_timeouts == [30] * 4


@pytest.mark.parametrize("lookup", ["list_feedback_inbox", "fetch_feedback_by_id", "fetch_latest_feedback"])
def test_missing_feedback_view_explains_terraform_stage(lookup):
    from refdesk import evidence

    args = (FEEDBACK.feedback_id,) if lookup == "fetch_feedback_by_id" else ()
    with pytest.raises(RuntimeError, match=r"mcp_feedback\.v_feedback.*Terraform Stage 3.*create_ri_views = true"):
        getattr(evidence, lookup)(FakeBigQuery(NotFound("missing view")), CONFIG, *args)


def test_telemetry_filters_and_aggregates_shared_actor_evidence():
    from refdesk.evidence import fetch_telemetry_evidence

    bq = FakeBigQuery([
        {"actor_id": "", "client": "shared", "event": "query_rejected", "error_class": "missing_column",
         "sql_fingerprint": "fingerprint", "policy_rule": "rule", "refused_sql": "SELECT cache_hit_count"},
        {"actor_id": None, "client": "shared", "event": "query", "job_id": FEEDBACK.related_job_id,
         "sql_fingerprint": "fingerprint"},
        {"actor_id": "shared", "client": "another", "event": "query_error", "error_class": "syntax_error"},
        {"actor_id": "shared", "client": "another", "event": "metric_lookup", "found": True},  # healthy: not demand
        {"actor_id": None, "client": None, "event": "table_inspect", "found": True},
    ])
    result = fetch_telemetry_evidence(bq, CONFIG, FEEDBACK, NOW, window_days=9)
    assert result == TelemetryEvidence(
        unique_actors=2, related_events_30d=3, failed_query_count=2,
        error_classes=("missing_column", "syntax_error"), sql_fingerprints=("fingerprint",),
        related_job_ids=(FEEDBACK.related_job_id,), policy_rules_hit=("rule",),
        failed_sql_sample="SELECT cache_hit_count", actor_provenance="shared_connector",
    )
    sql, params = _parameters(bq.calls[0])
    assert "timestamp >=" in sql and "TIMESTAMP_SUB(@fb_time, INTERVAL @window_days DAY)" in sql
    assert "AND timestamp <= TIMESTAMP_ADD(@fb_time, INTERVAL 2 HOUR)" in sql
    assert "AND event NOT IN ('request', 'request_received')" in sql
    # Shared-connector feedback with specific anchors must NOT sweep unrelated chats via `client = @client`.
    assert "client = @client" not in sql
    assert "actor_id = @actor_id" not in sql
    assert "job_id = @related_job_id" in sql
    assert "UNNEST(referenced_tables)" in sql and "UNNEST(@related_tables)" in sql
    assert "LOWER(table_name) IN UNNEST(@related_tables)" in sql
    assert all(f"LOWER({field}) LIKE pat" in sql for field in ("metric_query", "table_name", "denied_resource"))
    assert params["window_days"].value == 9
    assert params["fb_time"].value == NOW
    assert params["related_job_id"].value == FEEDBACK.related_job_id
    assert TARGET.fq_name in params["related_tables"].values
    assert TARGET.short_name in params["related_tables"].values
    assert params["patterns"].values == [r"%cache\_hit\_count%"]
    assert FEEDBACK.related_job_id not in sql
    assert bq.result_timeouts == [30]

    # Dotted `dataset.table.column` missing_entity yields only the leaf column token, not dataset/table prefixes.
    from refdesk.triage import extract_search_tokens

    dotted = FeedbackInput(
        feedback_id="fb_dotted", kind="data_gap", urgency="normal", summary="Need cache hits",
        missing_entity=f"{TARGET.short_name}.cache_hit_count",
        related_tables=(TARGET.short_name,),
    )
    assert extract_search_tokens(dotted) == ["cache_hit_count"]

    # When feedback has NO specific anchors, fall back to the shared-client +/-2h window.
    unanchored = FeedbackInput(feedback_id="fb_unanchored", kind="frustration", urgency="low", summary="help", client="shared")
    bq_fallback = FakeBigQuery([])
    fetch_telemetry_evidence(bq_fallback, CONFIG, unanchored, NOW)
    fb_sql, fb_params = _parameters(bq_fallback.calls[0])
    assert "client = @client" in fb_sql and fb_params["client"].value == "shared"
    assert "TIMESTAMP_SUB(@fb_time, INTERVAL 2 HOUR) AND TIMESTAMP_ADD(@fb_time, INTERVAL 2 HOUR)" in fb_sql

    # When an individual actor_id is present, include actor_id +/-2h scoping.
    named = FeedbackInput(
        feedback_id="fb_named", kind="data_gap", urgency="normal", summary="Need cache_hit_count",
        client="shared", actor_id="user_hash_1", related_tables=(TARGET.short_name,),
    )
    bq_actor = FakeBigQuery([])
    fetch_telemetry_evidence(bq_actor, CONFIG, named, NOW)
    actor_sql, actor_params = _parameters(bq_actor.calls[0])
    assert "actor_id = @actor_id" in actor_sql and actor_params["actor_id"].value == "user_hash_1"
    assert "client = @client" not in actor_sql


@pytest.fixture
def acme():
    config = load_gateway_config(ACME_CONFIG)
    return replace(config, default_groups=("group:default/analytics",))


@pytest.mark.parametrize("qualifier,related_tables", [
    ("curated_mart", ("curated_mart.orders_daily",)),
    ("curated_mart", ()),
    ("acme-analytics.curated_mart", ()),
])
def test_telemetry_correlates_same_actor_denials_to_feedback_target(acme, caplog, qualifier, related_tables):
    from refdesk.evidence import fetch_telemetry_evidence
    from refdesk.server import GatewayRuntime, ToolError, current_actor_id

    customer_events = acme.find_table("staging.customer_events")
    customer_events_with_email = replace(customer_events, columns=tuple(
        replace(column, name="email_address") if column.name == "customer_email" else column
        for column in customer_events.columns
    ))
    config = replace(acme, tables=tuple(
        customer_events_with_email if table == customer_events else table for table in acme.tables
    ))
    actor = "analyst_hash"
    token = current_actor_id.set(actor)
    try:
        runtime = GatewayRuntime(config, bq_client=object())
        for query in ("SELECT email_address FROM staging.customer_events",
                      "SELECT utm_campaign FROM curated_mart.orders_daily"):
            with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError):
                runtime.run_query(query)
    finally:
        current_actor_id.reset(token)

    denials = [json.loads(record.getMessage()) for record in caplog.records if record.name == "refdesk"]
    assert [(row["event"], row["actor_id"], row["policy_rule"], row["denied_resource"]) for row in denials] == [
        ("policy_denied", actor, "global.personal_data_restricted", "dataset:staging/customer_events.email_address"),
        ("policy_denied", actor, "contract.uncontracted_column", "curated_mart.orders_daily.utm_campaign"),
    ]
    feedback = replace(FEEDBACK, actor_id=actor, related_job_id="", related_tables=related_tables,
                       missing_entity=f"{qualifier}.orders_daily.utm_campaign")
    bq = FakeBigQuery(denials)
    evidence = fetch_telemetry_evidence(bq, config, feedback, NOW)
    assert evidence.policy_rules_hit == ("contract.uncontracted_column",)
    assert evidence.related_events_30d == evidence.unique_actors == 1
    sql, params = _parameters(bq.calls[0], cap=2**30)
    assert "actor_id = @actor_id" in sql and params["actor_id"].value == actor
    assert "curated_mart.orders_daily" in params["related_tables"].values
    ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=evidence, warehouse_matches=[])
    assert ticket.root_cause == "missing_source_data"


@pytest.mark.parametrize("entity,tables,metric,job,resource,keep", [
    ("curated_mart.orders_daily.utm_campaign", ("curated_mart.orders_daily",), "", "",
     "dataset:commerce/orders_daily.secret_col", False),
    ("curated_mart.orders_daily.utm_campaign", (), "", "",
     "dataset:staging/customer_events.utm_campaign", False),
    ("other_mart.orders_daily.utm_campaign", (), "", "",
     "curated_mart.orders_daily.utm_campaign", False),
    ("staging.customer_events.email_address", (), "", "", "dataset:staging/customer_events", True),
    ("staging.customer_events.email_address", (), "", "", "dataset:staging/customer_events.*", True),
    ("email_address", ("staging.customer_events",), "", "", "dataset:staging/customer_events.email_address", True),
    ("customer_events", (), "", "", "dataset:staging/customer_events", True),
    ("customer_events", (), "", "", "dataset:staging/customer_events.*", True),
    ("staging.customer_events", (), "", "", "dataset:staging/customer_events.email_address", True),
    ("staging.customer_events.email_address", (), "", "", "acme-analytics.staging.customer_events.email_address", True),
    ("staging.customer_events.email_address", (), "", "", "archive.staging.customer_events.email_address", False),
    ("archive.staging.customer_events.email_address", (), "", "", "staging.customer_events.email_address", False),
    ("staging.customer_events.email_address", (), "", "", "staging.customer_events.customer_id", False),
    ("staging.customer_events.email_address", (), "", "", "staging.customer_events.*", True),
    ("staging.customer_events.email_address", (), "", "", "staging.customer_events", True),
    ("staging.customer_events.email_address", (), "", "", "acme-analytics.staging.customer_events", True),
    ("staging.customer_events.email_address", (), "", "",
     "archive.staging.customer_events, acme-analytics.staging.customer_events", True),
    ("staging.customer_events.email_address", (), "", "", "archive.staging.customer_events", False),
    ("customer_events", (), "", "", "acme-analytics.staging.customer_events, archive.old.orders", True),
    ("utm_campaign", ("uncontracted_table",), "", "", "curated_mart.uncontracted_table", True),
    ("utm_campaign", ("curated_mart.orders_daily",), "", "related-job", "dataset:staging/customer_events.email_address", True),
    ("", (), "Net Revenue", "", "Please show NET_REVENUE", True),
    ("utm_campaign", ("curated_mart.orders_daily",), "", "", "Net Revenue", False),
])
def test_telemetry_denied_resource_matches_feedback_anchors(acme, entity, tables, metric, job, resource, keep):
    from refdesk.evidence import fetch_telemetry_evidence

    feedback = replace(FEEDBACK, summary="Help", actor_id="analyst_hash", missing_entity=entity,
                       related_tables=tables, stuck_metric=metric, related_job_id=job)
    denial = {"event": "policy_denied", "actor_id": feedback.actor_id, "job_id": job or None}
    bq = FakeBigQuery([
        dict(denial, denied_resource=resource, policy_rule="resource_policy"),
        dict(denial, job_id="other-job", denied_resource="dataset:archive/obsolete_table", policy_rule="unrelated_policy"),
        {"event": "query", "actor_id": feedback.actor_id, "denied_resource": ""},  # answered: never demand
    ])
    evidence = fetch_telemetry_evidence(bq, acme, feedback, NOW)
    assert evidence.policy_rules_hit == (("resource_policy",) if keep else ())
    assert evidence.related_events_30d == (1 if keep else 0)
    ticket = synthesize_ticket(config=acme, feedback=feedback, telemetry=evidence, warehouse_matches=[])
    assert (ticket.root_cause == "policy_restricted") is keep


@pytest.mark.parametrize("entity,tables,query,resource,rule", [
    ("", ("acme-analytics.curated_mart.new_table",), "SELECT * FROM curated_mart.new_table",
     "curated_mart.new_table", "policy.default_deny"),
    ("acme-analytics.curated_mart.new_table", (), "SELECT * FROM curated_mart.new_table",
     "curated_mart.new_table", "policy.default_deny"),
])
def test_telemetry_correlates_undeclared_qualified_tables(acme, caplog, entity, tables, query, resource, rule):
    from refdesk.evidence import fetch_telemetry_evidence
    from refdesk.server import GatewayRuntime, ToolError

    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError):
        GatewayRuntime(acme, bq_client=object()).run_query(query)
    (denial,) = [json.loads(record.getMessage()) for record in caplog.records if record.name == "refdesk"]
    assert denial["denied_resource"] == resource
    assert (denial.get("policy_rule") or "") == rule
    feedback = replace(FEEDBACK, missing_entity=entity, related_tables=tables, related_job_id="")
    bq = FakeBigQuery([denial])
    evidence = fetch_telemetry_evidence(bq, acme, feedback, NOW)
    assert evidence.related_events_30d == 1
    assert evidence.policy_rules_hit == ((rule,) if rule else ())
    sql, params = _parameters(bq.calls[0], cap=2**30)
    assert "TRIM(denied) IN UNNEST(@related_tables)" in sql
    assert resource in params["related_tables"].values


def test_telemetry_correlates_qualified_feedback_to_outside_allowlist_list(acme):
    from refdesk.evidence import fetch_telemetry_evidence
    from refdesk.query_guard import DryRunFacts, QueryRejected, analyze_sql_ast, check_dry_run

    facts = DryRunFacts(
        statement_type="SELECT", referenced_tables=[("archive", "old", "orders"), ("other-proj", "raw", "events")],
        referenced_routines=[], bytes_processed=0,
    )
    # The query typed both tables, so the refusal may name them.
    typed = analyze_sql_ast("SELECT o.a FROM `archive.old.orders` AS o CROSS JOIN `other-proj.raw.events` AS e",
                            acme.data_project, acme.default_dataset)
    with pytest.raises(QueryRejected) as rejected:
        check_dry_run(facts, acme, ast_facts=typed)
    denial = rejected.value
    assert denial.denied_resource == "archive.old.orders, other-proj.raw.events"
    row = {"event": "query_rejected", "error_class": denial.error_class, "denied_resource": denial.denied_resource}
    feedback = replace(FEEDBACK, missing_entity="other-proj.raw.events", related_tables=(), related_job_id="")
    evidence = fetch_telemetry_evidence(FakeBigQuery([row]), acme, feedback, NOW)
    assert evidence.error_classes == ("outside_dataset",)
    unrelated = replace(feedback, missing_entity="elsewhere.raw.events")
    assert not fetch_telemetry_evidence(FakeBigQuery([row]), acme, unrelated, NOW).error_classes


def test_outside_allowlist_refusal_without_ast_facts_names_no_table(acme):
    from refdesk.query_guard import DryRunFacts, QueryRejected, check_dry_run

    facts = DryRunFacts(
        statement_type="SELECT", referenced_tables=[("archive", "old", "orders"), ("other-proj", "raw", "events")],
        referenced_routines=[], bytes_processed=0,
    )
    with pytest.raises(QueryRejected) as rejected:
        check_dry_run(facts, acme)
    denial = rejected.value
    assert (denial.error_class, denial.denied_resource) == ("outside_dataset", "upstream_outside_allowed_datasets")
    for name in ("archive", "orders", "other-proj", "events"):
        assert name not in str(denial)


@pytest.mark.parametrize("entity,tables,summary", [
    ("curated.orders_daily", (), "Please grant access"),
    ("", ("acme-dwh.curated.orders_daily",), "Please grant access to orders_daily"),
])
def test_telemetry_correlates_standalone_column_denial_to_whole_table(caplog, entity, tables, summary):
    from refdesk.evidence import fetch_telemetry_evidence
    from refdesk.server import GatewayRuntime, ToolError

    config = load_gateway_config(ROOT / "examples/standalone/gateway.yaml")
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError):
        GatewayRuntime(config, bq_client=object()).run_query("SELECT buyer_email_hash FROM curated.orders_daily")
    (denial,) = [json.loads(record.getMessage()) for record in caplog.records if record.name == "refdesk"]
    assert denial["denied_resource"] == "curated.orders_daily.buyer_email_hash"
    feedback = replace(FEEDBACK, summary=summary, missing_entity=entity, related_tables=tables, related_job_id="")
    evidence = fetch_telemetry_evidence(FakeBigQuery([denial]), config, feedback, NOW)
    assert evidence.policy_rules_hit == ("yaml.block_personal_data",)
    other_column = replace(feedback, missing_entity="curated.orders_daily.net_revenue_eur")
    assert not fetch_telemetry_evidence(FakeBigQuery([denial]), config, other_column, NOW).policy_rules_hit


@pytest.mark.parametrize("tool,query,topic,rule", [
    ("get_metric", "net revenue excl. VAT", "Net Revenue", "policy.metric_source_denied"),
    ("get_concept", "show revenue, discounts excl. VAT", "Revenue Discounts", "policy.concept_source_denied"),
])
def test_telemetry_correlates_punctuated_semantic_denials(acme, caplog, tool, query, topic, rule):
    from refdesk.evidence import fetch_telemetry_evidence
    from refdesk.server import GatewayRuntime, ToolError

    config = replace(acme, default_groups=("group:default/guest",), concepts=(
        ConceptSpec("concept:commerce/net_revenue", "Show Revenue, Discounts Excl. VAT", "Revenue breakdown"),
    ))
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError):
        getattr(GatewayRuntime(config, bq_client=object()), tool)(query)
    (denial,) = [json.loads(record.getMessage()) for record in caplog.records if record.name == "refdesk"]
    assert (denial["denied_resource"], denial["policy_rule"]) == (query, rule)
    feedback = replace(FEEDBACK, missing_entity="", stuck_metric=topic, related_tables=(), related_job_id="")
    evidence = fetch_telemetry_evidence(FakeBigQuery([denial]), config, feedback, NOW)
    assert evidence.policy_rules_hit == (rule,)
    unrelated = replace(feedback, missing_entity="curated_mart.orders_daily.utm_campaign", stuck_metric="")
    assert not fetch_telemetry_evidence(FakeBigQuery([denial]), config, unrelated, NOW).policy_rules_hit


@pytest.mark.parametrize("actor", ["analyst_hash", ""])
def test_telemetry_unanchored_denials_still_use_actor_or_client_window(acme, actor):
    from refdesk.evidence import fetch_telemetry_evidence

    feedback = FeedbackInput("fb_unanchored", "frustration", "low", "help", client="connector", actor_id=actor)
    bq = FakeBigQuery([{"event": "policy_denied", "denied_resource": "dataset:staging/customer_events.email_address",
                       "actor_id": actor, "client": feedback.client, "policy_rule": "resource_policy"}])
    evidence = fetch_telemetry_evidence(bq, acme, feedback, NOW)
    assert evidence.related_events_30d == 1 and evidence.policy_rules_hit == ("resource_policy",)
    sql = bq.calls[0][0]
    projected = sqlglot.parse_one(sql, read="bigquery").named_selects
    assert "denied_resource" in projected
    scope = "actor_id = @actor_id" if actor else "client = @client"
    assert scope in sql
    assert "TIMESTAMP_SUB(@fb_time, INTERVAL 2 HOUR) AND TIMESTAMP_ADD(@fb_time, INTERVAL 2 HOUR)" in sql


DISCOUNT_FEEDBACK = FeedbackInput(
    feedback_id="fb_cac4e9037251d8b6", kind="data_gap", urgency="low", summary="Need orders by discount code.",
    missing_entity="discount_code", related_tables=("curated_mart.orders_daily",),
)


def test_policy_denied_refusals_count_as_failed_queries(acme):
    from refdesk.evidence import fetch_telemetry_evidence

    # What run_query logs for an uncontracted column: `policy_denied`, not `query_rejected`.
    denials = [{
        "event": "policy_denied", "actor_id": f"analyst_{i}", "client": "claude_ai", "error_class": "uncontracted_column",
        "policy_rule": "contract.uncontracted_column", "denied_resource": "curated_mart.orders_daily.discount_code",
        "sql_fingerprint": f"fp{i}",
    } for i in range(5)]
    evidence = fetch_telemetry_evidence(FakeBigQuery(denials), acme, DISCOUNT_FEEDBACK, NOW)
    assert evidence.failed_query_count == 5
    assert (evidence.unique_actors, evidence.related_events_30d) == (5, 5)
    assert evidence.error_classes == ("uncontracted_column",)


def _denials(tool: str | None, *, fingerprint: bool) -> list[dict]:
    return [{
        "event": "policy_denied", "actor_id": f"analyst_{i}", "client": "claude_ai",
        "policy_rule": "global.personal_data_restricted", "denied_resource": "curated_mart.orders_daily.discount_code",
        **({"tool": tool} if tool else {}), **({"sql_fingerprint": f"fp{i}"} if fingerprint else {}),
    } for i in range(3)]


@pytest.mark.parametrize("tool", ["describe_table", "get_metric", "get_concept"])
def test_a_denied_metadata_lookup_is_friction_but_not_a_failed_query(acme, tool):
    from refdesk.evidence import fetch_telemetry_evidence

    bq = FakeBigQuery(_denials(tool, fingerprint=False))
    evidence = fetch_telemetry_evidence(bq, acme, DISCOUNT_FEEDBACK, NOW)
    assert "tool" in sqlglot.parse_one(bq.calls[0][0], read="bigquery").named_selects  # v_events.tool
    assert (evidence.unique_actors, evidence.related_events_30d, evidence.failed_query_count) == (3, 3, 0)
    assert evidence.policy_rules_hit == ("global.personal_data_restricted",)


@pytest.mark.parametrize(("tool", "fingerprint"), [
    ("run_query", True), ("run_query", False), ("run_metric", False),
    (None, True),  # a run_query denial logged before 0.3.1 names no tool; only query tools log a fingerprint
])
def test_a_denied_query_is_friction_and_a_failed_query(acme, tool, fingerprint):
    from refdesk.evidence import fetch_telemetry_evidence

    evidence = fetch_telemetry_evidence(FakeBigQuery(_denials(tool, fingerprint=fingerprint)), acme, DISCOUNT_FEEDBACK, NOW)
    assert (evidence.unique_actors, evidence.related_events_30d, evidence.failed_query_count) == (3, 3, 3)


def test_healthy_traffic_on_the_related_table_is_not_demand(acme):
    from refdesk.evidence import fetch_telemetry_evidence

    bq = FakeBigQuery([])
    fetch_telemetry_evidence(bq, acme, DISCOUNT_FEEDBACK, NOW)
    assert "found" in sqlglot.parse_one(bq.calls[0][0], read="bigquery").named_selects  # lookups carry their outcome

    healthy = [{
        "event": "query", "actor_id": f"reader_{i}", "client": "claude_ai", "job_id": f"job_{i}",
        "referenced_tables": ["acme-analytics.curated_mart.orders_daily"], "sql_fingerprint": f"fp{i}",
    } for i in range(20)]
    lookups = [
        {"event": "table_inspect", "actor_id": "reader_0", "table_name": "curated_mart.orders_daily", "found": True},
        {"event": "metric_lookup", "actor_id": "reader_1", "metric_query": "discount_code", "found": True},
    ]
    evidence = fetch_telemetry_evidence(FakeBigQuery(healthy + lookups), acme, DISCOUNT_FEEDBACK, NOW)
    assert evidence == TelemetryEvidence(unique_actors=0, related_events_30d=0, failed_query_count=0)
    ticket = synthesize_ticket(config=acme, feedback=DISCOUNT_FEEDBACK, telemetry=evidence, warehouse_matches=[])
    assert ticket.priority == "P3"  # 20 readers of orders_daily made it P1 before
    # No friction event, but the report itself has one affected actor: the reporter.
    assert (ticket.demand_evidence["unique_actors"], ticket.demand_evidence["related_events_30d"]) == (1, 0)

    # A lookup that found nothing is friction; the job the feedback names counts even when it succeeded.
    misses = [
        {"event": "metric_lookup", "actor_id": "asker_1", "metric_query": "discount_code", "found": False},
        {"event": "query", "actor_id": "asker_2", "job_id": "job_named", "sql_fingerprint": "named"},
    ]
    named = replace(DISCOUNT_FEEDBACK, related_job_id="job_named")
    evidence = fetch_telemetry_evidence(FakeBigQuery(healthy + misses), acme, named, NOW)
    assert (evidence.unique_actors, evidence.related_events_30d, evidence.failed_query_count) == (2, 2, 0)
    assert evidence.related_job_ids == ("job_named",)


def test_job_metadata_is_bounded_and_permission_is_best_effort():
    from refdesk.evidence import fetch_job_metadata

    ids = [FEEDBACK.related_job_id]
    metadata = {"job_id": ids[0], "error_reason": "invalidQuery"}
    bq = FakeBigQuery([metadata], Forbidden("project metadata denied"))
    assert fetch_job_metadata(bq, CONFIG, [], window_days=2) == []
    assert bq.calls == []
    assert fetch_job_metadata(bq, CONFIG, ids, window_days=2) == [metadata]
    assert fetch_job_metadata(bq, CONFIG, ids) == []
    for call in bq.calls:
        sql, params = _parameters(call)
        assert "`billing-project.region-eu.INFORMATION_SCHEMA.JOBS_BY_PROJECT`" in sql
        assert "creation_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY)" in sql
        assert "job_id IN UNNEST(@job_ids)" in sql
        assert ids[0] not in sql
        assert params["job_ids"].values == ids
    assert _parameters(bq.calls[0])[1]["days"].value == 2
    assert bq.result_timeouts == [30, 30]


def test_query_rows_passes_the_configured_triage_cap_unchanged():
    from refdesk.evidence import query_rows

    # A config built in code below 10 MiB is still passed through, so BigQuery refuses the job instead of
    # the gateway silently raising the ceiling (config files cannot load such a value).
    for gib, cap in ((0.001, int(0.001 * 2**30)), (10 / 1024, 10 * 2**20), (0.25, 2**28), (1.5, 3 * 2**29)):
        bq = FakeBigQuery([])
        query_rows(bq, replace(CONFIG, triage=TriageConfig(max_bytes_billed_gib=gib)), "SELECT 1", [])
        assert bq.calls[0][1].maximum_bytes_billed == cap


@pytest.mark.parametrize("count", [50, 51])
def test_column_probe_parameterizes_escaped_like_and_reports_truncation(count):
    bq = FakeBigQuery([COLUMN] * count)
    config = replace(CONFIG, triage=TriageConfig(max_bytes_billed_gib=0.25))
    matches, truncated, note = probe_bigquery_columns_live(bq, config, ["cache_hit_count", r"part%\_suffix"])
    sql, params = _parameters(bq.calls[0], cap=2**28)
    assert "`data-project.region-eu.INFORMATION_SCHEMA.COLUMNS`" in sql
    assert "LIMIT 51" in sql
    assert "UNNEST(@patterns)" in sql and "LOWER(column_name) LIKE pat" in sql
    assert isinstance(params["patterns"], bigquery.ArrayQueryParameter)
    assert params["patterns"].values == [r"%cache\_hit\_count%", r"%part\%\\\_suffix%"]
    assert "cache_hit_count" not in sql
    assert len(matches) == 50
    assert truncated is (count > 50)
    assert note == ""
    assert bq.result_timeouts == [30]


def _ticket(matches=(), *, config=CONFIG, feedback=FEEDBACK, **kwargs):
    ticket = synthesize_ticket(
        config=config, feedback=feedback, telemetry=TelemetryEvidence(),
        warehouse_matches=list(matches), **kwargs,
    )
    jsonschema.validate(ticket.to_dict(), json.loads((ROOT / "schemas/ticket.v1.schema.json").read_text()))
    return ticket


def test_existing_target_column_only_needs_contract_change_even_with_upstream_match():
    target_column = ColumnLocation(TARGET.project, TARGET.dataset, TARGET.table, "cache_hit_count", "INT64", "staging")
    upstream = replace(target_column, dataset="upstream", table="source", layer="curated")
    ticket = _ticket([upstream, target_column])
    assert ticket.root_cause == "unexposed_existing_column"
    assert [(change["file"], change["action"]) for change in ticket.proposed_changes] == [
        (TARGET.contract_file, f"Expose existing warehouse column cache_hit_count in ODCS contract {TARGET.contract_file}")
    ]
    assert TARGET.fq_name in ticket.acceptance_sql


def test_declared_but_policy_denied_target_column_is_restricted():
    config = replace(CONFIG, policies=(PolicyRule(
        "blocked_column", "forbid", "column", column_names=("request_count",),
    ),))
    ticket = _ticket(
        [ColumnLocation(TARGET.project, TARGET.dataset, TARGET.table, "request_count", "INT64", "curated")],
        config=config, feedback=replace(FEEDBACK, missing_entity="request_count"),
    )
    assert ticket.root_cause == "policy_restricted"
    assert "blocked_column" in ticket.title


@pytest.mark.parametrize(("executed", "truncated", "notice"), [(False, False, "skipped"), (True, True, "truncated")])
def test_incomplete_probe_cannot_claim_absence(executed, truncated, notice):
    ticket = _ticket(probe_executed=executed, probe_truncated=truncated, actor_provenance="shared_connector")
    assert ticket.root_cause == "unknown"
    assert ticket.warehouse_reality["probe_skipped"] is (not executed)
    assert ticket.warehouse_reality["probe_truncated"] is truncated
    assert ticket.demand_evidence["actor_provenance"] == "shared_connector"
    text = ticket.to_markdown()
    assert notice in text
    assert "verified absent" not in text
    assert "No matching columns or tables found" not in text


STAGING_AREA = ("data-project", "staging_area")
FALLBACK_CONFIG = replace(CONFIG, allowed_datasets=((TARGET.project, TARGET.dataset), STAGING_AREA))
REGION_VIEW = "data-project.region-eu.INFORMATION_SCHEMA.COLUMNS"
# BigQuery's own refusal text names the caller; the ticket may be published, so it must never carry it.
LEAKY_IDENTITY = "sentinel-caller-7731@example.com"


def _refused(what="Table data-project:region-eu.INFORMATION_SCHEMA.COLUMNS"):
    return Forbidden(
        f"Access Denied: {what}: User does not have permission to query {what}, or perhaps it does not exist. "
        f"User: {LEAKY_IDENTITY}",
        errors=[{"reason": "accessDenied", "message": f"denied for {LEAKY_IDENTITY}"}],
    )


class SubmitFailsBigQuery(FakeBigQuery):
    """A client whose `query()` itself raises, as a transport error at job submission does."""

    def __init__(self, error):
        super().__init__()
        self.error = error

    def query(self, sql, *, job_config=None, timeout=None):
        self.calls.append((sql, job_config, timeout))
        raise self.error


def _views(bq):
    return [re.search(r"FROM `([^`]+)`", sql).group(1) for sql, _, _ in bq.calls]


def _limits(bq):
    return [int(re.search(r"LIMIT (\d+)", sql).group(1)) for sql, _, _ in bq.calls]


def test_a_refused_region_probe_falls_back_to_each_allowed_dataset():
    upstream_row = dict(COLUMN, table_schema="staging_area", table_name="events")
    bq = FakeBigQuery(_refused(), [COLUMN], [upstream_row])
    matches, truncated, note = probe_bigquery_columns_live(bq, FALLBACK_CONFIG, ["cache_hit_count"])
    assert _views(bq) == [REGION_VIEW, "data-project.curated.INFORMATION_SCHEMA.COLUMNS",
                          "data-project.staging_area.INFORMATION_SCHEMA.COLUMNS"]
    assert _limits(bq) == [51, 51, 50]  # stops at 51 matches in total
    for call in bq.calls:  # each per-dataset read is parameterized and byte-capped like the region read
        sql, params = _parameters(call)
        assert params["patterns"].values == [r"%cache\_hit\_count%"] and "cache_hit_count" not in sql
    # Sorted by dataset, table, column whatever order the datasets answered in.
    assert [(m.dataset, m.table, m.column) for m in matches] == [
        ("curated", "activity", "cache_hit_count"), ("staging_area", "events", "cache_hit_count"),
    ]
    assert not truncated
    assert f"(`{REGION_VIEW}`) was refused (403)" in note
    assert "roles/bigquery.metadataViewer on `data-project`" in note
    assert "Only the allowed datasets were probed (`data-project.curated`, `data-project.staging_area`)" in note
    assert "were not checked" in note and LEAKY_IDENTITY not in note

    from refdesk.evidence import synthesize_with_metadata

    bq = FakeBigQuery(_refused(), [COLUMN], [upstream_row])
    ticket = synthesize_with_metadata(FALLBACK_CONFIG, FEEDBACK, TelemetryEvidence(), bq)
    jsonschema.validate(ticket.to_dict(), json.loads((ROOT / "schemas/ticket.v1.schema.json").read_text()))
    assert ticket.root_cause == "unexposed_existing_column"  # the fallback's match on the target still counts
    assert ticket.warehouse_reality["probe_note"] == note
    assert ticket.warehouse_reality["probe_skipped"] is False
    body = ticket.to_markdown()
    assert "roles/bigquery.metadataViewer" in body and "Only the allowed datasets were probed" in body
    assert "No matching columns found" not in body
    assert LEAKY_IDENTITY not in body and LEAKY_IDENTITY not in json.dumps(ticket.to_dict())


def test_a_fallback_that_finds_nothing_cannot_claim_the_column_is_missing():
    """Upstream datasets outside `allowed_datasets` were never checked, so zero matches is not absence."""
    from refdesk.evidence import synthesize_with_metadata

    ticket = synthesize_with_metadata(FALLBACK_CONFIG, FEEDBACK, TelemetryEvidence(), FakeBigQuery(_refused(), [], []))
    assert ticket.root_cause == "unknown"
    assert ticket.warehouse_reality["matches"] == []
    assert "Only the allowed datasets were probed" in ticket.warehouse_reality["probe_note"]
    assert ticket.acceptance_sql == ""
    body = ticket.to_markdown()
    assert "were not checked" in body and "No matching columns found" not in body
    assert "Only the allowed datasets were probed" in ticket.proposed_changes[0]["snippet"]


def test_refused_datasets_still_build_a_ticket_that_names_the_missing_role(monkeypatch, capsys, tmp_path):
    from refdesk.evidence import synthesize_with_metadata

    bq = FakeBigQuery(_refused(), _refused("Dataset data-project:curated"), NotFound("Not found: Dataset staging_area"))
    matches, truncated, note = probe_bigquery_columns_live(bq, FALLBACK_CONFIG, ["cache_hit_count"])
    assert (matches, truncated) == ([], False)
    assert len(bq.calls) == 3
    assert "Refused (403, needs roles/bigquery.metadataViewer on the dataset or project): `data-project.curated`." in note
    assert "Could not be read: `data-project.staging_area` (NotFound)." in note
    assert "No column metadata was read: grant roles/bigquery.metadataViewer on `data-project`" in note
    assert "Only the allowed datasets were probed" not in note and LEAKY_IDENTITY not in note

    ticket = synthesize_with_metadata(
        FALLBACK_CONFIG, FEEDBACK, TelemetryEvidence(),
        FakeBigQuery(_refused(), _refused("Dataset data-project:curated"), _refused("Dataset data-project:staging_area")),
    )
    jsonschema.validate(ticket.to_dict(), json.loads((ROOT / "schemas/ticket.v1.schema.json").read_text()))
    assert ticket.root_cause == "unknown" and ticket.title
    assert "`data-project.curated`, `data-project.staging_area`" in ticket.warehouse_reality["probe_note"]
    assert "roles/bigquery.metadataViewer" in ticket.to_markdown()


@pytest.mark.parametrize("at_submit", [False, True])
@pytest.mark.parametrize("error", [
    pytest.param(requests.exceptions.ConnectionError("connection reset"), id="requests"),
    pytest.param(TimeoutError("job.result timed out"), id="timeout"),
    pytest.param(ServiceUnavailable("backend"), id="503"),
    pytest.param(BadRequest("Query exceeded limit for bytes billed", errors=[{"reason": "bytesBilledLimitExceeded"}]),
                 id="byte-cap"),
    pytest.param(RefreshError("token expired"), id="auth"),
    pytest.param(Forbidden("Exceeded rate limits", errors=[{"reason": "quotaExceeded"}]), id="quota-403"),
])
def test_a_failed_metadata_probe_is_a_note_never_a_traceback(error, at_submit):
    from refdesk.evidence import synthesize_with_metadata

    bq = SubmitFailsBigQuery(error) if at_submit else FakeBigQuery(error)
    matches, truncated, note = probe_bigquery_columns_live(bq, FALLBACK_CONFIG, ["cache_hit_count"])
    assert (matches, truncated) == ([], False)
    assert len(bq.calls) == 1  # only an access-denied 403 falls back to the per-dataset views
    assert note.startswith(f"The warehouse metadata probe {'was refused' if isinstance(error, Forbidden) else 'failed'} "
                           f"({type(error).__name__}")
    assert note.endswith("no column metadata was read.")
    assert "roles/bigquery.metadataViewer" not in note  # not a permission problem
    assert str(error) not in note  # class and reason codes only, never the message
    for reason in ("bytesBilledLimitExceeded", "quotaExceeded"):
        assert (reason in note) is (reason in repr(getattr(error, "errors", "")))

    retry = SubmitFailsBigQuery(error) if at_submit else FakeBigQuery(error)
    ticket = synthesize_with_metadata(FALLBACK_CONFIG, FEEDBACK, TelemetryEvidence(), retry)
    assert ticket.root_cause == "unknown"
    assert ticket.warehouse_reality["probe_note"] == note
    assert note in ticket.to_markdown()


def test_the_fallback_stops_at_51_matches_and_counts_unprobed_datasets():
    config = replace(FALLBACK_CONFIG, allowed_datasets=(
        (TARGET.project, TARGET.dataset), STAGING_AREA, ("data-project", "third"),
    ))
    rows = [dict(COLUMN, table_name=f"t{i:02d}") for i in range(30)]
    bq = FakeBigQuery(_refused(), rows, rows[:21])
    matches, truncated, note = probe_bigquery_columns_live(bq, config, ["cache_hit_count"])
    assert _limits(bq) == [51, 51, 21]
    assert len(bq.calls) == 3  # the third dataset is never read once 51 matches are in
    assert (len(matches), truncated) == (50, True)
    assert "1 more allowed dataset(s) were not probed: the probe already holds more than 50 matches." in note

    ticket = synthesize_ticket(config=config, feedback=FEEDBACK, telemetry=TelemetryEvidence(), warehouse_matches=matches,
                               probe_truncated=truncated, probe_note=note)
    body = ticket.to_markdown()
    assert "were not probed: the probe already holds more than 50 matches." in body
    assert "truncated to 50 matches" in body


def test_the_fallback_probes_every_allowed_dataset_however_long_the_list():
    """A match in the eleventh allowed dataset counts: YAML order never decides what the ticket finds."""
    datasets = tuple(("data-project", f"area_{i:02d}") for i in range(11))
    config = replace(FALLBACK_CONFIG, allowed_datasets=datasets)
    found = dict(COLUMN, table_schema="area_10", table_name="events")
    bq = FakeBigQuery(_refused(), *([[]] * 10), [found])
    matches, truncated, note = probe_bigquery_columns_live(bq, config, ["cache_hit_count"])
    assert _views(bq)[1:] == [f"data-project.area_{i:02d}.INFORMATION_SCHEMA.COLUMNS" for i in range(11)]
    assert [(m.dataset, m.table) for m in matches] == [("area_10", "events")] and not truncated
    assert "were not probed" not in note and "`data-project.area_10`" in note


class AtSubmit:
    """A `PhasedBigQuery` result that `query()` itself raises, as BigQuery does when it refuses to create the job."""

    def __init__(self, error):
        self.error = error


class PhasedBigQuery(FakeBigQuery):
    def query(self, sql, *, job_config=None, timeout=None):
        upcoming = next(self.results)
        if isinstance(upcoming, AtSubmit):
            self.calls.append((sql, job_config, timeout))
            raise upcoming.error
        self.results = iter([upcoming, *self.results])
        return super().query(sql, job_config=job_config, timeout=timeout)


THREE_DATASETS = replace(FALLBACK_CONFIG, allowed_datasets=(
    (TARGET.project, TARGET.dataset), STAGING_AREA, ("data-project", "third"),
))


@pytest.mark.parametrize("at_submit", [False, True])
@pytest.mark.parametrize("error", [
    pytest.param(requests.exceptions.ConnectionError("connection reset"), id="requests"),
    pytest.param(TimeoutError("job.result timed out"), id="timeout"),
    pytest.param(RefreshError("token expired"), id="auth"),
])
def test_a_transport_failure_ends_the_fallback(error, at_submit):
    """A network or auth outage would hold every later dataset too: the fallback stops and counts what it skipped."""
    bq = PhasedBigQuery(_refused(), [COLUMN], AtSubmit(error) if at_submit else error, [COLUMN])
    matches, truncated, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert len(bq.calls) == 3  # region, curated, staging_area; never the third dataset
    assert [m.dataset for m in matches] == ["curated"] and not truncated
    assert f"Could not be read: `data-project.staging_area` ({type(error).__name__})." in note
    assert "1 more allowed dataset(s) were not probed after that transport or authentication failure." in note
    assert str(error) not in note


def test_an_api_error_on_one_dataset_does_not_end_the_fallback():
    bq = FakeBigQuery(_refused(), [COLUMN], ServiceUnavailable("backend"), [])
    _, _, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert len(bq.calls) == 4
    assert "Could not be read: `data-project.staging_area` (ServiceUnavailable)." in note
    assert "were not probed" not in note


def test_a_refused_job_submission_names_the_job_user_role_not_metadata_viewer():
    """A 403 when the job is created means the caller may not run jobs in the billing project: granting metadata
    access would not help, and every later dataset would be refused the same way."""
    refusal = _refused("Project billing-project")
    bq = PhasedBigQuery(AtSubmit(refusal), AtSubmit(refusal), AtSubmit(refusal), AtSubmit(refusal))
    matches, truncated, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert (matches, truncated, len(bq.calls)) == ([], False, 2)  # region and the first dataset only
    # Every refusal came at submission, before any metadata read: metadataViewer is never suggested.
    assert note == (
        f"The region-wide metadata probe (`{REGION_VIEW}`) was refused (403) when its query job was submitted: the "
        "caller may lack roles/bigquery.jobUser (bigquery.jobs.create) on `billing-project`. "
        "Refused at job submission (403, needs roles/bigquery.jobUser on `billing-project`): `data-project.curated`. "
        "2 more allowed dataset(s) were not probed after BigQuery refused to start a query job. "
        "No column metadata was read: check bigquery.jobs.create (roles/bigquery.jobUser) on `billing-project`."
    )

    # Metadata refused for the region, then the first dataset's job refused: both grants were observed missing.
    bq = PhasedBigQuery(_refused(), AtSubmit(refusal), [COLUMN], [COLUMN])
    matches, _, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert (matches, len(bq.calls)) == ([], 2)
    assert note.endswith(
        "No column metadata was read: check bigquery.jobs.create (roles/bigquery.jobUser) on `billing-project`, and "
        "roles/bigquery.metadataViewer on `data-project` or its datasets."
    )

    # Metadata refused for the region, then a dataset's job refused at submission: each named as observed.
    bq = PhasedBigQuery(_refused(), [COLUMN], AtSubmit(refusal), [COLUMN])
    matches, _, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert len(bq.calls) == 3 and [m.dataset for m in matches] == ["curated"]
    assert "the caller may lack roles/bigquery.metadataViewer on `data-project`." in note
    assert "Refused at job submission (403, needs roles/bigquery.jobUser on `billing-project`): `data-project.staging_area`." in note
    assert "1 more allowed dataset(s) were not probed after BigQuery refused to start a query job." in note

    # A quota 403 at submission is not a permission problem: no fallback, no role named.
    quota = Forbidden("Exceeded rate limits", errors=[{"reason": "quotaExceeded"}])
    bq = PhasedBigQuery(AtSubmit(quota))
    _, _, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert note == "The warehouse metadata probe was refused (Forbidden (quotaExceeded)): no column metadata was read."


@pytest.mark.parametrize(("limit", "tag"), [
    pytest.param(Forbidden("Exceeded rate limits", errors=[{"reason": "quotaExceeded"}]), "Forbidden (quotaExceeded)",
                 id="quota"),
    pytest.param(Forbidden(f"Billing has not been enabled for project billing-project. User: {LEAKY_IDENTITY}"),
                 "Forbidden", id="billing"),
])
def test_a_quota_or_billing_refusal_at_dataset_submission_ends_the_fallback(limit, tag):
    """A quota or billing limit refuses every later job in the billing project too, and no IAM grant lifts it."""
    bq = PhasedBigQuery(_refused(), [COLUMN], AtSubmit(limit), [COLUMN])
    matches, truncated, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert _views(bq) == [REGION_VIEW, "data-project.curated.INFORMATION_SCHEMA.COLUMNS",
                          "data-project.staging_area.INFORMATION_SCHEMA.COLUMNS"]  # never the third dataset
    assert [m.dataset for m in matches] == ["curated"] and not truncated
    assert note == (
        f"The region-wide metadata probe (`{REGION_VIEW}`) was refused (403): the caller may lack "
        "roles/bigquery.metadataViewer on `data-project`. Only the allowed datasets were probed "
        "(`data-project.curated`); columns in other datasets, such as upstream staging or raw sources, were not checked. "
        f"Refused at job submission by a quota or billing limit: `data-project.staging_area` ({tag}). "
        "1 more allowed dataset(s) were not probed after a quota or billing refusal at job submission."
    )

    # With nothing probed, the closing advice names only the grant whose refusal was observed: the region's metadata.
    bq = PhasedBigQuery(_refused(), AtSubmit(limit), [COLUMN], [COLUMN])
    _, _, note = probe_bigquery_columns_live(bq, THREE_DATASETS, ["cache_hit_count"])
    assert len(bq.calls) == 2
    assert note.endswith(
        f"Refused at job submission by a quota or billing limit: `data-project.curated` ({tag}). 2 more allowed "
        "dataset(s) were not probed after a quota or billing refusal at job submission. No column metadata was read: "
        "grant roles/bigquery.metadataViewer on `data-project` or its datasets."
    )
    assert "jobUser" not in note and LEAKY_IDENTITY not in note


@pytest.mark.parametrize(("reasons", "tag"), [
    (["accessDenied"], "Forbidden (accessDenied)"),
    (["user:sentinel@example.com"], "Forbidden"),                    # a hostile proxy echoing an identity
    (["user:sentinel@example.com", "quotaExceeded"], "Forbidden (quotaExceeded)"),
    (["a.b", "x y", "bad-dash", "1digit", "x" * 33, 7, None], "Forbidden"),
    (["rateLimitExceeded", "rateLimitExceeded"], "Forbidden (rateLimitExceeded)"),
])
def test_error_tags_keep_only_reason_codes(reasons, tag):
    from refdesk.triage import _error_tag

    error = Forbidden("User: sentinel@example.com", errors=[{"reason": r} for r in reasons])
    assert _error_tag(error) == tag
    bq = FakeBigQuery(error, [], [])  # an access-denied refusal falls back to the two allowed datasets
    _, _, note = probe_bigquery_columns_live(bq, FALLBACK_CONFIG, ["cache_hit_count"])
    assert "sentinel" not in note and "example.com" not in note


def test_an_invalid_allowed_dataset_is_never_spliced_into_sql():
    config = replace(FALLBACK_CONFIG, allowed_datasets=(("data-project", "bad` UNION SELECT 1 --"), STAGING_AREA))
    bq = FakeBigQuery(_refused(), [])
    _, _, note = probe_bigquery_columns_live(bq, config, ["cache_hit_count"])
    assert _views(bq) == [REGION_VIEW, "data-project.staging_area.INFORMATION_SCHEMA.COLUMNS"]
    assert all("UNION" not in sql for sql, _, _ in bq.calls)
    assert "`data-project.bad UNION SELECT 1 --` (not a valid dataset reference)" in note


@pytest.mark.parametrize("source", ["feedback-json", "latest"])
def test_synth_ticket_live_bq_without_metadata_viewer_exits_zero_with_the_permission_note(
    source, monkeypatch, capsys, tmp_path,
):
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: FALLBACK_CONFIG)
    probe = [_refused(), _refused("Dataset data-project:curated"), _refused("Dataset data-project:staging_area")]
    if source == "latest":
        args = ["--latest"]
        bq = FakeBigQuery([ROW], [{"client": "shared", "event": "query", "job_id": FEEDBACK.related_job_id}], [], *probe)
    else:
        feedback = tmp_path / "feedback.json"
        feedback.write_text(json.dumps({k: v for k, v in ROW.items() if v is not None and k != "timestamp"}))
        args = ["--feedback-json", str(feedback)]
        bq = FakeBigQuery(*probe)
    monkeypatch.setattr(bigquery, "Client", lambda **_: bq)
    _run("synth-ticket", "--config", "unused", *args, "--live-bq", "--format", "json")
    ticket = json.loads(capsys.readouterr().out)
    assert ticket["root_cause"] == "unknown"
    assert "roles/bigquery.metadataViewer" in ticket["warehouse_reality"]["probe_note"]
    assert LEAKY_IDENTITY not in json.dumps(ticket)
    assert REGION_VIEW in _views(bq)

    bq.results = iter([*([[ROW], [], []] if source == "latest" else []), *probe[:1], [], []])
    _run("synth-ticket", "--config", "unused", *args, "--live-bq")
    body = capsys.readouterr().out
    assert "roles/bigquery.metadataViewer" in body and "Only the allowed datasets were probed" in body
    assert "Traceback" not in body


def test_dataset_layer_override_and_clean_room_tokens():
    assert classify_dataset_layer("CURATED", CONFIG) == "staging"
    assert classify_dataset_layer("curated", replace(CONFIG, triage=TriageConfig())) == "curated"
    assert classify_dataset_layer("raw_events", CONFIG) == "raw"
    assert classify_dataset_layer("events_stg", CONFIG) == "staging"
    assert classify_dataset_layer("events", CONFIG) == "other"
    source = (ROOT / "src/refdesk/triage.py").read_text()
    assert all(term not in source for term in (
        '"telemetry"', "searchconsole", "webmaster", "dataforseo", "observatory/definitions",
    ))


def _run(*args):
    with pytest.raises(SystemExit) as exc:
        main(list(args))
    assert exc.value.code == 0


def test_export_skill_cli_writes_group_filtered_zip(acme, monkeypatch, tmp_path):
    marketing = "group:default/marketing"
    deny_sessions = PolicyRule("deny_sessions", "forbid", "dataset", "dataset:commerce/web_sessions_daily", (marketing,))
    config = replace(acme, policies=(*acme.policies, deny_sessions))
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: config)
    zip_path = tmp_path / "skill.zip"
    _run("export-skill", "--config", str(ACME_CONFIG),
         "--groups", marketing, "--zip", str(zip_path))
    with ZipFile(zip_path) as archive:
        (name,) = archive.namelist()
        assert name.endswith("/SKILL.md")
        skill = archive.read(name).decode()
    assert "orders_daily" in skill
    assert "net_revenue" in skill
    assert "conversion_rate" not in skill
    assert "customer_events" not in skill


def test_live_inbox_and_synthesis_cli_use_billing_location_and_job_metadata(monkeypatch, capsys, tmp_path):
    bq = FakeBigQuery(
        [ROW], [ROW], [ROW], [{"client": "shared", "event": "query", "job_id": FEEDBACK.related_job_id}],
        [{"job_id": FEEDBACK.related_job_id, "error_reason": "invalidQuery"}], [COLUMN],
    )
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: CONFIG)

    def client(*, project, location):
        assert (project, location) == (CONFIG.billing_project, CONFIG.location)
        return bq

    monkeypatch.setattr(bigquery, "Client", client)
    _run("triage", "--config", "unused")
    table = capsys.readouterr().out
    assert "feedback_id" in table and FEEDBACK.feedback_id in table and FEEDBACK.summary in table
    _run("triage", "--config", "unused", "--format", "json")
    assert json.loads(capsys.readouterr().out)[0]["timestamp"] == NOW.isoformat()

    output = tmp_path / "ticket.json"
    _run("synth-ticket", "--config", "unused", "--latest", "--live-bq", "--format", "json", "--out", str(output))
    ticket = json.loads(output.read_text())
    assert ticket["feedback_ids"] == [FEEDBACK.feedback_id]
    assert ticket["root_cause"] == "unexposed_existing_column"
    assert ticket["demand_evidence"]["actor_provenance"] == "shared_connector"
    assert ticket["demand_evidence"]["error_classes"] == ["invalidQuery"]
    assert ticket["warehouse_reality"]["probe_skipped"] is False
    assert len(bq.calls) == 6


def test_offline_cli_skips_live_client_and_warehouse_probe(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: CONFIG)

    def client(**kwargs):
        pytest.fail("offline synthesis must not instantiate a BigQuery client")

    monkeypatch.setattr(bigquery, "Client", client)
    feedback = tmp_path / "feedback.json"
    feedback.write_text(json.dumps({key: value for key, value in ROW.items() if value is not None and key != "timestamp"}))
    _run("synth-ticket", "--config", "unused", "--feedback-json", str(feedback), "--format", "json")
    ticket = json.loads(capsys.readouterr().out)
    assert ticket["root_cause"] == "unknown"
    assert ticket["warehouse_reality"]["probe_skipped"] is True


def test_uncontracted_column_rejection_flows_to_an_expose_column_ticket(caplog):
    """The guard's `uncontracted_column` rejection is demand for an existing column, not an access restriction."""
    import logging

    from refdesk.evidence import fetch_telemetry_evidence
    from refdesk.server import GatewayRuntime, ToolError

    # 1. The gateway rejects the column outside the contract and logs it as `policy_denied`.
    with caplog.at_level(logging.INFO, logger="refdesk"), pytest.raises(ToolError, match="report_feedback"):
        GatewayRuntime(CONFIG, bq_client=object()).run_query(f"SELECT cache_hit_count FROM {TARGET.short_name}")
    (event,) = [json.loads(r.getMessage()) for r in caplog.records if r.name == "refdesk"]
    assert (event["event"], event["policy_rule"], event["tool"]) == ("policy_denied", "contract.uncontracted_column", "run_query")

    # 2. The sink row comes back as live telemetry evidence (v_events columns), a failed query by its tool.
    row = {k: event.get(k) for k in (
        "event", "client", "actor_id", "job_id", "error_class", "sql_fingerprint", "policy_rule", "tool")}
    evidence = fetch_telemetry_evidence(FakeBigQuery([dict(row, refused_sql=event.get("sql"))]), CONFIG, FEEDBACK, NOW)
    assert evidence.policy_rules_hit == ("contract.uncontracted_column",)
    assert evidence.failed_query_count == 1

    # 3. With the column present on the target table, the ticket exposes it in the contract.
    target_column = ColumnLocation(TARGET.project, TARGET.dataset, TARGET.table, "cache_hit_count", "INT64", "curated")
    ticket = synthesize_ticket(config=CONFIG, feedback=FEEDBACK, telemetry=evidence, warehouse_matches=[target_column])
    assert ticket.root_cause == "unexposed_existing_column"
    assert ticket.title == f"Expose existing column `cache_hit_count` in `{TARGET.short_name}`"
    assert [c["file"] for c in ticket.proposed_changes] == [TARGET.contract_file]

    # An access rule hit still means a policy problem, and it is the rule the ticket names.
    for rules in (("global.personal_data_restricted",), ("contract.uncontracted_column", "global.personal_data_restricted")):
        restricted = synthesize_ticket(
            config=CONFIG, feedback=FEEDBACK, telemetry=replace(evidence, policy_rules_hit=rules),
            warehouse_matches=[target_column],
        )
        assert restricted.root_cause == "policy_restricted"
        assert "`global.personal_data_restricted`" in restricted.title


@pytest.mark.parametrize("on_target", [False, True])
def test_uncontracted_probe_match_requires_privacy_and_grain_review(on_target):
    config = replace(CONFIG, policies=(PolicyRule(
        "classified_data", "forbid", "column", personal_data_ne_none=True,
    ),))
    row = COLUMN if on_target else dict(COLUMN, table_schema="upstream", table_name="source")
    matches, truncated, _ = probe_bigquery_columns_live(FakeBigQuery([row]), config, ["cache_hit_count"])
    assert not truncated
    assert [match.personal_data for match in matches] == ["unclassified"]
    ticket = _ticket(matches, config=config)
    assert ticket.root_cause == "unexposed_existing_column"
    assert "WARNING: unclassified upstream column — verify PII/privacy status and aggregation grain before exposing" in ticket.to_markdown()
    assert len(ticket.proposed_changes) == (1 if on_target else 2)


@pytest.mark.parametrize(("contract_label", "proposed"), [
    ("unclassified", "unclassified"),  # the upstream contract's own label: personal data, never rewritten as `none`
    ("", "none"),                      # contracted upstream without a label
    (None, "none"),                    # not contracted upstream at all
])
def test_an_upstream_contracts_unclassified_label_is_carried_into_the_proposed_contract(contract_label, proposed):
    upstream = TableSpec(
        "upstream.source", TARGET.project, "upstream", "source", contract_file="contracts/source.odcs.yaml",
        columns=() if contract_label is None else (ColumnSpec("cache_hit_count", "INT64", personal_data=contract_label),),
    )
    config = replace(CONFIG, tables=(TARGET, upstream))
    matches, _, _ = probe_bigquery_columns_live(
        FakeBigQuery([dict(COLUMN, table_schema="upstream", table_name="source")]), config, ["cache_hit_count"])
    assert [match.personal_data for match in matches] == ["unclassified"]  # shown as before, labelled or not
    ticket = _ticket(matches, config=config)
    assert ticket.root_cause == "unexposed_existing_column"
    _model, contract = ticket.proposed_changes
    assert contract["snippet"].endswith(f"          - property: personalData\n            value: {proposed}")
    assert "verify PII/privacy status" in ticket.to_markdown()


def test_confirmed_privacy_classification_still_restricts_synthesis():
    target = replace(TARGET, columns=(ColumnSpec("cache_hit_count", personal_data="pii"),))
    config = replace(CONFIG, tables=(target,), policies=(PolicyRule(
        "classified_data", "forbid", "column", personal_data_ne_none=True,
    ),))
    matches, _, _ = probe_bigquery_columns_live(FakeBigQuery([COLUMN]), config, ["cache_hit_count"])
    assert matches[0].personal_data == "pii"
    assert _ticket(matches, config=config).root_cause == "policy_restricted"


def test_sanitize_untrusted_text_neutralizes_mentions_markup_and_controls():
    from refdesk.triage import sanitize_untrusted_text

    assert sanitize_untrusted_text("@channel @HERE @Every\x00one <script>\r\n\t```\x7f") == (
        "@\u200bchannel @\u200bHERE @\u200bEveryone &lt;script&gt;\n\t``\u200b`"
    )
    assert "```" not in sanitize_untrusted_text("````````")
    # Any `@` that can start a GitHub mention once Markdown renders, including after `_x_`, a closing
    # backtick, a non-ASCII letter or an HTML entity; an email address is not a mention.
    assert sanitize_untrusted_text("@octocat (@acme/data-eng) _x_@octocat `x`@octocat \u00e9@octocat &#64;octocat a@b.co") == (
        "@\u200boctocat (@\u200bacme/data-eng) _x_@\u200boctocat `x`@\u200boctocat \u00e9@\u200boctocat "
        "&amp;#64;octocat a@b.co"
    )


MENTION_PAYLOAD = "@octocat @acme/data-eng `x`@octocat _y_@octocat \u00e9@octocat &#64;octocat"
BREAKOUT_PAYLOAD = "cache` [click](https://evil.example) @acme/data-eng `hit"


def _rendered_markdown_text(markdown: str) -> str:
    """The text GitHub renders as Markdown: outside fenced code blocks and inline code spans."""
    rendered, fenced = [], False
    for line in markdown.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced:
            assert line.count("`") % 2 == 0, f"unclosed inline code span: {line!r}"
            rendered.append("".join(line.split("`")[0::2]))
    return "\n".join(rendered)


def _assert_no_live_mentions_or_breakout(markdown: str) -> None:
    rendered = _rendered_markdown_text(markdown)
    assert re.search(r"(?<![A-Za-z0-9])@[A-Za-z0-9]", rendered) is None, rendered
    assert "evil.example" not in rendered and "&#64;" not in rendered, rendered


def test_markdown_neutralizes_github_mentions_and_inline_code_breakout():
    fb = replace(FEEDBACK, summary=MENTION_PAYLOAD, goal=f"cc {MENTION_PAYLOAD}", missing_entity=BREAKOUT_PAYLOAD)
    body = _ticket(feedback=fb).to_markdown()
    _assert_no_live_mentions_or_breakout(body)
    assert body.splitlines()[0] == (
        "# [P2] Investigate ingestion for missing source field `cache [click](https://evil.example) @\u200bacme/data-eng hit`"
    )
    assert "- **Goal:** cc @\u200boctocat @\u200bacme/data-eng" in body
    assert "> @\u200boctocat @\u200bacme/data-eng `x`@\u200boctocat" in body


def test_markdown_sanitizes_feedback_in_heading_details_and_snippets():
    payload = "@HERE <script>\n````\x1b"
    fb = replace(FEEDBACK, summary=payload, missing_entity="@HERE <tag>\n````\x1b", impact="blocked", goal=payload)
    ticket = _ticket(feedback=fb)
    assert ticket.demand_evidence["impact"] == "blocked"
    assert ticket.demand_evidence["goal"] == payload
    body = ticket.to_markdown()
    assert "@HERE" not in body and "<script>" not in body and "\x1b" not in body
    # In the heading's code span the tag is shown as typed (Markdown renders no HTML there), one line, no backticks.
    heading = body.splitlines()[0]
    assert heading == "# [P1] Investigate ingestion for missing source field `@\u200bHERE <tag>`"
    assert "<tag>" not in _rendered_markdown_text(heading)
    assert "> @\u200bHERE &lt;script&gt;" in body
    assert "- **Impact:** blocked" in body
    assert "**Goal:** @\u200bHERE &lt;script&gt;" in body
    assert "\n> ``\u200b``" in body
    assert sum(line.startswith("```") for line in body.splitlines()) == 4


WORDS_GAP = FeedbackInput(
    feedback_id="fb_0123456789abcdef", kind="data_gap", urgency="normal",
    summary="We need daily discount usage per channel for the promo review. It is not in the catalog today.",
    goal="Compare promo uplift by channel", suggested_grain="day x channel",
    related_tables=("curated_mart.orders_daily", "staging.customer_events"),
)
NO_TELEMETRY = TelemetryEvidence(unique_actors=0, related_events_30d=0)
TICKET_SCHEMA = json.loads((ROOT / "schemas/ticket.v1.schema.json").read_text())


@pytest.mark.parametrize(("probe", "root_cause"), [
    ({"probe_executed": False}, "unknown"),                    # offline: no live probe
    ({"probe_executed": True}, "missing_source_data"),         # a complete probe with no match
    ({"probe_note": "The warehouse metadata probe failed (ServiceUnavailable): no column metadata was read."},
     "unknown"),
])
def test_a_data_gap_in_words_becomes_an_actionable_ticket(acme, probe, root_cause):
    ticket = synthesize_ticket(config=acme, feedback=WORDS_GAP, telemetry=NO_TELEMETRY, warehouse_matches=[], **probe)
    jsonschema.validate(ticket.to_dict(), TICKET_SCHEMA)
    assert ticket.root_cause == root_cause
    assert ticket.title == "Data gap (user report): `We need daily discount usage per channel for the promo review`"
    assert ticket.demand_evidence["related_tables"] == ["curated_mart.orders_daily", "staging.customer_events"]
    assert ticket.demand_evidence["unique_actors"] == 1  # the reporter, with no telemetry at all
    [change] = ticket.proposed_changes
    assert change["file"] == "contracts/commerce/orders_daily.odcs.yaml"
    snippet = change["snippet"]
    sections = [line for line in snippet.splitlines() if line and not line.startswith(" ")]
    assert sections == ["What is missing", "Where it could come from", "Done when"]
    for line in (
        "  Report (user text): We need daily discount usage per channel for the promo review. It is not in the catalog today.",
        "  Goal (user text): Compare promo uplift by channel",
        "  Suggested grain (user text): day x channel",
        "  Tables the report names (user text): curated_mart.orders_daily, staging.customer_events",
        "  1. curated_mart.orders_daily (or a new curated table or view) carries the data at the requested grain.",
        "  2. contracts/commerce/orders_daily.odcs.yaml lists each new column with a reviewed personalData label "
        "(customProperties).",
        "  3. A query through the Refdesk gateway returns it to the requester's groups.",
    ):
        assert line in snippet.splitlines()
    if note := probe.get("probe_note"):
        assert f"  {note}" in snippet.splitlines()
    assert ticket.acceptance_sql == ""  # nothing to query yet; the change says when it is done
    rendered = json.dumps(ticket.to_dict()) + ticket.to_markdown()
    assert "requested_field" not in rendered
    section_4 = ticket.to_markdown().split("## 4. Acceptance Test SQL\n", 1)[1]
    assert section_4 == ("Pending a concrete target column or metric once the gap is scoped.\n"
                         if root_cause == "missing_source_data" else "Pending a complete warehouse metadata check.\n")
    assert "Run through the MCP gateway" not in ticket.to_markdown()

    body = ticket.to_markdown()
    assert body.splitlines()[0] == (
        "# [P2] Data gap (user report): `We need daily discount usage per channel for the promo review`"
    )
    for line in ("- **Unique actors affected:** 1", "- **Goal:** Compare promo uplift by channel",
                 "- **Suggested grain:** day x channel",
                 "- **Related tables:** `curated_mart.orders_daily`, `staging.customer_events`"):
        assert line in body.splitlines()
    assert "### `contracts/commerce/orders_daily.odcs.yaml` — Close the reported data gap" in body
    assert "\nDone when\n" in body


def test_a_data_gap_in_words_keeps_its_spec_identifiers_only(acme):
    from refdesk.evidence import synthesize_spec
    from refdesk.spec import dumps_spec, render_issue

    build = synthesize_spec(None, acme, feedback=WORDS_GAP, live_bq=False)
    published = dumps_spec(build.spec) + render_issue(build.spec)
    for text in ("discount usage", "promo", "day x channel", "catalog today"):
        assert text not in published


def test_a_data_gap_naming_a_metric_but_no_column_keeps_its_named_title(acme):
    feedback = replace(WORDS_GAP, stuck_metric="promo_uplift", related_tables=())
    ticket = synthesize_ticket(config=acme, feedback=feedback, telemetry=NO_TELEMETRY, warehouse_matches=[],
                               probe_executed=False)
    assert ticket.title == "Verify warehouse availability of `promo_uplift`"
    [change] = ticket.proposed_changes
    assert change["file"] == "contracts/<domain>/<table>.odcs.yaml"  # never a guessed table
    assert "  The report names no table: check the upstream staging and raw datasets" in change["snippet"]
    assert "  1. A curated table or view (or a new curated table or view)" in change["snippet"]
    assert "related_tables" not in ticket.demand_evidence


@pytest.mark.parametrize(("kind", "probe", "title", "check"), [
    ("frustration", {"probe_executed": False}, "Frustration (user report): `The dashboard numbers never load`",
     "Check the relevant datasets"),
    ("wrong_number", {"probe_executed": True}, "Wrong number (user report): `The dashboard numbers never load`",
     "Capture the reported field upstream"),
])
def test_other_kinds_without_an_entity_take_their_title_from_the_report(acme, kind, probe, title, check):
    feedback = FeedbackInput("fb_00000000000000aa", kind, "low", "The dashboard numbers never load!! Help.")
    ticket = synthesize_ticket(config=acme, feedback=feedback, telemetry=NO_TELEMETRY, warehouse_matches=[], **probe)
    assert ticket.title == title
    assert check in ticket.proposed_changes[0]["action"]
    assert ticket.acceptance_sql == ""  # never `SELECT requested_field`
    assert "requested_field" not in json.dumps(ticket.to_dict()) + ticket.to_markdown()
    assert ticket.demand_evidence["unique_actors"] == 1


UNLABELLED = TelemetryEvidence(policy_rules_hit=("policy.unlabelled_personal_data",))
DENIED = TelemetryEvidence(policy_rules_hit=("global.personal_data_restricted",))


@pytest.mark.parametrize(("kind", "telemetry", "probe", "root_cause", "change"), [
    ("access_request", NO_TELEMETRY, {"probe_executed": False}, "policy_restricted", "policies/*.cedar"),
    ("data_gap", DENIED, {"probe_executed": True}, "policy_restricted", "policies/*.cedar"),
    ("data_gap", UNLABELLED, {"probe_executed": True}, "policy_restricted", "contracts/commerce/orders_daily.odcs.yaml"),
    ("missing_metric", NO_TELEMETRY, {"probe_executed": True}, "missing_metric_definition", "semantic/commerce.ossie.yaml"),
    ("data_gap", NO_TELEMETRY, {"probe_executed": True}, "missing_source_data", "contracts/commerce/orders_daily.odcs.yaml"),
    ("data_gap", NO_TELEMETRY, {"probe_executed": False}, "unknown", "contracts/commerce/orders_daily.odcs.yaml"),
])
def test_a_report_in_words_is_titled_by_its_summary_whatever_the_root_cause(acme, kind, telemetry, probe, root_cause,
                                                                          change):
    """No column, metric or match: the title quotes the report, while the classification and remediation stay."""
    feedback = replace(WORDS_GAP, kind=kind, related_tables=("curated_mart.orders_daily",))
    ticket = synthesize_ticket(config=acme, feedback=feedback, telemetry=telemetry, warehouse_matches=[], **probe)
    assert ticket.root_cause == root_cause
    label = {"access_request": "Access request", "missing_metric": "Missing metric"}.get(kind, "Data gap")
    assert ticket.title == f"{label} (user report): `We need daily discount usage per channel for the promo review`"
    assert ticket.proposed_changes[0]["file"] == change
    assert "requested_field" not in json.dumps(ticket.to_dict()) + ticket.to_markdown()
    jsonschema.validate(ticket.to_dict(), TICKET_SCHEMA)
    if root_cause == "missing_metric_definition":
        assert ticket.proposed_changes[0]["snippet"].startswith("  - name: <metric_name>\n")
        assert ticket.acceptance_sql == ""  # no metric named: nothing to check yet
    if telemetry is DENIED:  # the rule the title used to name stays in the remediation
        assert ticket.proposed_changes[0]["action"].startswith("Review access policy `global.personal_data_restricted`: ")

    # A named entity keeps the classic title.
    named = synthesize_ticket(config=acme, feedback=replace(feedback, missing_entity="discount_code"),
                              telemetry=telemetry, warehouse_matches=[], **probe)
    assert "(user report)" not in named.title and "discount_code" in named.title


@pytest.mark.parametrize(("summary", "sentence"), [
    ("Need daily discount usage per channel. Also more.", "Need daily discount usage per channel"),
    ("Need it e.g. by channel, please! Thanks", "Need it e.g. by channel, please"),
    ("curated_mart.orders_daily lacks a channel?", "curated_mart.orders_daily lacks a channel"),
    ("first line\nsecond line.", "first line"),
    ("`code` \x1b[31mred\x1b[0m \u202etext\u202c...", "code red text"),
    ("Need " + "very " * 30 + "much.", "Need " + "very " * 18 + "very…"),
    ("x" * 150, "x" * 100 + "…"),
    # A sentence ends before a lowercase start too; abbreviations do not end one.
    ("Missing by channel. iOS users need this today.", "Missing by channel"),
    ("Is it gone? maybe not", "Is it gone"),
    ("We need the U.S. Revenue split. Thanks", "We need the U.S. Revenue split"),
    ("Order No. 5 is missing. More later", "Order No. 5 is missing"),
    ("Revenue is off by approx. 5% vs. Google Ads. Fix it", "Revenue is off by approx. 5% vs. Google Ads"),
    ("Daily, i.e. per calendar day. Then weekly", "Daily, i.e. per calendar day"),
    ("Say no. Then stop", "Say no"),
    ("Add table X. Then more", "Add table X"),
    ("Need\u2028a second line", "Need"),
    # Invisible characters are dropped, and a single long word is cut, not reduced to its first word.
    ("Need\u200b daily\u2060 revenue\ufeff.", "Need daily revenue"),
    ("a " + "y" * 300, "a " + "y" * 98 + "…"),
])
def test_a_report_title_is_the_first_sentence_on_one_bounded_line(summary, sentence):
    from refdesk.triage import _first_sentence

    assert _first_sentence(summary) == sentence
    assert len(_first_sentence(summary)) <= 101


@pytest.mark.parametrize("summary", ["... !!!", "\u200b\u200b\u200b", "\u200b.\u2060 \ufeff?", "", "```"])
def test_a_summary_without_words_keeps_the_placeholder_title(acme, summary):
    from refdesk.triage import _first_sentence

    assert _first_sentence(summary) == ""
    feedback = replace(WORDS_GAP, summary=summary)
    ticket = synthesize_ticket(config=acme, feedback=feedback, telemetry=NO_TELEMETRY, warehouse_matches=[],
                               probe_executed=False)
    assert ticket.title == "Verify warehouse availability of `requested_field`"


def test_the_triage_mcp_cleans_related_tables_like_the_other_report_fields(acme):
    """`report_feedback` validates related_tables on write; a row written another way is cleaned on the way out."""
    from refdesk.triage_mcp import _clean_ticket

    hostile = ("curated_mart.orders_daily", "x\x1b[31mred\x1b[0m\u202eevil\u202c\U000e0041", "\x1b]8;;https://evil.example\x07y")
    ticket = synthesize_ticket(config=acme, feedback=replace(WORDS_GAP, related_tables=hostile), telemetry=NO_TELEMETRY,
                               warehouse_matches=[], probe_executed=False).to_dict()
    assert ticket["demand_evidence"]["related_tables"] == list(hostile)
    cleaned = _clean_ticket(ticket)
    assert cleaned["demand_evidence"]["related_tables"] == ["curated_mart.orders_daily", "xredevil", "y"]
    jsonschema.validate(cleaned, TICKET_SCHEMA)
    assert "related_tables" not in _clean_ticket(synthesize_ticket(
        config=acme, feedback=replace(WORDS_GAP, related_tables=()), telemetry=NO_TELEMETRY, warehouse_matches=[],
        probe_executed=False,
    ).to_dict())["demand_evidence"]


STANDALONE = ROOT / "examples" / "standalone" / "gateway.yaml"


def test_a_data_gap_on_a_standalone_table_points_at_its_gateway_yaml_entry():
    """A table declared in gateway.yaml has no ODCS contract the gateway reads: the change names its YAML entry."""
    config = load_gateway_config(STANDALONE)
    [table] = [t for t in config.tables if t.table == "orders_daily"]
    assert not table.contract_file and not config.stringline_root
    for related, entry in (((table.short_name,), f"the `tables[]` entry of {table.short_name}"),
                           ((), "a `tables[]` entry for the table")):
        feedback = replace(WORDS_GAP, related_tables=related)
        ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=NO_TELEMETRY, warehouse_matches=[],
                                   probe_executed=False)
        [change] = ticket.proposed_changes
        assert change["file"] == "gateway.yaml"
        assert (f"  2. gateway.yaml lists each new column under {entry} (`columns[]`) with a reviewed personal_data "
                "label.") in change["snippet"].splitlines()
        assert "odcs" not in change["snippet"].lower() and "customProperties" not in change["snippet"]
        assert "### `gateway.yaml` — Close the reported data gap" in ticket.to_markdown()


def test_a_data_gap_in_a_stringline_estate_keeps_the_odcs_contract(acme):
    assert acme.stringline_root
    for related, file, label in (
        (("curated_mart.orders_daily",), "contracts/commerce/orders_daily.odcs.yaml",
         "  2. contracts/commerce/orders_daily.odcs.yaml lists each new column with a reviewed personalData label "
         "(customProperties)."),
        ((), "contracts/<domain>/<table>.odcs.yaml",
         "  2. Its ODCS contract lists each new column with a reviewed personalData label (customProperties)."),
    ):
        ticket = synthesize_ticket(config=acme, feedback=replace(WORDS_GAP, related_tables=related),
                                   telemetry=NO_TELEMETRY, warehouse_matches=[], probe_executed=False)
        [change] = ticket.proposed_changes
        assert change["file"] == file and label in change["snippet"].splitlines()


AMPERSAND_GAP = replace(WORDS_GAP, summary="Need revenue for R&D cost centers where orders > 100 and < 500. More later.")


def test_a_report_title_keeps_ampersands_and_angle_brackets_readable(acme):
    ticket = synthesize_ticket(config=acme, feedback=AMPERSAND_GAP, telemetry=NO_TELEMETRY, warehouse_matches=[],
                               probe_executed=False)
    expected = "Data gap (user report): `Need revenue for R&D cost centers where orders > 100 and < 500`"
    assert ticket.title == expected and ticket.markdown_title() == expected
    assert ticket.to_markdown().splitlines()[0] == f"# [P2] {expected}"
    # Entities the user typed stay as typed: a code span shows them literally, never decoded into `@` or a tag.
    typed = replace(WORDS_GAP, summary="&#64;octocat &lt;b&gt; @octocat [x](https://evil.example) <img src=x>")
    heading = synthesize_ticket(config=acme, feedback=typed, telemetry=NO_TELEMETRY, warehouse_matches=[],
                                probe_executed=False).to_markdown().splitlines()[0]
    assert heading == ("# [P2] Data gap (user report): `&#64;octocat &lt;b&gt; @\u200boctocat [x](https://evil.example) "
                       "<img src=x>`")
    assert _rendered_markdown_text(heading) == "# [P2] Data gap (user report): "


def test_markdown_title_escapes_text_outside_code_spans_and_cleans_inside():
    from refdesk.triage import SynthesizedTicket

    def title(text):
        return SynthesizedTicket("TKT-1", ["fb"], text, "unknown", "P3", "@data-team", {}, {}).markdown_title()

    assert title("Label `a&b\n<c>\x1b[31m\u202e\u200b`") == "Label `a&b <c>`"
    assert title("<b>R&D</b> `x`") == "&lt;b&gt;R&amp;D&lt;/b&gt; `x`"
    assert title("odd ` backtick <x>") == "odd ` backtick &lt;x&gt;"  # no trusted span: everything escaped
    assert title("`@here and @octocat`") == "`@\u200bhere and @\u200boctocat`"


def test_gh_issue_create_gets_the_readable_title(monkeypatch, tmp_path, acme):
    import subprocess

    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: acme)
    feedback = tmp_path / "feedback.json"
    feedback.write_text(json.dumps({"kind": "data_gap", "summary": AMPERSAND_GAP.summary}))
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", run)
    _run("synth-ticket", "--config", "unused", "--feedback-json", str(feedback), "--create-github-issue",
         "--repo", "acme/data")
    [command] = [c for c in calls if c[:3] == ["gh", "issue", "create"]]
    title = command[command.index("--title") + 1]
    assert title == "Data gap (user report): `Need revenue for R&D cost centers where orders > 100 and < 500`"
    assert "&amp;" not in title and "&gt;" not in title and "&lt;" not in title


INJECTION = (
    "Need [click](https://evil.example) <img src=x onerror=alert(1)> @octocat &#64;acme per channel.\n"
    "````js\nfetch('https://evil.example')\n````\n<!-- hidden --> \u202eevil\u202c"
)


def test_a_data_gap_in_words_neutralizes_links_markup_fences_and_mentions(acme):
    feedback = replace(
        WORDS_GAP, summary=INJECTION, goal="<script>@here</script> ```` goal",
        suggested_grain="day ```` [x](https://evil.example)",
        related_tables=("curated_mart.orders_daily", "x` [y](https://evil.example) `@octocat"),
    )
    ticket = synthesize_ticket(config=acme, feedback=feedback, telemetry=NO_TELEMETRY, warehouse_matches=[],
                               probe_executed=False)
    body = ticket.to_markdown()
    rendered = _rendered_markdown_text(body)
    # Nothing outside code renders as HTML, a mention or a new fence; the title and related tables carry no live link.
    assert re.search(r"(?<![A-Za-z0-9])@[A-Za-z0-9]", rendered) is None, rendered
    assert "<img" not in rendered and "<script" not in rendered and "<!--" not in rendered and "&#64;" not in rendered
    assert "\u202e" not in body and "\x1b" not in body
    assert sum(line.startswith("```") for line in body.splitlines()) == 2  # the template's fence; no SQL yet
    heading = body.splitlines()[0]
    # Inside the title's code span the text is shown as typed: Markdown renders no tag, link or entity there.
    assert heading.startswith("# [P2] Data gap (user report): `Need [click](https://evil.example) <img src=x")
    assert "evil.example" not in _rendered_markdown_text(heading)
    related = next(line for line in body.splitlines() if line.startswith("- **Related tables:**"))
    assert related == "- **Related tables:** `curated_mart.orders_daily`, `x [y](https://evil.example) @\u200boctocat`"
    assert "evil.example" not in _rendered_markdown_text(related)
    # The template is one fenced block: the report sits on one line inside it, fences in it broken.
    start = body.index("What is missing")
    fence = body.rindex("\n```\n", 0, start)
    assert body.index("\n```\n", start) > body.index("Done when") > start > fence
    template = body[start:body.index("\n```\n", start)]
    assert "```" not in template and "\n> " not in template
    assert template.splitlines()[1].startswith("  Report (user text): Need [click](https://evil.example) <img src=x")
    assert "the Refdesk gateway" in template
    # Goal and grain lines are escaped as before.
    assert "- **Goal:** &lt;script&gt;@\u200bhere&lt;/script&gt;" in body
    assert "```" not in "\n".join(line for line in body.splitlines() if line.startswith("- **"))

    # A triple-backtick fence in any field opens no block either: still exactly the expected fence.
    triple = replace(feedback, summary=INJECTION.replace("````", "```"), goal="```", suggested_grain="```")
    body = synthesize_ticket(config=acme, feedback=triple, telemetry=NO_TELEMETRY, warehouse_matches=[],
                             probe_executed=False).to_markdown()
    assert sum(line.startswith("```") for line in body.splitlines()) == 2


def test_synth_ticket_cli_renders_a_data_gap_reported_in_words(monkeypatch, capsys, tmp_path, acme):
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: acme)
    feedback = tmp_path / "feedback.json"
    feedback.write_text(json.dumps({
        "kind": "data_gap", "summary": WORDS_GAP.summary, "goal": WORDS_GAP.goal,
        "suggested_grain": WORDS_GAP.suggested_grain, "related_tables": list(WORDS_GAP.related_tables),
        "telemetry": {"unique_actors": 0, "related_events_30d": 0},
    }))
    _run("synth-ticket", "--config", "unused", "--feedback-json", str(feedback))
    body = capsys.readouterr().out
    assert body.startswith("# [P2] Data gap (user report): `We need daily discount usage per channel for the promo review`")
    assert "- **Unique actors affected:** 1" in body
    assert "- **Related tables:** `curated_mart.orders_daily`, `staging.customer_events`" in body
    assert "What is missing" in body and "Where it could come from" in body and "Done when" in body
    assert "requested_field" not in body


def test_gap_summary_binds_window_limit_and_respects_byte_cap():
    from refdesk.evidence import list_gap_summary

    row = {"day": NOW.date(), "event": "metric_lookup", "requested_target": "sample_metric",
           "error_class": None, "attempts": 4, "unique_actors": 2}
    bq = FakeBigQuery([row])
    config = replace(CONFIG, triage=TriageConfig(max_bytes_billed_gib=0.25))
    assert list_gap_summary(bq, config, days=8, limit=3) == [row]
    sql, params = _parameters(bq.calls[0], cap=2**28)
    assert "`billing-project.mcp_telemetry.v_metric_and_table_gaps`" in sql
    assert "INTERVAL @days DAY" in sql and "LIMIT @limit" in sql
    assert {name: param.value for name, param in params.items()} == {"days": 8, "limit": 3}


def test_missing_gap_view_has_an_actionable_error():
    from refdesk.evidence import list_gap_summary

    with pytest.raises(RuntimeError, match=r"v_metric_and_table_gaps.*create_ri_views"):
        list_gap_summary(FakeBigQuery(NotFound("missing view")), CONFIG)


def test_dashboard_candidates_rank_by_adoption_then_cost_and_flag_signals():
    from refdesk.evidence import list_dashboard_candidates

    bq = FakeBigQuery(CANDIDATES)
    rows = list_dashboard_candidates(bq, replace(CONFIG, triage=TriageConfig(max_bytes_billed_gib=0.25)), limit=4)
    (call,) = bq.calls
    sql, params = _parameters(call, cap=2**28)
    assert {name: param.value for name, param in params.items()} == {"limit": 4}
    assert "INFORMATION_SCHEMA" not in sql
    # The view returns rows in this order whatever order they are stored in, and only `limit` of them.
    for limit in (4, len(CANDIDATES)):
        bound = {"limit": bigquery.ScalarQueryParameter("limit", "INT64", limit)}
        ranked = _execute_select(sql, bound, RECURRING_VIEW, reversed(CANDIDATES))
        assert ranked == CANDIDATES[:limit]
    assert rows == [dict(row, signals=CANDIDATE_SIGNALS.get(row["sql_fingerprint"], [])) for row in CANDIDATES]
    assert all("sample_sql" not in row and "sql_note" not in row for row in rows)


def test_missing_recurring_queries_view_explains_terraform_stage():
    from refdesk.evidence import EvidenceUnavailable, list_dashboard_candidates

    bq = FakeBigQuery(NotFound("missing view"))
    with pytest.raises(
        EvidenceUnavailable,
        match=r"mcp_telemetry\.v_recurring_queries.*Terraform Stage 3.*create_ri_views = true.*telemetry and feedback sinks.*deploy-gcp\.mdx",
    ):
        list_dashboard_candidates(bq, CONFIG, include_sql=True)
    assert len(bq.calls) == 1


def test_job_sql_is_bound_truncated_and_forbidden_differs_from_no_match():
    from refdesk.evidence import fetch_job_sql

    bq = FakeBigQuery(
        [{"job_id": "job_a", "query": "x" * 4001}, {"job_id": "job_b", "query": ""}, {"job_id": "job_c", "query": None}],
        [], Forbidden("project metadata denied"),
    )
    assert fetch_job_sql(bq, CONFIG, []) == {}
    assert bq.calls == []
    assert fetch_job_sql(bq, CONFIG, ["job_a", "job_b", "job_c"], window_days=2) == {"job_a": "x" * 4000}
    assert fetch_job_sql(bq, CONFIG, ["job_'d"]) == {}
    assert fetch_job_sql(bq, CONFIG, ["job_'d"]) is None
    for call in bq.calls:
        sql, params = _parameters(call)
        tree = _bigquery_select(sql, JOBS_VIEW)
        assert [column.alias_or_name for column in tree.expressions] == ["job_id", "query"]
        assert "LEFT(query, 4000) AS query" in sql
        assert "creation_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY)" in sql
        assert "job_id IN UNNEST(@job_ids)" in sql and "job_'d" not in sql
    assert [{name: p.value if name == "days" else p.values for name, p in _parameters(call)[1].items()}
            for call in bq.calls] == [
        {"days": 2, "job_ids": ["job_a", "job_b", "job_c"]}, {"days": 30, "job_ids": ["job_'d"]},
        {"days": 30, "job_ids": ["job_'d"]},
    ]


def test_dashboard_candidates_opt_in_sql_is_truncated_and_matched_per_sample_job():
    from refdesk.evidence import list_dashboard_candidates

    long_sql = "SELECT client FROM `curated.activity` WHERE note = '" + "x" * 5000 + "'"
    shared_job = CANDIDATES[0]["sample_job_id"]
    candidates = [
        CANDIDATES[0],
        dict(CANDIDATES[1], sample_job_id=shared_job),
        dict(CANDIDATES[2], sample_job_id=None),
        dict(CANDIDATES[3], sample_job_id=""),
        CANDIDATES[4],
        CANDIDATES[5],
    ]
    jobs = [{"job_id": shared_job, "query": long_sql}, {"job_id": CANDIDATES[4]["sample_job_id"], "query": ""}]
    bq = FakeBigQuery(candidates, jobs)
    rows = list_dashboard_candidates(bq, CONFIG, limit=6, include_sql=True)
    assert len(bq.calls) == 2
    _bigquery_select(_parameters(bq.calls[0])[0], RECURRING_VIEW)
    sql, params = _parameters(bq.calls[1])
    _bigquery_select(sql, JOBS_VIEW)
    assert params["days"].value == 30
    assert params["job_ids"].values == [shared_job, CANDIDATES[4]["sample_job_id"], CANDIDATES[5]["sample_job_id"]]
    assert [row["sample_sql"] for row in rows] == [long_sql[:4000]] * 2 + [None] * 4
    assert len(rows[0]["sample_sql"]) == 4000
    assert all("sql_note" not in row for row in rows)
    assert [row["signals"] for row in rows][:3] == [CANDIDATE_SIGNALS["every_signal"], [], ["slow_uncached"]]

    # Without any sample job there is nothing to look up, so JOBS_BY_PROJECT is never queried.
    for page in ([], [dict(CANDIDATES[0], sample_job_id=None)]):
        bq = FakeBigQuery(page)
        rows = list_dashboard_candidates(bq, CONFIG, include_sql=True)
        assert len(bq.calls) == 1
        assert [(row["sample_sql"], "sql_note" in row) for row in rows] == [(None, False)] * len(page)


def test_dashboard_candidates_without_resource_viewer_keep_rows_and_explain_missing_sql():
    from refdesk.evidence import list_dashboard_candidates

    bq = FakeBigQuery(CANDIDATES[:3], Forbidden("project metadata denied"))
    rows = list_dashboard_candidates(bq, CONFIG, include_sql=True)
    assert len(bq.calls) == 2
    assert [(row["sample_sql"], row["sql_note"]) for row in rows] == [(None, MISSING_JOB_SQL_ROLE)] * 3
    assert [row["signals"] for row in rows] == [CANDIDATE_SIGNALS["every_signal"], [], ["slow_uncached"]]


@pytest.mark.parametrize("dry_run", [True, False])
def test_github_issue_cli_uses_same_sanitized_payload_for_preview_and_creation(
    dry_run, monkeypatch, capsys, tmp_path,
):
    import shlex
    import subprocess
    from unittest.mock import Mock

    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: CONFIG)
    run = Mock()
    monkeypatch.setattr(subprocess, "run", run)
    feedback = tmp_path / "feedback.json"
    feedback.write_text(json.dumps({
        "kind": "data_gap", "summary": "Need @channel <script>\n```\x00",
        "missing_entity": "count @HERE <tag>\n```", "impact": "blocked", "goal": "Review @everyone",
    }))
    _run("synth-ticket", "--config", "unused", "--feedback-json", str(feedback),
         "--create-github-issue", "--repo", "owner/repo", *(["--dry-run"] if dry_run else []))
    if dry_run:
        run.assert_not_called()
        command, body = capsys.readouterr().out.split("\n", 1)
        argv = shlex.split(command)
    else:
        (argv,), kwargs = run.call_args
        body = kwargs.pop("input")
        assert kwargs == {"text": True, "check": True}
    assert argv[:3] == ["gh", "issue", "create"]
    assert argv[3:5] == ["--repo", "owner/repo"]
    assert argv[-2:] == ["--body-file", "-"]
    title = argv[argv.index("--title") + 1]
    # A plain-text issue title shows `<tag>` as typed inside its code span, on one line, mention broken.
    assert title == "Verify warehouse availability of `count @\u200bHERE <tag>`"
    assert "@\u200bchannel &lt;script&gt;" in body
    assert "- **Impact:** blocked" in body and "Review @\u200beveryone" in body
    assert "\x00" not in body


def test_github_issue_cli_neutralizes_mentions_and_inline_code_breakout(monkeypatch, capsys, tmp_path):
    import shlex

    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: CONFIG)
    feedback = tmp_path / "feedback.json"
    feedback.write_text(json.dumps({
        "kind": "data_gap", "summary": MENTION_PAYLOAD, "goal": f"cc {MENTION_PAYLOAD}", "missing_entity": BREAKOUT_PAYLOAD,
    }))
    _run("synth-ticket", "--config", "unused", "--feedback-json", str(feedback), "--create-github-issue", "--dry-run")
    command, body = capsys.readouterr().out.split("\n", 1)
    argv = shlex.split(command)
    title = argv[argv.index("--title") + 1]
    assert title == "Verify warehouse availability of `cache [click](https://evil.example) @\u200bacme/data-eng hit`"
    _assert_no_live_mentions_or_breakout(title)
    _assert_no_live_mentions_or_breakout(body)
    assert "- **Goal:** cc @\u200boctocat @\u200bacme/data-eng" in body


def test_github_issue_cli_never_publishes_failed_sql_sample(monkeypatch, capsys, tmp_path):
    sentinel = "sentinel-literal-4242@example.com"
    sample = f"SELECT request_count FROM `{TARGET.fq_name}` WHERE email = '{sentinel}'"
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: CONFIG)
    monkeypatch.setattr(bigquery, "Client", lambda **_: FakeBigQuery([dict(COLUMN, column_name="request_count")]))
    feedback = tmp_path / "feedback.json"
    feedback.write_text(json.dumps({
        "kind": "data_gap", "summary": "request_count looks wrong", "missing_entity": "request_count",
        "related_tables": [TARGET.fq_name], "telemetry": {"failed_sql_sample": sample, "error_classes": ["invalidQuery"]},
    }))
    args = ("synth-ticket", "--config", "unused", "--feedback-json", str(feedback), "--live-bq")

    # A local ticket keeps the refused SQL as the acceptance query of a schema/skill ambiguity...
    _run(*args, "--format", "json")
    local = json.loads(capsys.readouterr().out)
    assert local["root_cause"] == "schema_or_skill_ambiguity"
    assert local["acceptance_sql"] == sample

    # ...but a GitHub issue (preview, created body and --out copy) never carries its literals.
    out = tmp_path / "issue.md"
    _run(*args, "--create-github-issue", "--dry-run", "--out", str(out))
    published = capsys.readouterr().out
    assert "# [P2] Clarify schema / agent instructions on `curated.activity` for `request_count`" in published
    assert f"SELECT `request_count`\nFROM `{TARGET.fq_name}`\nLIMIT 10" in published  # never SELECT * on a contract
    assert sentinel not in published and sentinel not in out.read_text()


def test_dashboard_candidates_distinguish_quota_403_from_missing_resource_viewer():
    from refdesk.evidence import list_dashboard_candidates

    quota_err = Forbidden(
        "Exceeded rate limits: too many jobs",
        errors=[{"reason": "quotaExceeded", "message": "Exceeded rate limits"}],
    )
    rows = list_dashboard_candidates(FakeBigQuery([CANDIDATES[0]], quota_err), CONFIG, include_sql=True)
    assert rows[0]["sample_sql"] is None
    assert "quotaExceeded" in rows[0]["sql_note"]
    assert "roles/bigquery.resourceViewer" not in rows[0]["sql_note"]

    denied_err = Forbidden(
        "Access Denied",
        errors=[{"reason": "accessDenied", "message": "User does not have bigquery.jobs.listAll"}],
    )
    rows_denied = list_dashboard_candidates(FakeBigQuery([CANDIDATES[0]], denied_err), CONFIG, include_sql=True)
    assert rows_denied[0]["sample_sql"] is None
    assert "roles/bigquery.resourceViewer" in rows_denied[0]["sql_note"]
