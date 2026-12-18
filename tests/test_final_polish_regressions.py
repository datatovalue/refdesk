"""Regression tests for all 7 Astra re-review items (semantic scoping, USING derived keys, triage, timeout, Bearer RFC 6750)."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from refdesk.auth import parse_keys_json
from refdesk.config import MetricSpec, load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.query_guard import analyze_sql_ast, check_ast_and_policies, check_sql_text
from refdesk.semantic import SemanticEngine
from refdesk.server import GatewayRuntime, ToolError
from refdesk.triage import FeedbackInput, TelemetryEvidence, synthesize_ticket

ROOT = Path(__file__).resolve().parents[1]
OBS_CONFIG = ROOT / "tests" / "fixtures" / "acme-observatory" / "gateway.yaml"


def test_sourceless_metric_with_hidden_table_or_aggregate_is_hidden():
    cfg = load_gateway_config(OBS_CONFIG)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))

    subquery_metric = MetricSpec(
        metric_id="metric:test/hidden_subquery",
        name="hidden_subquery",
        display_name="Hidden Subquery",
        description="Reads request_activity_daily without declaring it in source_tables.",
        sql_expression="(SELECT COUNT(*) FROM request_activity_daily)",
        source_tables=(),
    )
    agg_metric = MetricSpec(
        metric_id="metric:test/bare_agg",
        name="bare_agg",
        display_name="Bare Agg",
        description="Bare aggregate without source tables.",
        sql_expression="COUNT(*)",
        source_tables=(),
    )
    const_metric = MetricSpec(
        metric_id="metric:test/constant_target",
        name="constant_target",
        display_name="Constant Target",
        description="Pure constant scalar.",
        sql_expression="0.05",
        source_tables=(),
    )

    const_subquery_metric = MetricSpec(
        metric_id="metric:test/constant_subquery",
        name="constant_subquery",
        display_name="Constant Subquery",
        description="Pure constant scalar subquery.",
        sql_expression="(SELECT 1)",
        source_tables=(),
    )

    assert sem.is_metric_visible(subquery_metric, ["group:default/editorial"]) is False
    assert sem.is_metric_visible(agg_metric, ["group:default/editorial"]) is False
    assert sem.is_metric_visible(const_metric, ["group:default/editorial"]) is True
    assert sem.is_metric_visible(const_subquery_metric, ["group:default/editorial"]) is True


def test_metric_visibility_blocks_restricted_using_and_outer_shadowing_and_allows_ctes():
    cfg = load_gateway_config(OBS_CONFIG)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    events = ("acme-observatory.obs_telemetry.page_events_dedup",)

    using_restricted = MetricSpec(
        metric_id="metric:test/using_restricted",
        name="using_restricted",
        display_name="Using Restricted",
        description="Joins on restricted client_id via USING.",
        sql_expression="(SELECT COUNT(*) FROM obs_telemetry.page_events_dedup a JOIN obs_telemetry.page_events_dedup b USING (client_id))",
        source_tables=events,
    )
    outer_shadow = MetricSpec(
        metric_id="metric:test/outer_shadow",
        name="outer_shadow",
        display_name="Outer Shadow",
        description="Outer derived alias must not mask inner real restricted column.",
        sql_expression="(SELECT (SELECT MAX(client_id) FROM obs_telemetry.page_events_dedup) FROM (SELECT 1 AS client_id) d)",
        source_tables=events,
    )
    cte_valid = MetricSpec(
        metric_id="metric:test/cte_valid",
        name="cte_valid",
        display_name="CTE Valid",
        description="Valid CTE metric.",
        sql_expression="(WITH c AS (SELECT 1 AS page_path) SELECT MAX(page_path) FROM c)",
        source_tables=events,
    )

    unused_cte_shadow = MetricSpec(
        metric_id="metric:test/unused_cte_shadow",
        name="unused_cte_shadow",
        display_name="Unused CTE Shadow",
        description="Unused CTE outputting client_id must not mask correlated outer restricted client_id.",
        sql_expression="(WITH used AS (SELECT 1 AS ok), unused AS (SELECT 1 AS client_id) SELECT MAX(client_id) FROM used)",
        source_tables=events,
    )
    unrelated_using_join = MetricSpec(
        metric_id="metric:test/unrelated_using_join",
        name="unrelated_using_join",
        display_name="Unrelated USING Join",
        description="Derived tables joined USING (client_id) then cross-joined with events do not read events.client_id.",
        sql_expression="(SELECT COUNT(*) FROM (SELECT 1 AS client_id) a JOIN (SELECT 1 AS client_id) b USING (client_id) CROSS JOIN obs_telemetry.page_events_dedup)",
        source_tables=events,
    )

    mixed_derived_using = MetricSpec(
        metric_id="metric:test/mixed_derived_using",
        name="mixed_derived_using",
        display_name="Mixed Derived USING",
        description="Derived table supplies the left USING key alongside a contracted real table.",
        sql_expression="(SELECT COUNT(*) FROM obs_telemetry.page_events_dedup e CROSS JOIN (SELECT 1 AS derived_key) a JOIN (SELECT 1 AS derived_key) b USING (derived_key))",
        source_tables=events,
    )
    anon_dup_derived = MetricSpec(
        metric_id="metric:test/anon_dup_derived",
        name="anon_dup_derived",
        display_name="Anon Dup Derived",
        description="Two anonymous derived tables must fail closed per metric without crashing list_metrics.",
        sql_expression="(SELECT 1 FROM (SELECT 1) CROSS JOIN (SELECT 2))",
        source_tables=(),
    )

    assert sem.is_metric_visible(using_restricted, ["group:default/analytics"]) is False
    assert sem.is_metric_visible(outer_shadow, ["group:default/analytics"]) is False
    assert sem.is_metric_visible(unused_cte_shadow, ["group:default/analytics"]) is False
    assert sem.is_metric_visible(cte_valid, ["group:default/analytics"]) is True
    assert sem.is_metric_visible(unrelated_using_join, ["group:default/analytics"]) is True
    assert sem.is_metric_visible(mixed_derived_using, ["group:default/analytics"]) is True
    assert sem.is_metric_visible(anon_dup_derived, ["group:default/analytics"]) is False

    # Verify list_metrics survives a metric whose selected_sources raises OptimizeError.
    cfg_with_bad = replace(cfg, metrics=(*cfg.metrics, anon_dup_derived))
    sem_with_bad = SemanticEngine(cfg_with_bad, PolicyEngine(cfg_with_bad))
    listed_ids = {m["metric_id"] for m in sem_with_bad.list_metrics(["group:default/analytics"])}
    assert "metric:observatory/ai_crawler_request_share" in listed_ids
    assert "metric:test/anon_dup_derived" not in listed_ids


def test_qualified_metric_column_is_checked_against_its_own_source_contract():
    cfg = load_gateway_config(OBS_CONFIG)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))

    # `path` exists on request_activity_daily, NOT on page_events_dedup (which has `page_path`).
    wrong_source = MetricSpec(
        metric_id="metric:test/wrong_qualified",
        name="wrong_qualified",
        display_name="Wrong Qualified",
        description="Qualifies path against page_events_dedup where it is not contracted.",
        sql_expression="COUNT(page_events_dedup.path)",
        source_tables=(
            "acme-observatory.obs_telemetry.page_events_dedup",
            "acme-observatory.obs_curated.request_activity_daily",
        ),
    )
    right_source = replace(wrong_source, sql_expression="COUNT(request_activity_daily.path)")

    assert sem.is_metric_visible(wrong_source, ["group:default/analytics"]) is False
    assert sem.is_metric_visible(right_source, ["group:default/analytics"]) is True


def test_metric_local_unnest_binding_remains_visible():
    cfg = load_gateway_config(OBS_CONFIG)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))

    unnest_metric = MetricSpec(
        metric_id="metric:test/unnest_local",
        name="unnest_local",
        display_name="Unnest Local",
        description="Uses a local UNNEST binding.",
        sql_expression="(SELECT MAX(x) FROM UNNEST([1, 2]) AS x)",
        source_tables=("acme-observatory.obs_telemetry.page_events_dedup",),
    )
    assert sem.is_metric_visible(unnest_metric, ["group:default/analytics"]) is True


def test_using_key_supplied_by_derived_table_does_not_charge_unrelated_contracted_table():
    cfg = load_gateway_config(OBS_CONFIG)
    pe = PolicyEngine(cfg)
    sql = (
        "SELECT a.path "
        "FROM obs_telemetry.page_events_dedup e "
        "CROSS JOIN (SELECT '/docs' AS path) a "
        "JOIN request_activity_daily b USING(path) "
        "WHERE b.observation_date = CURRENT_DATE()"
    )
    check_sql_text(sql)
    ast = analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)
    check_ast_and_policies(ast, cfg, pe, ["group:default/analytics"])


def test_triage_preserves_operator_defined_contract_prefix_rules():
    cfg = load_gateway_config(OBS_CONFIG)
    fb = FeedbackInput(
        feedback_id="fb_a1b2c3d4e5f60099",
        kind="data_gap",
        urgency="normal",
        summary="Operator custom rule named contract.private blocked access.",
        missing_entity="secret_flag",
    )
    tel = TelemetryEvidence(policy_rules_hit=("contract.private",))
    ticket = synthesize_ticket(config=cfg, feedback=fb, telemetry=tel, warehouse_matches=[])
    assert ticket.root_cause == "policy_restricted"

    tel_builtin = TelemetryEvidence(policy_rules_hit=("contract.uncontracted_column",))
    ticket_builtin = synthesize_ticket(config=cfg, feedback=fb, telemetry=tel_builtin, warehouse_matches=[])
    assert ticket_builtin.root_cause != "policy_restricted"


def test_timeout_error_does_not_promise_bigquery_job_stopped_when_cancel_fails():
    cfg = load_gateway_config(OBS_CONFIG)

    class _CancelFailBQ:
        def query(self, sql: str, job_config=None):
            if job_config and getattr(job_config, "dry_run", False):
                return SimpleNamespace(
                    statement_type="SELECT",
                    referenced_tables=[
                        SimpleNamespace(
                            project="acme-observatory",
                            dataset_id="obs_curated",
                            table_id="request_activity_daily",
                        )
                    ],
                    total_bytes_processed=1024,
                    _properties={"statistics": {"query": {"referencedRoutines": []}}},
                )

            class _Job:
                job_id = "job_timeout_fail_cancel"

                def result(self, **kwargs):
                    raise TimeoutError("timed out")

                def cancel(self):
                    raise RuntimeError("cancel rpc failed")

            return _Job()

    rt = GatewayRuntime(cfg, bq_client=_CancelFailBQ())
    with pytest.raises(ToolError) as exc_info:
        rt.run_query(
            "SELECT COUNT(*) AS n FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01'"
        )
    msg = str(exc_info.value)
    assert "cancellation failed" in msg
    assert "stops at BigQuery's" not in msg


@pytest.mark.parametrize("bad_token", ["bad,token", "bad token", "bad;token", "bad\"token", "bad\ntoken"])
def test_bearer_token_enforces_rfc6750_b64token_grammar(bad_token: str):
    with pytest.raises(ValueError) as exc_info:
        parse_keys_json(json.dumps({"local": bad_token}), ("group:default/analytics",))
    assert "local" in str(exc_info.value)
    assert bad_token not in str(exc_info.value)
