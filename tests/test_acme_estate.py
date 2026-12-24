import dataclasses
import json
import re
from pathlib import Path
from zipfile import ZipFile

import jsonschema
import pytest
import yaml

from refdesk import spec as spec_mod
from refdesk.cli import _read_feedback_json, main
from refdesk.config import load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.shipped import load_shipped
from refdesk.triage import ColumnLocation, synthesize_ticket

ROOT = Path(__file__).resolve().parents[1]
ESTATE = ROOT / "examples" / "acme-commerce"
GATEWAY = ESTATE / "gateway.yaml"
FEEDBACK = ESTATE / "sample_feedback_discount_code.json"
EVENTS = "staging.customer_events"
PERSONAL_DATA_RULE = "global.personal_data_restricted"


def run_cli(command, *args):
    with pytest.raises(SystemExit) as result:
        main([command, "--config", str(GATEWAY), *args])
    return result.value.code


def read_schema(name):
    return json.loads((ROOT / "schemas" / f"{name}.v1.schema.json").read_text(encoding="utf-8"))


def test_load_acme_stringline_catalog():
    config = load_gateway_config(GATEWAY)
    assert config.org == "acme"
    assert {table.fq_name for table in config.tables} == {
        "acme-analytics.curated_mart.orders_daily",
        "acme-analytics.curated_mart.web_sessions_daily",
        "acme-analytics.staging.customer_events",
    }
    assert {concept.concept_id for concept in config.concepts} == {
        "concept:commerce/net_revenue", "concept:commerce/session",
    }
    assert all(concept.agent_rules and concept.not_to_be_confused_with for concept in config.concepts)
    assert PERSONAL_DATA_RULE in {policy.rule_id for policy in config.policies}

    metrics = {metric.name for metric in config.metrics}
    assert metrics == {"net_revenue", "aov", "conversion_rate"}
    semantic = SemanticEngine(config, PolicyEngine(config))
    assert {metric["name"] for metric in semantic.list_metrics(["group:default/marketing"])} == metrics
    conv = semantic.get_metric_detail("conversion_rate", ["group:default/marketing"])
    assert conv is not None
    assert "COALESCE(SUM(orders_daily.orders), 0)" in conv["canonical_sql"]


@pytest.mark.parametrize(
    "group,sql,error,rule",
    [
        ("marketing", "SELECT orders FROM orders_daily WHERE order_date BETWEEN DATE '2026-01-01' AND DATE '2026-03-31'", None, None),
        ("marketing", "SELECT sessions FROM web_sessions_daily", None, None),
        ("marketing", f"SELECT event_name FROM {EVENTS}", "policy_denied", "policy.default_deny"),
        ("analytics", f"SELECT event_name FROM {EVENTS}", None, None),
        ("analytics", f"SELECT customer_email FROM {EVENTS}", "policy_denied", PERSONAL_DATA_RULE),
        ("analytics", f"SELECT customer_id FROM {EVENTS}", "policy_denied", PERSONAL_DATA_RULE),
        ("analytics", f"SELECT * FROM {EVENTS}", "select_star_restricted", PERSONAL_DATA_RULE),
        ("privacy", f"SELECT customer_email FROM {EVENTS}", None, None),
        ("marketing", "SELECT orders FROM orders_daily WHERE order_date >= DATE '2020-01-01'", "partition_span_exceeded", None),
        ("marketing", "SELECT orders FROM orders_daily WHERE order_date BETWEEN DATE '2026-01-01' AND DATE '2026-04-01'", "partition_span_exceeded", None),
    ],
)
def test_acme_check_query(group, sql, error, rule, capsys):
    status = run_cli("check-query", "--groups", f"group:default/{group}", "--sql", sql)
    result = json.loads(capsys.readouterr().out)
    if error is None:
        assert status == 0
        assert result["status"] == "allowed_local_guards"
    else:
        assert status == 1
        assert (result["error_class"], result["policy_rule"]) == (error, rule)


def test_acme_export_skill_zip(tmp_path):
    archive_path = tmp_path / "acme-skill.zip"
    assert run_cli("export-skill", "--groups", "group:default/marketing", "--zip", str(archive_path)) == 0
    with ZipFile(archive_path) as archive:
        member, = archive.namelist()
        assert member.endswith("/SKILL.md")
        skill = archive.read(member).decode("utf-8")
    assert all(f"metric:commerce/{metric}" in skill for metric in ("net_revenue", "aov", "conversion_rate"))
    assert "customer_events" not in skill


def test_acme_synthesize_ticket_with_upstream_match():
    event = json.loads(FEEDBACK.read_text(encoding="utf-8"))
    jsonschema.validate(event, read_schema("feedback"))
    feedback, telemetry = _read_feedback_json(str(FEEDBACK))
    assert (feedback.goal, feedback.impact) == ("Q4 promo margin analysis", "blocked")
    ticket = synthesize_ticket(
        config=load_gateway_config(GATEWAY),
        feedback=feedback,
        telemetry=telemetry,
        warehouse_matches=[
            ColumnLocation("acme-analytics", "staging", "customer_events", "discount_code", "STRING", "staging"),
        ],
    )
    assert ticket.root_cause == "unexposed_existing_column"
    jsonschema.validate(ticket.to_dict(), read_schema("ticket"))


MARKETING = ("group:default/marketing",)
DISCOUNT_CODE = (
    '      - {name: discount_code, logicalType: string, physicalType: STRING, description: "Discount code.",\n'
    "         customProperties: [{property: personalData, value: none, vendor: acme}]}\n"
)


def _estate_with_discount_code(tmp_path, column=DISCOUNT_CODE):
    """A copy of the Acme estate whose orders_daily contract exposes `column` (discount_code): the ticket, delivered."""
    import shutil

    root = tmp_path / "acme"
    shutil.copytree(ESTATE, root)
    contract = root / "contracts" / "commerce" / "orders_daily.odcs.yaml"
    contract.write_text(contract.read_text(encoding="utf-8") + column, encoding="utf-8")
    return load_gateway_config(root / "gateway.yaml")


def _gateway_accepts(config, sql, groups=MARKETING):
    """Layers 1-3 as `refdesk check-query` and `run_query` run them; raises QueryRejected otherwise."""
    from refdesk.query_guard import analyze_sql_ast, check_ast_and_policies, check_sql_text

    check_sql_text(sql, max_chars=config.limits.max_sql_chars)
    facts = analyze_sql_ast(sql, config.data_project, config.default_dataset)
    check_ast_and_policies(facts, config, PolicyEngine(config), groups)
    return facts


@pytest.mark.parametrize("match", [
    ColumnLocation("acme-analytics", "staging", "customer_events", "discount_code", "STRING", "staging"),
    ColumnLocation("acme-analytics", "curated_mart", "orders_daily", "discount_code", "STRING", "curated"),
], ids=["upstream_model_change", "contract_only_change"])
def test_the_discount_code_ticket_acceptance_sql_passes_once_its_change_ships(tmp_path, match):
    from refdesk.query_guard import QueryRejected

    feedback, telemetry = _read_feedback_json(str(FEEDBACK))
    ticket = synthesize_ticket(
        config=load_gateway_config(GATEWAY), feedback=feedback, telemetry=telemetry, warehouse_matches=[match],
    )
    assert ticket.root_cause == "unexposed_existing_column"
    assert "WHERE `order_date` BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE()\n" in ticket.acceptance_sql
    # Before the change ships the column is refused as uncontracted, not for a missing partition filter...
    with pytest.raises(QueryRejected) as before:
        _gateway_accepts(load_gateway_config(GATEWAY), ticket.acceptance_sql)
    assert before.value.error_class == "uncontracted_column"
    # ...and once the contract exposes discount_code, the ticket's own acceptance SQL passes as the requester.
    facts = _gateway_accepts(_estate_with_discount_code(tmp_path), ticket.acceptance_sql)
    assert "discount_code" in facts.referenced_columns and facts.has_date_filter
    # The requester's grain reaches the engineer.
    assert ticket.demand_evidence["suggested_grain"] == feedback.suggested_grain
    assert "- **Suggested grain:** One row per order date, channel, country and discount code" in ticket.to_markdown()
    jsonschema.validate(ticket.to_dict(), read_schema("ticket"))


def test_metric_acceptance_sql_cannot_pass_before_the_metric_exists():
    from refdesk.query_guard import QueryRejected
    from refdesk.triage import FeedbackInput, TelemetryEvidence

    config = load_gateway_config(GATEWAY)
    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="missing_metric", urgency="normal",
        summary="We need a promo uplift metric.", stuck_metric="promo uplift",
        related_tables=("curated_mart.orders_daily",),
    )
    ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=[])
    assert ticket.root_cause == "missing_metric_definition"
    assert 'get_metric("promo_uplift")' in ticket.acceptance_sql
    with pytest.raises(QueryRejected):  # the placeholders do not parse: nothing passes until the formula is filled in
        _gateway_accepts(config, ticket.acceptance_sql)
    # With the canonical formula filled in, the same query runs within the partition guard.
    filled = ticket.acceptance_sql.replace(
        "SAFE_DIVIDE(SUM(<numerator>), SUM(<denominator>))", "SAFE_DIVIDE(SUM(net_revenue_eur), SUM(orders))")
    _gateway_accepts(config, filled)


def test_schema_ambiguity_acceptance_sql_reads_only_permitted_columns_within_the_partition_guard():
    from refdesk.triage import FeedbackInput, TelemetryEvidence

    config = load_gateway_config(GATEWAY)
    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="wrong_number", urgency="normal",
        summary="net revenue looks off", missing_entity="net_revenue_eur", related_tables=("curated_mart.orders_daily",),
    )
    match = ColumnLocation("acme-analytics", "curated_mart", "orders_daily", "net_revenue_eur", "NUMERIC", "curated")
    ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=[match])
    assert ticket.root_cause == "schema_or_skill_ambiguity"
    assert "SELECT *" not in ticket.acceptance_sql
    _gateway_accepts(config, ticket.acceptance_sql)


@pytest.mark.parametrize("kind", ["GEOGRAPHY", "JSON"])
def test_contract_only_acceptance_sql_is_a_plain_projection_every_column_type_allows(tmp_path, kind):
    """BigQuery can select a GEOGRAPHY or JSON column but not GROUP BY it, so the check never groups."""
    from refdesk.triage import FeedbackInput, TelemetryEvidence

    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="data_gap", urgency="normal", summary="We need the delivery area.",
        missing_entity="delivery_area", related_tables=("curated_mart.orders_daily",),
    )
    match = ColumnLocation("acme-analytics", "curated_mart", "orders_daily", "delivery_area", kind, "curated")
    ticket = synthesize_ticket(
        config=load_gateway_config(GATEWAY), feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=[match],
    )
    assert ticket.root_cause == "unexposed_existing_column"
    assert ticket.acceptance_sql == (
        "SELECT `delivery_area`\n"
        "FROM `acme-analytics.curated_mart.orders_daily`\n"
        "WHERE `order_date` BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE()\n"
        "LIMIT 20"
    )
    delivered = _estate_with_discount_code(
        tmp_path,
        f'      - {{name: delivery_area, logicalType: object, physicalType: {kind}, description: "Area.",\n'
        "         customProperties: [{property: personalData, value: none, vendor: acme}]}\n",
    )
    _gateway_accepts(delivered, ticket.acceptance_sql)


STANDALONE = ROOT / "examples" / "standalone" / "gateway.yaml"
ANALYTICS = ("group:default/analytics",)


def _orders_daily(tmp_path, partition, kind, extra=(), span=None, listed=True, others=True):
    """examples/standalone with orders_daily partitioned on column `partition` of contract type `kind` (None: untyped),
    left out of the column contract unless `listed`, its other contract columns unless `others`, `extra` (name, type)
    columns and an optional `max_partition_span_days`. Its executable metric is dropped, since it is bounded on
    order_date."""
    doc = yaml.safe_load(STANDALONE.read_text(encoding="utf-8"))
    doc.pop("metrics")
    table = doc["tables"][0]
    table["partition_field"] = partition
    table["columns"] = [
        *(c for c in table["columns"] if others and c["name"] != "order_date"),
        *([{"name": partition, "personal_data": "none", **({"type": kind} if kind else {})}] if listed else []),
        *({"name": name, "type": type_, "personal_data": "none"} for name, type_ in extra),
    ]
    if span:
        doc["bigquery"]["limits"]["max_partition_span_days"] = span
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return load_gateway_config(path)


def _ambiguity_ticket(config, column="net_revenue_eur"):
    from refdesk.triage import FeedbackInput, TelemetryEvidence

    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="wrong_number", urgency="normal", summary="The numbers look off.",
        missing_entity=column, related_tables=("curated.orders_daily",),
    )
    match = ColumnLocation("acme-dwh", "curated", "orders_daily", column, "NUMERIC", "curated")
    ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=[match])
    assert ticket.root_cause == "schema_or_skill_ambiguity"
    return ticket


@pytest.mark.parametrize(("kind", "bound"), [
    (None, "BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL {n} DAY) AND CURRENT_DATE()"),
    ("DATE", "BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL {n} DAY) AND CURRENT_DATE()"),
    # BigQuery does not coerce DATE to TIMESTAMP, so a DATE bound on a TIMESTAMP column fails the dry run.
    ("TIMESTAMP", "BETWEEN CAST(DATE_SUB(CURRENT_DATE(), INTERVAL {n} DAY) AS TIMESTAMP) AND CURRENT_TIMESTAMP()"),
    ("timestamp", "BETWEEN CAST(DATE_SUB(CURRENT_DATE(), INTERVAL {n} DAY) AS TIMESTAMP) AND CURRENT_TIMESTAMP()"),
    ("DATETIME", "BETWEEN CAST(DATE_SUB(CURRENT_DATE(), INTERVAL {n} DAY) AS DATETIME) AND CURRENT_DATETIME()"),
])
@pytest.mark.parametrize("span", [None, 7, 3, 1])
def test_acceptance_sql_bounds_the_partition_with_values_of_its_contracted_type(tmp_path, kind, bound, span):
    config = _orders_daily(tmp_path, "order_date", kind, span=span)
    sql = _ambiguity_ticket(config).acceptance_sql
    assert f"WHERE `order_date` {bound.format(n=min(7, span or 7) - 1)}\n" in sql
    # The gateway's own partition guard (Layers 1-3, with any span cap) accepts it.
    assert _gateway_accepts(config, sql, ANALYTICS).has_date_filter


# A fixed clock at midday UTC, for evaluating a generated bound outside BigQuery.
_MIDDAY = {"CURRENT_DATE()": "DATE '2026-12-22'", "CURRENT_TIMESTAMP()": "TIMESTAMP '2026-12-22 12:00:00+00'",
           "CURRENT_DATETIME()": "DATETIME '2026-12-22 12:00:00'"}


@pytest.mark.parametrize(("kind", "duckdb_type"), [("TIMESTAMP", "TIMESTAMPTZ"), ("DATETIME", "TIMESTAMP")])
def test_a_one_day_span_reads_all_of_today_from_midnight_utc(tmp_path, kind, duckdb_type):
    """With max_partition_span_days: 1 the range starts at midnight UTC, not at the current instant: at midday it still
    matches the UTC-midnight ingestion partition and rows from earlier today. DuckDB evaluates the bound."""
    import duckdb
    import sqlglot

    config = _orders_daily(tmp_path, "order_date", kind, span=1)
    sql = _ambiguity_ticket(config).acceptance_sql
    condition = re.search(r"\nWHERE (.+)\n", sql).group(1)
    for call, value in _MIDDAY.items():
        condition = condition.replace(call, value)
    db = duckdb.connect()
    db.execute("SET TimeZone = 'UTC'")
    db.execute(f"CREATE TABLE orders_daily (order_date {duckdb_type})")
    db.execute("INSERT INTO orders_daily VALUES ('2026-12-21 23:59:59'), ('2026-12-22 00:00:00'), "
               "('2026-12-22 09:30:00'), ('2026-12-22 12:00:00')")
    query = sqlglot.transpile(f"SELECT order_date FROM orders_daily WHERE {condition} ORDER BY 1",
                              read="bigquery", write="duckdb")[0]
    matched = [str(value)[:19] for value, in db.execute(query).fetchall()]
    assert matched == ["2026-12-22 00:00:00", "2026-12-22 09:30:00", "2026-12-22 12:00:00"]
    assert _gateway_accepts(config, sql, ANALYTICS).has_date_filter


@pytest.mark.parametrize(("partition", "bound"), [
    ("_PARTITIONTIME", "CAST(DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AS TIMESTAMP) AND CURRENT_TIMESTAMP()"),
    ("_PARTITIONDATE", "DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE()"),
])
def test_ingestion_time_pseudo_columns_get_bounds_of_their_fixed_type(partition, bound):
    from refdesk.config import QueryLimits, TableSpec
    from refdesk.triage import _partition_filter

    spec = TableSpec(dataset_id="curated.events", project="acme-dwh", dataset="curated", table="events",
                     partition_field=partition, require_partition_filter=True)
    config = dataclasses.replace(load_gateway_config(STANDALONE), limits=QueryLimits())
    assert _partition_filter(spec, config) == f"`{partition}` BETWEEN {bound}"


@pytest.mark.parametrize("kind", ["INT64", "integer"])
def test_an_integer_range_partition_gets_placeholders_instead_of_date_bounds(tmp_path, kind):
    from refdesk.query_guard import QueryRejected

    config = _orders_daily(tmp_path, "customer_bucket", kind)
    sql = _ambiguity_ticket(config).acceptance_sql
    assert ("WHERE `customer_bucket` BETWEEN <min_partition_int> AND <max_partition_int> "
            "/* replace with a valid INT64 partition range */\n") in sql
    assert "CURRENT_DATE" not in sql and not sql.startswith("--")
    with pytest.raises(QueryRejected):  # nothing passes until the engineer supplies the range
        _gateway_accepts(config, sql, ANALYTICS)
    _gateway_accepts(config, sql.replace("<min_partition_int>", "0").replace("<max_partition_int>", "99"), ANALYTICS)


def test_an_integer_range_partition_under_a_day_span_cap_says_why_the_gateway_refuses_it(tmp_path):
    from refdesk.query_guard import QueryRejected

    config = _orders_daily(tmp_path, "customer_bucket", "INT64", span=7)
    sql = _ambiguity_ticket(config).acceptance_sql
    assert sql.startswith(
        "-- bigquery.limits.max_partition_span_days evaluates only date and time partition bounds, so Refdesk\n"
        "-- refuses this integer-range filter whatever range it covers: run this check directly in BigQuery, or\n"
        "-- through a Refdesk gateway without a day-span cap.\n"
        "SELECT ")
    with pytest.raises(QueryRejected) as refused:  # even with a valid range filled in
        _gateway_accepts(config, sql.replace("<min_partition_int>", "0").replace("<max_partition_int>", "99"), ANALYTICS)
    assert refused.value.error_class == "partition_span_exceeded"


def test_an_ingestion_time_partition_the_contract_does_not_list_is_named_as_a_prerequisite(tmp_path):
    from refdesk.query_guard import QueryRejected

    config = _orders_daily(tmp_path, "_PARTITIONTIME", None, listed=False)
    sql = _ambiguity_ticket(config).acceptance_sql
    assert sql.startswith(
        "-- Prerequisite: add _PARTITIONTIME to the column contract of curated.orders_daily. Refdesk refuses a column\n"
        "-- the contract does not list, ingestion-time pseudo-columns included, so this check fails through Refdesk\n"
        "-- until then.\n"
        "SELECT ")
    with pytest.raises(QueryRejected) as refused:  # the reason the ticket gives
        _gateway_accepts(config, sql, ANALYTICS)
    assert refused.value.error_class == "uncontracted_column"
    assert refused.value.denied_resource.lower() == "curated.orders_daily._partitiontime"


@pytest.mark.parametrize("span", [None, 1])
@pytest.mark.parametrize("partition", ["_PARTITIONTIME", "_PARTITIONDATE"])
def test_an_ingestion_time_partition_the_contract_lists_passes_the_gateway(tmp_path, partition, span):
    config = _orders_daily(tmp_path, partition, None, span=span)
    sql = _ambiguity_ticket(config).acceptance_sql
    # No prerequisite, and the pseudo-column is not projected: BigQuery selects one only under an alias.
    assert sql.startswith("SELECT `orders`, `sessions`, `net_revenue_eur`\n")
    assert f"WHERE `{partition}` BETWEEN " in sql
    assert _gateway_accepts(config, sql, ANALYTICS).has_date_filter


@pytest.mark.parametrize(("partition", "alias"), [("_PARTITIONTIME", "partition_time"), ("_PARTITIONDATE", "partition_date")])
def test_a_pseudo_column_that_is_the_only_readable_one_is_selected_under_an_alias_never_star(tmp_path, partition, alias):
    """The gateway refuses `SELECT *` on a contracted table, and BigQuery selects a pseudo-column only under an alias."""
    config = _orders_daily(tmp_path, partition, None, others=False)
    sql = _ambiguity_ticket(config, column=partition).acceptance_sql
    assert sql.startswith(f"SELECT `{partition}` AS {alias}\nFROM `acme-dwh.curated.orders_daily`\nWHERE `{partition}` BETWEEN ")
    assert "*" not in sql
    assert _gateway_accepts(config, sql, ANALYTICS).has_date_filter


def test_a_contract_with_no_readable_column_selects_a_constant_never_star(tmp_path):
    from refdesk.triage import _readable_columns

    doc = yaml.safe_load(STANDALONE.read_text(encoding="utf-8"))
    doc.pop("metrics")
    table = doc["tables"][0]
    table["require_partition_filter"] = False
    table["columns"] = [c for c in table["columns"] if c["name"] == "buyer_email_hash"]  # personal data: forbidden
    (tmp_path / "gateway.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    config = load_gateway_config(tmp_path / "gateway.yaml")
    spec = config.tables[0]
    columns = _readable_columns(spec, PolicyEngine(config), ANALYTICS)
    assert columns == "1 AS row_present"
    _gateway_accepts(config, f"SELECT {columns}\nFROM `{spec.fq_name}`\nLIMIT 10", ANALYTICS)


@pytest.mark.parametrize(("entity", "column"), [
    ("group", "`group`"),
    ("orders_daily.customer_group", "orders_daily.customer_group"),  # a dotted or free-text label is left as written
])
def test_missing_source_data_acceptance_sql_quotes_a_single_column_name(tmp_path, entity, column):
    from refdesk.triage import FeedbackInput, TelemetryEvidence

    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="data_gap", urgency="normal", summary="We need the customer group.",
        missing_entity=entity, related_tables=("curated.orders_daily",),
    )
    config = _orders_daily(tmp_path, "order_date", "DATE", span=7)
    ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=[])
    assert ticket.root_cause == "missing_source_data"
    assert ticket.acceptance_sql == (
        f"SELECT {column}\n"
        "FROM `acme-dwh.curated.orders_daily`\n"
        f"WHERE `order_date` BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE() AND {column} IS NOT NULL\n"
        "LIMIT 10"
    )
    if entity == "group":  # once ingestion lands the column and the contract lists it, the check passes the gateway
        delivered = _orders_daily(tmp_path, "order_date", "DATE", extra=(("group", "STRING"),), span=7)
        assert "group" in _gateway_accepts(delivered, ticket.acceptance_sql, ANALYTICS).referenced_columns


def test_acceptance_sql_quotes_reserved_word_columns_and_partition(tmp_path):
    config = _orders_daily(tmp_path, "select", "DATE", extra=(("group", "STRING"), ("order", "INT64")), span=7)
    sql = _ambiguity_ticket(config, column="group").acceptance_sql
    assert sql.startswith("SELECT `orders`, `sessions`, `net_revenue_eur`, `select`, `group`, `order`\n")
    assert "WHERE `select` BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE()\n" in sql
    facts = _gateway_accepts(config, sql, ANALYTICS)
    assert {"select", "group", "order"} <= set(facts.referenced_columns)


@pytest.mark.parametrize(("name", "alias"), [
    ("7 day retention", "7_day_retention"),
    ("order", "order"),
    ("???", "metric_value"),
])
def test_metric_acceptance_sql_alias_parses_for_any_metric_name(name, alias):
    from refdesk.triage import FeedbackInput, TelemetryEvidence

    config = load_gateway_config(GATEWAY)
    feedback = FeedbackInput(
        feedback_id="fb_0123456789abcdef", kind="missing_metric", urgency="normal",
        summary="We need this metric.", stuck_metric=name, related_tables=("curated_mart.orders_daily",),
    )
    ticket = synthesize_ticket(config=config, feedback=feedback, telemetry=TelemetryEvidence(), warehouse_matches=[])
    assert ticket.root_cause == "missing_metric_definition"
    assert f'get_metric("{alias}")' in ticket.acceptance_sql
    assert f"AS `{alias}`\n" in ticket.acceptance_sql
    filled = ticket.acceptance_sql.replace(
        "SAFE_DIVIDE(SUM(<numerator>), SUM(<denominator>))", "SAFE_DIVIDE(SUM(net_revenue_eur), SUM(orders))")
    _gateway_accepts(config, filled)


def test_acme_synth_ticket_runs_offline(capsys):
    assert run_cli("synth-ticket", "--feedback-json", str(FEEDBACK), "--format", "json") == 0
    ticket = json.loads(capsys.readouterr().out)
    jsonschema.validate(ticket, read_schema("ticket"))


def test_acme_demand_and_whats_new_settings():
    config = load_gateway_config(GATEWAY)
    assert config.demand.issue_repo == "acme/commerce-estate"
    assert config.demand.auto_factory_ready is False
    assert config.demand.allow_expose_columns == ("discount_code",)
    assert (config.whats_new.max_age_days, config.whats_new.max_entries) == (14, 5)


def test_acme_shipped_yaml_is_valid_and_names_real_targets():
    raw = yaml.safe_load((ESTATE / "shipped.yaml").read_text(encoding="utf-8"))
    jsonschema.validate(raw, read_schema("shipped"))
    config = load_gateway_config(GATEWAY)
    entries = load_shipped(ESTATE / "shipped.yaml")
    assert config.shipped == entries and len(entries) == 2
    tables = {f"{t.dataset}.{t.table}": t for t in config.tables}
    metrics = {metric.name for metric in config.metrics}
    for entry in entries:
        assert set(entry.tables) <= set(tables)
        if entry.change_type == "expose_existing_column":
            assert entry.id == spec_mod.cluster_key(f"column:{entry.tables[0]}.{entry.column}")
            assert entry.column in {c.name for c in tables[entry.tables[0]].columns}
        else:
            assert entry.change_type == "add_canonical_metric"
            assert entry.id == spec_mod.cluster_key(f"metric:{entry.metric}")
            assert entry.metric in metrics


def test_acme_discount_code_on_orders_daily_is_tier_a_with_a_probe():
    config = load_gateway_config(GATEWAY)
    target = "curated_mart.orders_daily.discount_code"
    cluster = spec_mod.ClusterEvidence(
        cluster_key=spec_mod.cluster_key(f"column:{target}"), demand_type="column", target=target,
        feedback_ids=("fb_cac4e9037251d8b6",), distinct_actors_28d=4,
    )
    probe = spec_mod.ColumnProbe(probed=True, columns=(
        spec_mod.ProbedColumn("acme-analytics", "curated_mart", "orders_daily", "discount_code", "STRING", ()),
    ))
    spec = spec_mod.build_spec(cluster, config, probe=probe)
    assert spec["cluster_key"] == "dc_434e31678e645ee0"
    assert spec["risk_tier"] == spec_mod.TIER_A, spec["tier_reasons"]
    assert spec["change_type"] == "expose_existing_column"
    assert spec_mod.check_spec_pre(spec, config, probe=probe) == []
    assert spec_mod.build_spec(cluster, config)["risk_tier"] == spec_mod.TIER_B  # no probe, no Tier A


# --- export-skill without --groups ---------------------------------------------------------------------------------

UNSCOPED_WARNING = "Warning: no --groups given"


def _skill_from(archive_path: Path) -> str:
    with ZipFile(archive_path) as archive:
        (member,) = archive.namelist()
        return archive.read(member).decode("utf-8")


@pytest.mark.parametrize("output", ["stdout", "out", "zip"])
def test_export_skill_without_groups_warns_on_stderr_and_keeps_the_output(output, tmp_path, capsys):
    config = load_gateway_config(GATEWAY)
    expected = SemanticEngine(config, PolicyEngine(config)).export_claude_skill(actor_groups=None)
    target = tmp_path / ("skill.zip" if output == "zip" else "SKILL.md")
    assert run_cli("export-skill", *({"stdout": (), "out": ("--out", str(target)), "zip": ("--zip", str(target))}[output])) == 0
    captured = capsys.readouterr()
    assert captured.err.startswith(UNSCOPED_WARNING) and "--groups" in captured.err
    assert UNSCOPED_WARNING not in captured.out
    if output == "stdout":
        assert captured.out == expected + "\n"
    elif output == "out":
        assert target.read_text(encoding="utf-8") == expected
    else:
        assert _skill_from(target) == expected


@pytest.mark.parametrize("groups", ["group:default/marketing", ""])
def test_export_skill_with_groups_stays_scoped_and_quiet(groups, tmp_path, capsys):
    config = load_gateway_config(GATEWAY)
    semantic = SemanticEngine(config, PolicyEngine(config))
    expected = semantic.export_claude_skill(actor_groups=tuple(g for g in groups.split(",") if g))
    archive_path = tmp_path / "skill.zip"
    assert run_cli("export-skill", "--groups", groups, "--zip", str(archive_path)) == 0
    assert capsys.readouterr().err == ""
    assert _skill_from(archive_path) == expected
    if not groups:
        # An explicitly empty group list is scoped to nothing, never the unscoped catalog.
        assert expected != semantic.export_claude_skill(actor_groups=None)
        assert "metric:commerce/net_revenue" not in expected


def test_export_skill_without_policies_needs_no_warning(monkeypatch, capsys):
    from dataclasses import replace

    config = replace(load_gateway_config(GATEWAY), policies=())
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _, **__: config)
    assert run_cli("export-skill") == 0
    assert capsys.readouterr().err == ""
