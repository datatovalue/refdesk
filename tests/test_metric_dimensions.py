"""run_metric dimensions (0.4): `semantic_type`/`semanticType` and `enum` loading, dimension eligibility, `filters`,
`group_by`, `date_grain` and `max_rows`, typed query parameters, and what each caller is told about dimensions.

Golden values are computed independently from the seeded eval warehouse's raw rows, never read back from the code under
test. Every new name is looked up inside the test, so each test fails on its own on a gateway without these features.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
import logging
import re
from collections import defaultdict
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest
import yaml
from google.cloud import bigquery
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient
from test_mcp_scoping import ORDERS_REF, VERSIONS, Wire
from test_server_and_triage import FakeBQClient

import refdesk.server
from evals.warehouse.catalog import materialize_estate
from evals.warehouse.client import LocalBigQueryClient
from refdesk import cli, query_guard, telemetry
from refdesk.auth import current_actor_groups
from refdesk.config import ColumnSpec, GatewayConfig, PolicyRule, TableSpec, load_gateway_config
from refdesk.server import GatewayRuntime, build_asgi_app

ROOT = Path(__file__).resolve().parents[1]
UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 15, 5, 30, tzinfo=UTC)
MARKETING, FINANCE = ("group:default/marketing",), ("group:default/finance",)
NOV = ("2026-11-01", "2026-11-30")
ORDERS = "acme-analytics.curated_mart.orders_daily"
ACME = load_gateway_config(ROOT / "examples" / "acme-commerce" / "gateway.yaml")
STANDALONE_YAML = (ROOT / "examples" / "standalone" / "gateway.yaml").read_text(encoding="utf-8")
NO_MATCH = "No rows matched the filter(s) and date range; check filter values and letter case."
TEL_SCHEMA = json.loads((ROOT / "schemas" / "telemetry.v1.schema.json").read_text(encoding="utf-8"))
KEYS = {"alpha": "test-key-metric-dimensions-alpha-0123"}
KEYS_JSON = json.dumps({"alpha": {"key": KEYS["alpha"], "groups": list(MARKETING)}})


# --- Fixtures and helpers -----------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    return load_gateway_config(materialize_estate(tmp_path_factory.mktemp("materialised") / "estate", NOW))


@pytest.fixture(scope="module")
def warehouse():
    client = LocalBigQueryClient(now_utc=NOW)
    yield client
    client.close()


class Recording:
    """The warehouse, recording every SQL text and job config sent to it (dry runs included)."""

    def __init__(self, inner):
        self.inner, self.sent = inner, []

    def query(self, sql, job_config=None):
        self.sent.append((sql, job_config))
        return self.inner.query(sql, job_config=job_config)

    def __getattr__(self, name):
        return getattr(self.inner, name)


@pytest.fixture
def wh(warehouse, monkeypatch):
    class Frozen(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)

    monkeypatch.setattr(refdesk.server, "datetime", Frozen)
    warehouse.clear_query_cache()
    yield Recording(warehouse)
    warehouse.clear_query_cache()


@pytest.fixture
def events():
    captured: list[dict] = []

    class _Capture(logging.Handler):
        def emit(self, record):
            message = record.getMessage()
            if message.startswith("{"):
                captured.append(json.loads(message))

    logger = logging.getLogger(telemetry.LOGGER_NAME)
    handler, old_level = _Capture(level=logging.INFO), logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    yield captured
    logger.removeHandler(handler)
    logger.setLevel(old_level)


def columns_changed(cfg: GatewayConfig, fq_name: str, **changes: dict) -> GatewayConfig:
    """`cfg` with columns of table `fq_name` changed: `channel={"semantic_type": "dimension"}`."""
    def table(t: TableSpec) -> TableSpec:
        if t.fq_name != fq_name:
            return t
        return dataclasses.replace(t, columns=tuple(
            dataclasses.replace(c, **changes[c.name]) if c.name in changes else c for c in t.columns
        ))
    return dataclasses.replace(cfg, tables=tuple(table(t) for t in cfg.tables))


DIM = {"semantic_type": "dimension"}


def with_dimensions(cfg: GatewayConfig, *policies: PolicyRule, **changes: dict) -> GatewayConfig:
    """`cfg` with net_revenue executable on order_date, orders_daily's channel and country dimensions (plus `changes`),
    telemetry on and the extra `policies`."""
    cfg = columns_changed(cfg, ORDERS, **{"channel": DIM, "country": DIM, **changes})
    metrics = tuple(
        dataclasses.replace(m, executable=True, date_field="order_date") if m.name == "net_revenue" else m
        for m in cfg.metrics
    )
    return dataclasses.replace(
        cfg, metrics=metrics, policies=(*cfg.policies, *policies),
        telemetry=dataclasses.replace(cfg.telemetry, enabled=True),
    )


def forbid(groups: tuple[str, ...], *columns: str) -> PolicyRule:
    return PolicyRule(
        rule_id="test.orders_columns_hidden", effect="forbid", resource_kind="column",
        resource_id="dataset:commerce/orders_daily", principal_groups=groups, column_names=columns,
    )


def as_groups(groups, fn, *args, **kwargs):
    token = current_actor_groups.set(groups)
    try:
        return fn(*args, **kwargs)
    finally:
        current_actor_groups.reset(token)


def refusal(fn, *args, groups=FINANCE, **kwargs) -> str:
    with pytest.raises(ToolError) as caught:
        as_groups(groups, fn, *args, **kwargs)
    return str(caught.value)


def valid_telemetry(events: list[dict]) -> None:
    validator = jsonschema.Draft202012Validator(TEL_SCHEMA)
    for event in events:
        validator.validate({"logger": telemetry.LOGGER_NAME, "severity": "INFO", **event})


def order_rows(client, start: str, end: str) -> list[dict]:
    sql = (
        f"SELECT order_date, channel, country, net_revenue_eur FROM `{ORDERS}` "
        f"WHERE order_date BETWEEN DATE '{start}' AND DATE '{end}'"
    )
    return [dict(row) for row in client.query(sql).result()]


def total(rows) -> Decimal:
    return sum((Decimal(r["net_revenue_eur"]) for r in rows), Decimal(0))


def orders_table(cfg: GatewayConfig) -> TableSpec:
    (table,) = [t for t in cfg.tables if t.fq_name == ORDERS]
    return table


def dim(name: str, data_type: str = "STRING", **fields) -> ColumnSpec:
    return ColumnSpec(name=name, data_type=data_type, personal_data="none", semantic_type="dimension", **fields)


def compiled_stub(name: str = "net_revenue"):
    """What `metric_request` reads of an ExecutableMetric: the metric's name, for its messages."""
    return SimpleNamespace(metric=SimpleNamespace(name=name))


# --- Loading ------------------------------------------------------------------------------------------------------

def test_column_semantic_type_and_enum_are_validated_and_normalised():
    plain = ColumnSpec(name="c", data_type="STRING")
    assert (plain.semantic_type, plain.enum_values) == ("column", ())
    assert ColumnSpec(name="c", semantic_type=None).semantic_type == "column"
    assert ColumnSpec(name="c", semantic_type=" Dimension ").semantic_type == "dimension"
    assert ColumnSpec(name="c", semantic_type="MEASURE").semantic_type == "measure"
    assert ColumnSpec(name="c", enum_values=["web", 1, True, None, 1.5]).enum_values == ("web", 1, True, None, 1.5)
    for bad in ("metric", "", 1, ["dimension"]):
        with pytest.raises(ValueError, match="semantic_type"):
            ColumnSpec(name="c", semantic_type=bad)
    for bad in ("web", [["web"]], [{"value": "web"}], {"web": 1}):
        with pytest.raises(ValueError, match="enum"):
            ColumnSpec(name="c", enum_values=bad)


def _standalone(tmp_path, column_line: str) -> Path:
    text = STANDALONE_YAML.replace(
        '      - {name: buyer_email_hash,', column_line + '\n      - {name: buyer_email_hash,',
    )
    path = tmp_path / "gateway.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_standalone_yaml_declares_dimensions_and_strict_enums(tmp_path):
    cfg = load_gateway_config(_standalone(
        tmp_path,
        '      - {name: channel, type: STRING, personal_data: "none", semantic_type: Dimension, enum: [web, app]}\n'
        '      - {name: is_first_order, type: BOOL, personal_data: "none", semantic_type: dimension, enum: [true]}\n'
        '      - {name: promo_day, type: DATE, personal_data: "none", semantic_type: dimension, enum: [2026-11-27]}',
    ))
    columns = {c.name: c for c in cfg.tables[0].columns}
    assert (columns["channel"].semantic_type, columns["channel"].enum_values) == ("dimension", ("web", "app"))
    assert columns["is_first_order"].enum_values == (True,)
    assert columns["promo_day"].enum_values == ("2026-11-27",)  # an unquoted YAML date is its ISO text
    assert columns["orders"].semantic_type == "column"
    for bad_enum in ("[]", "[1.5]", "[null]", "[[web]]", "{web: 1}", "web"):
        with pytest.raises(ValueError, match=r"tables\[1\]\.columns\[5\]\.enum"):
            load_gateway_config(_standalone(
                tmp_path,
                f'      - {{name: channel, type: STRING, personal_data: "none", semantic_type: dimension, enum: {bad_enum}}}',
            ))
    with pytest.raises(ValueError, match="semantic_type"):
        load_gateway_config(_standalone(
            tmp_path, '      - {name: channel, type: STRING, personal_data: "none", semantic_type: metric}',
        ))


def _odcs_estate(tmp_path, edit) -> Path:
    """The materialised eval estate with `edit(properties)` applied to orders_daily's contract properties (by name)."""
    gateway_yaml = materialize_estate(tmp_path / "estate", NOW)
    (contract,) = (tmp_path / "estate").rglob("orders_daily.odcs.yaml")
    doc = yaml.safe_load(contract.read_text(encoding="utf-8"))
    edit({p["name"]: p for p in doc["schema"][0]["properties"]})
    contract.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return gateway_yaml


def test_odcs_semantic_type_and_enum_load_on_dimensions_only(tmp_path):
    def edit(props):
        props["channel"].update(semanticType="dimension", enum=[{"value": "email", "label": "E-mail"}, {"value": "paid_search"}])
        props["country"]["semanticType"] = "Dimension"
        props["orders"].update(semanticType="measure", enum="not read on a measure")
        props["order_date"].update(semanticType="dimension", enum=[{"value": dt.date(2026, 11, 27)}])

    orders = orders_table(load_gateway_config(_odcs_estate(tmp_path, edit)))
    columns = {c.name: c for c in orders.columns}
    assert (columns["channel"].semantic_type, columns["channel"].enum_values) == ("dimension", ("email", "paid_search"))
    assert (columns["country"].semantic_type, columns["country"].enum_values) == ("dimension", ())
    assert (columns["orders"].semantic_type, columns["orders"].enum_values) == ("measure", ())
    assert columns["order_date"].enum_values == ("2026-11-27",)
    assert columns["net_revenue_eur"].semantic_type == "column"


def test_an_ineligible_odcs_dimension_loads_but_a_malformed_one_does_not(tmp_path):
    def edit(props):
        props["channel"].update(semanticType="dimension", enum=[{"value": 1.5}])  # loads, never eligible
        props["net_revenue_eur"]["semanticType"] = "dimension"                   # NUMERIC: loads, never eligible

    orders = orders_table(load_gateway_config(_odcs_estate(tmp_path / "a", edit)))
    assert [c.name for c in query_guard.metric_dimensions(orders)] == []
    columns = {c.name: c for c in orders.columns}
    assert query_guard.metric_dimension_problem(columns["channel"]) == "its enum value 1.5 is not a STRING value"

    for name, bad in (("enum", "email"), ("enum", [{"label": "no value"}]), ("enum", []), ("semanticType", "metric")):
        def malformed(props, name=name, bad=bad):
            props["channel"].update({"semanticType": "dimension", name: bad})
            if name == "semanticType":
                props["channel"]["semanticType"] = bad
        with pytest.raises(ValueError, match="channel"):
            load_gateway_config(_odcs_estate(tmp_path / f"{name}-{len(str(bad))}", malformed))


# --- Eligibility --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("data_type, fields, problem", [
    ("STRING", {}, None),
    ("STRING(16)", {}, None),
    ("INT64", {}, None),
    ("integer", {}, None),
    ("BOOL", {}, None),
    ("DATE", {"enum_values": ("2026-11-27",)}, None),
    ("INT64", {"enum_values": (1, 2)}, None),
    ("FLOAT64", {}, "its type FLOAT64 is not STRING, INT64, BOOL or DATE"),
    ("NUMERIC", {}, "its type NUMERIC is not STRING, INT64, BOOL or DATE"),
    ("TIMESTAMP", {}, "its type TIMESTAMP is not STRING, INT64, BOOL or DATE"),
    ("ARRAY<STRING>", {}, "its type ARRAY<STRING> is not STRING, INT64, BOOL or DATE"),
    ("STRING", {"personal_data": "indirect"}, "it is labelled personal_data indirect, not none"),
    ("STRING", {"personal_data": ""}, "it is labelled personal_data (unlabelled), not none"),
    ("STRING", {"expected_policy_tag": "projects/acme-analytics/locations/eu/taxonomies/1/policyTags/2"},
     "it carries a BigQuery policy tag"),
    ("INT64", {"enum_values": (1, True)}, "its enum value true is not a INT64 value"),
    ("STRING", {"enum_values": ("web", None)}, "its enum value null is not a STRING value"),
    ("DATE", {"enum_values": ("27-11-2026",)}, 'its enum value "27-11-2026" is not a DATE value'),
])
def test_dimension_eligibility(data_type, fields, problem):
    column = ColumnSpec(**{"name": "a", "data_type": data_type, "personal_data": "none", "semantic_type": "dimension", **fields})
    assert query_guard.metric_dimension_problem(column) == problem
    table = TableSpec(
        dataset_id="dataset:d/t", project="p", dataset="d", table="t",
        columns=(column, ColumnSpec(name="b", data_type="STRING", personal_data="none", semantic_type="measure")),
    )
    assert [c.name for c in query_guard.metric_dimensions(table)] == ([] if problem else ["a"])


def test_inspect_reports_excluded_dimensions_and_warns_only_where_a_metric_reads_them(tmp_path, capsys):
    def edit(props):
        props["channel"]["semanticType"] = "dimension"
        props["net_revenue_eur"]["semanticType"] = "dimension"
        props["country"].update(semanticType="dimension", customProperties=[{"property": "personalData", "value": "indirect"}])

    gateway_yaml = _odcs_estate(tmp_path, edit)
    (sessions,) = (tmp_path / "estate").rglob("web_sessions_daily.odcs.yaml")
    doc = yaml.safe_load(sessions.read_text(encoding="utf-8"))
    doc["schema"][0]["properties"][-1].update(semanticType="dimension", enum=[{"value": None}])  # never matchable
    sessions.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    sessions_column = doc["schema"][0]["properties"][-1]["name"]
    (semantic_file,) = (tmp_path / "estate").rglob("commerce.ossie.yaml")
    sem = yaml.safe_load(semantic_file.read_text(encoding="utf-8"))
    net = next(m for m in sem["metrics"] if m["name"] == "net_revenue")
    net["nonportable_extensions"][0]["data"].update(executable=True, date_field="order_date")
    semantic_file.write_text(yaml.safe_dump(sem, sort_keys=False), encoding="utf-8")

    with pytest.raises(SystemExit) as exited:
        cli.main(["inspect", "--config", str(gateway_yaml)])
    assert exited.value.code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    excluded = {(d["table"], d["column"]): d["reason"] for d in payload["excluded_metric_dimensions"]}
    sessions_table = "acme-analytics.curated_mart.web_sessions_daily"
    assert excluded[(ORDERS, "net_revenue_eur")] == "its type NUMERIC is not STRING, INT64, BOOL or DATE"
    assert excluded[(ORDERS, "country")] == "it is labelled personal_data indirect, not none"
    assert (sessions_table, sessions_column) in excluded and (ORDERS, "channel") not in excluded
    # Warned where net_revenue (executable) reads the table; web_sessions_daily has no executable metric.
    warned = [w for w in payload["warnings"] if "left out of run_metric" in w]
    assert sorted(warned) == sorted([
        f"Dimension `country` of `{ORDERS}` is left out of run_metric's filters and group_by: "
        "it is labelled personal_data indirect, not none.",
        f"Dimension `net_revenue_eur` of `{ORDERS}` is left out of run_metric's filters and group_by: "
        "its type NUMERIC is not STRING, INT64, BOOL or DATE.",
    ])
    assert all(w in captured.err for w in warned)


# --- The request --------------------------------------------------------------------------------------------------

def dims() -> tuple[ColumnSpec, ...]:
    return (
        dim("channel", enum_values=("web", "app")), dim("country"), dim("store_id", "INT64"), dim("is_member", "BOOL"),
        dim("promo_day", "DATE"), dim("tier", "INT64", enum_values=(1, 2)), dim("flag", "BOOL", enum_values=(True,)),
    )


def request(**kwargs):
    return query_guard.metric_request(compiled_stub(), dims(), **kwargs)


def test_a_request_normalises_names_and_keeps_value_and_values_apart():
    checked = request(
        filters=[{"column": "CHANNEL", "value": "web"}, {"column": "store_id", "values": [7, 9]}],
        group_by=["Country"], date_grain="week",
    )
    assert [(f.column, f.data_type, f.values, f.many) for f in checked.filters] == [
        ("channel", "STRING", ("web",), False), ("store_id", "INT64", (7, 9), True),
    ]
    assert [f.echo() for f in checked.filters] == [
        {"column": "channel", "value": "web"}, {"column": "store_id", "values": [7, 9]},
    ]
    assert (checked.group_by, checked.date_grain, checked.grouped) == (("country",), "week", True)
    assert request().grouped is False and request(date_grain="day").grouped is True


@pytest.mark.parametrize("kwargs, message", [
    ({"date_grain": "year"}, "`date_grain` must be day, week (weeks start on Monday) or month."),
    ({"date_grain": "WEEK"}, "`date_grain` must be"),
    ({"filters": {"column": "country", "value": "NL"}}, "`filters` must be a list of at most 10 filters."),
    ({"filters": [{"column": "country", "value": "NL"}] * 11}, "`filters` must be a list of at most 10 filters."),
    ({"group_by": ["country", "channel", "store_id", "is_member"]}, "at most 3 dimension names"),
    ({"group_by": "country"}, "at most 3 dimension names"),
    ({"group_by": [""]}, "at most 3 dimension names"),
    ({"group_by": [1]}, "at most 3 dimension names"),
    ({"group_by": ["country", "COUNTRY"]}, "`group_by` names a dimension more than once."),
    ({"filters": [{"column": "country", "value": "NL", "op": "="}]}, "with no other keys"),
    ({"filters": [{"column": "country", "value": "NL", "values": ["NL"]}]}, "with no other keys"),
    ({"filters": [{"column": "country"}]}, "with no other keys"),
    ({"filters": [{"column": 1, "value": "NL"}]}, "with no other keys"),
    ({"filters": ["country"]}, "with no other keys"),
    ({"filters": [{"column": "country", "values": []}]}, "`values` must be a list of 1 to 50 values."),
    ({"filters": [{"column": "country", "values": ["NL"] * 51}]}, "`values` must be a list of 1 to 50 values."),
    ({"filters": [{"column": "country", "values": "NL"}]}, "`values` must be a list of 1 to 50 values."),
    ({"filters": [{"column": "country", "value": "NL"}, {"column": "Country", "value": "BE"}]},
     "`filters` names a dimension more than once; use `values` for several values."),
])
def test_malformed_requests_are_refused(kwargs, message):
    with pytest.raises(ValueError, match=re.escape(message)):
        request(**kwargs)


@pytest.mark.parametrize("filters", [
    [{"column": "channel", "value": 1}], [{"column": "channel", "value": True}],
    [{"column": "country", "value": "x" * 513}], [{"column": "country", "values": ["NL", 3]}],
    [{"column": "store_id", "value": True}], [{"column": "store_id", "value": "7"}], [{"column": "store_id", "value": 7.0}],
    [{"column": "store_id", "value": 2**63}], [{"column": "store_id", "value": -(2**63) - 1}],
    [{"column": "is_member", "value": 1}], [{"column": "is_member", "value": "true"}],
    [{"column": "promo_day", "value": "2026-02-30"}], [{"column": "promo_day", "value": "2026-1-01"}],
    [{"column": "promo_day", "value": 20260101}], [{"column": "promo_day", "value": "2026-11-27T00:00:00"}],
    [{"column": "promo_day", "value": "２０２６-11-27"}],
])
def test_values_must_have_the_dimensions_type_exactly(filters):
    with pytest.raises(ValueError, match=r"^A filter value for `\w+` must be "):
        request(filters=filters)


def test_values_at_the_edges_of_each_type_are_accepted():
    request(filters=[
        {"column": "country", "value": "x" * 512}, {"column": "store_id", "values": [-(2**63), 2**63 - 1, 0]},
        {"column": "is_member", "value": False}, {"column": "promo_day", "value": "2024-02-29"},
    ])


def test_enum_values_match_exactly_and_the_refusal_lists_them():
    with pytest.raises(ValueError) as caught:
        request(filters=[{"column": "channel", "value": "WEB"}])
    assert str(caught.value) == 'A filter value for `channel` must be one of: "web", "app" (got "WEB").'
    with pytest.raises(ValueError, match=r'must be one of: 1, 2 \(got 3\)'):
        request(filters=[{"column": "tier", "values": [1, 3]}])
    with pytest.raises(ValueError, match=r"must be a whole number within INT64 \(got true\)"):
        request(filters=[{"column": "tier", "value": True}])  # True is never 1
    with pytest.raises(ValueError, match=r"must be one of: true \(got false\)"):
        request(filters=[{"column": "flag", "value": False}])
    assert request(filters=[{"column": "tier", "value": 2}, {"column": "flag", "value": True}]).filters


def test_names_outside_the_callers_dimensions_get_one_answer_listing_only_those():
    expected = (
        "A name in `filters` or `group_by` is not a dimension you can filter or group `net_revenue` by. Its dimensions "
        "you can use: `channel`, `country`, `flag`, `is_member`, `promo_day`, `store_id`, `tier`."
    )
    for name in ("orders", "email", "no_such_column"):
        with pytest.raises(ValueError) as caught:
            request(group_by=[name])
        assert str(caught.value) == expected and caught.value.code == "unknown_dimension"  # never repeats the name
        with pytest.raises(ValueError) as caught:
            request(filters=[{"column": name, "value": "x"}])
        assert str(caught.value) == expected
    with pytest.raises(ValueError, match=r"Its dimensions you can use: none\.$"):
        query_guard.metric_request(compiled_stub(), (), group_by=["country"])


def test_refusals_list_at_most_25_choices_and_count_the_rest():
    many = tuple(dim(f"d{i:02d}") for i in range(30))
    with pytest.raises(ValueError) as caught:
        query_guard.metric_request(compiled_stub(), many, group_by=["nope"])
    listed = ", ".join(f"`d{i:02d}`" for i in range(25))
    assert str(caught.value).endswith(f"Its dimensions you can use: {listed} and 5 more.")
    wide = (dim("code", enum_values=tuple(f"v{i:02d}" for i in range(40))),)
    with pytest.raises(ValueError) as caught:
        query_guard.metric_request(compiled_stub(), wide, filters=[{"column": "code", "value": "zz"}])
    choices = ", ".join(f'"v{i:02d}"' for i in range(25))
    assert str(caught.value) == f'A filter value for `code` must be one of: {choices} and 15 more (got "zz").'


def test_direct_callers_get_clean_refusals_never_a_type_error():
    for date_grain in (["day"], {"day": 1}, 7):
        with pytest.raises(ValueError, match="`date_grain` must be day, week"):
            request(date_grain=date_grain)
    with pytest.raises(ValueError, match=r"^A filter value for `country` must be valid Unicode text of at most 512 "):
        request(filters=[{"column": "country", "value": {"NL"}}])
    with pytest.raises(ValueError, match=r"^A filter value for `channel` must be valid Unicode text"):
        request(filters=[{"column": "channel", "values": ["web", frozenset({"app"})]}])


@pytest.mark.parametrize("value", ["\ud800", "NL\udfff", "\udc00\ud800"])
def test_a_lone_surrogate_never_reaches_a_string_parameter(value):
    with pytest.raises(ValueError) as caught:
        request(filters=[{"column": "country", "value": value}])
    assert str(caught.value).startswith("A filter value for `country` must be valid Unicode text of at most 512 ")
    assert caught.value.code == "bad_value"
    request(filters=[{"column": "country", "value": "NL \U0001F600 Zoë"}])  # a real astral character is fine


def test_dimensions_named_like_the_result_columns():
    dims = (dim("date_bucket"), dim("metric_value"), dim("_refdesk_matched_rows", "INT64"))
    ok = query_guard.metric_request(compiled_stub(), dims, group_by=["date_bucket"], filters=[
        {"column": "metric_value", "value": "x"}, {"column": "_refdesk_matched_rows", "value": 1},
    ])
    assert ok.group_by == ("date_bucket",)
    with pytest.raises(ValueError, match="`date_bucket` names the date bucket column"):
        query_guard.metric_request(compiled_stub(), dims, group_by=["date_bucket"], date_grain="month")
    with pytest.raises(ValueError, match="`metric_value` names the result column"):
        query_guard.metric_request(compiled_stub(), dims, group_by=["metric_value"])


# --- The compiled query -------------------------------------------------------------------------------------------

def test_the_compiled_query_binds_values_as_typed_parameters(estate):
    cfg = with_dimensions(estate, promo_day={})
    compiled = query_guard.check_executable_metrics(cfg)["metric:commerce/net_revenue"]
    dims = query_guard.metric_dimensions(compiled.table)
    req = query_guard.metric_request(
        compiled, dims, filters=[{"column": "channel", "value": "email"}, {"column": "country", "values": ["NL", "BE"]}],
    )
    sql, params = compiled.query(dt.date(2026, 11, 1), dt.date(2026, 11, 30), req)
    src = "`__refdesk_src`"
    where = (
        f"FROM `acme-analytics`.`curated_mart`.`orders_daily` AS {src} WHERE {src}.`order_date` >= DATE '2026-11-01' "
        f"AND {src}.`order_date` <= DATE '2026-11-30' AND {src}.`channel` = @p0 AND {src}.`country` IN UNNEST(@p1)"
    )
    # The two-value filter also reports which of its values matched a row: a bit per value, from the same rows.
    mask = (
        f"COALESCE(BIT_OR(CASE {src}.`country` WHEN @p1[OFFSET(0)] THEN 1 WHEN @p1[OFFSET(1)] THEN 2 ELSE 0 END), 0) "
        "AS `_refdesk_fmask_1`"
    )
    assert sql == (
        f"SELECT SUM({src}.`net_revenue_eur`) AS metric_value, COUNT(*) AS _refdesk_matched_rows, {mask} {where}"
    )
    assert [(p.name, p.data_type, p.values, p.array) for p in params] == [
        ("p0", "STRING", ("email",), False), ("p1", "STRING", ("NL", "BE"), True),
    ]
    assert "email" not in sql and "NL" not in sql  # caller values never reach the SQL text

    grouped = query_guard.metric_request(compiled, dims, group_by=["country", "channel"], date_grain="week")
    sql, params = compiled.query(dt.date(2026, 11, 1), dt.date(2026, 11, 30), grouped)
    bucket = f"DATE_TRUNC({src}.`order_date`, WEEK(MONDAY))"
    keys = [bucket, f"{src}.`country`", f"{src}.`channel`"]
    assert params == () and sql == (
        f"SELECT {bucket} AS `date_bucket`, {src}.`country` AS `country`, {src}.`channel` AS `channel`, "
        f"SUM({src}.`net_revenue_eur`) AS metric_value FROM `acme-analytics`.`curated_mart`.`orders_daily` AS {src} "
        f"WHERE {src}.`order_date` >= DATE '2026-11-01' AND {src}.`order_date` <= DATE '2026-11-30' "
        f"GROUP BY {', '.join(keys)} ORDER BY {', '.join(k + ' ASC' for k in keys)}"
    )
    for grain, part in (("day", "DAY"), ("month", "MONTH")):
        req = query_guard.metric_request(compiled, dims, date_grain=grain)
        assert f"DATE_TRUNC({src}.`order_date`, {part}) AS `date_bucket`" in compiled.query(
            dt.date(2026, 11, 1), dt.date(2026, 11, 30), req,
        )[0]


def test_the_compiled_query_passes_layers_1_and_2_with_every_column_it_reads(estate):
    cfg = with_dimensions(estate)
    compiled = query_guard.check_executable_metrics(cfg)["metric:commerce/net_revenue"]
    req = query_guard.metric_request(
        compiled, query_guard.metric_dimensions(compiled.table),
        filters=[{"column": "channel", "values": ["email"]}], group_by=["country"], date_grain="month",
    )
    sql, _ = compiled.query(dt.date(2026, 11, 1), dt.date(2026, 11, 30), req)
    query_guard.check_sql_text(sql, allow_parameters=True)
    facts = query_guard.analyze_sql_ast(sql, "acme-analytics", "curated_mart", allow_parameters=True)
    ((key, read),) = facts.table_columns.items()
    assert key == ("acme-analytics", "curated_mart", "orders_daily")
    assert {c.lower() for c in read} == {"order_date", "channel", "country", "net_revenue_eur"}
    with pytest.raises(query_guard.QueryRejected, match="Query parameters"):
        query_guard.check_sql_text(sql)
    with pytest.raises(query_guard.QueryRejected, match="Query parameters"):
        query_guard.analyze_sql_ast(sql, "acme-analytics", "curated_mart")


def test_parameter_cache_material_tells_types_apart():
    P = query_guard.MetricParameter
    keys = {
        json.dumps(P("p0", kind, (value,), False).cache_material())
        for kind, value in (("STRING", "1"), ("INT64", 1), ("BOOL", True), ("STRING", "true"))
    }
    assert len(keys) == 4
    assert P("p0", "DATE", ("2026-11-27",), True).typed_values() == [dt.date(2026, 11, 27)]
    rt = GatewayRuntime(ACME, bq_client=FakeBQClient())
    sql = "SELECT 1"
    by_params = {
        rt._result_cache_key(FINANCE, sql, 1, params)
        for params in ((), (P("p0", "STRING", ("1",), False),), (P("p0", "INT64", (1,), False),),
                       (P("p0", "INT64", (1,), True),), (P("p0", "BOOL", (True,), False),))
    }
    assert len(by_params) == 5


# --- Running it: golden values from the warehouse ----------------------------------------------------------------

def test_a_filtered_scalar_metric_matches_the_raw_rows(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    rows = order_rows(wh.inner, *NOV)
    assert {r["channel"] for r in rows} >= {"email", "organic", "paid_search"}

    plain = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV)
    assert (Decimal(plain["value"]), plain["matched_rows"]) == (total(rows), len(rows))
    assert "filters" not in plain and "note" not in plain and "rows" not in plain

    one = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "paid_search"}])
    picked = [r for r in rows if r["channel"] == "paid_search"]
    assert (Decimal(one["value"]), one["matched_rows"]) == (total(picked), len(picked))
    assert one["filters"] == [{"column": "channel", "value": "paid_search"}]

    many = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[
        {"column": "channel", "values": ["email", "organic"]}, {"column": "country", "value": "NL"},
    ])
    picked = [r for r in rows if r["channel"] in ("email", "organic") and r["country"] == "NL"]
    assert picked and (Decimal(many["value"]), many["matched_rows"]) == (total(picked), len(picked))
    assert many["filters"] == [{"column": "channel", "values": ["email", "organic"]}, {"column": "country", "value": "NL"}]
    for result in (plain, one, many):
        refdesk.server.RunMetricOutput.model_validate(result)


def test_a_filter_that_matches_nothing_says_so(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    wrong_case = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "EMAIL"}])
    assert (wrong_case["value"], wrong_case["matched_rows"], wrong_case["note"]) == (None, 0, NO_MATCH)
    grouped = as_groups(
        FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "EMAIL"}], group_by=["country"],
    )
    assert (grouped["rows"], grouped["total_rows"], grouped["truncated"], grouped["note"]) == ([], 0, False, NO_MATCH)
    # No filters, no rows: the period is empty, not a mistyped value.
    empty = as_groups(FINANCE, rt.run_metric, "net_revenue", "2020-01-01", "2020-01-31")
    assert (empty["value"], empty["matched_rows"]) == (None, 0) and "note" not in empty
    for result in (wrong_case, grouped, empty):
        refdesk.server.RunMetricOutput.model_validate(result)


def test_group_by_matches_the_raw_rows_in_order(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    rows = order_rows(wh.inner, *NOV)
    expected: dict[str, Decimal] = defaultdict(Decimal)
    for r in rows:
        expected[r["channel"]] += Decimal(r["net_revenue_eur"])

    result = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, group_by=["CHANNEL"])
    assert result["columns"] == ["channel", "metric_value"] and result["group_by"] == ["channel"]
    assert [(r["channel"], Decimal(r["metric_value"])) for r in result["rows"]] == sorted(expected.items())
    assert (result["total_rows"], result["truncated"], result["truncated_reason"]) == (len(expected), False, None)
    assert "value" not in result and "matched_rows" not in result and "date_grain" not in result
    refdesk.server.RunMetricOutput.model_validate(result)


def test_weeks_start_on_monday_and_months_on_the_first(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    rows = order_rows(wh.inner, *NOV)
    weekly: dict[str, Decimal] = defaultdict(Decimal)
    for r in rows:
        day = r["order_date"]
        weekly[(day - dt.timedelta(days=day.weekday())).isoformat()] += Decimal(r["net_revenue_eur"])
    result = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, date_grain="week")
    assert [(r["date_bucket"], Decimal(r["metric_value"])) for r in result["rows"]] == sorted(weekly.items())
    assert result["rows"][0]["date_bucket"] == "2026-10-26"  # 1 November 2026 is a Sunday: its week began on Monday
    assert all(dt.date.fromisoformat(r["date_bucket"]).weekday() == 0 for r in result["rows"])
    assert (result["date_grain"], result["columns"]) == ("week", ["date_bucket", "metric_value"])

    span = ("2026-10-15", "2026-11-30")
    rows = [r for r in order_rows(wh.inner, *span) if r["channel"] == "email"]
    monthly: dict[tuple[str, str], Decimal] = defaultdict(Decimal)
    for r in rows:
        monthly[(r["order_date"].replace(day=1).isoformat(), r["country"])] += Decimal(r["net_revenue_eur"])
    result = as_groups(
        FINANCE, rt.run_metric, "net_revenue", *span, date_grain="month", group_by=["country"], max_rows=1000,
        filters=[{"column": "channel", "value": "email"}],
    )
    assert {r["date_bucket"] for r in result["rows"]} == {"2026-10-01", "2026-11-01"}
    assert [((r["date_bucket"], r["country"]), Decimal(r["metric_value"])) for r in result["rows"]] == sorted(
        monthly.items()
    )
    assert result["columns"] == ["date_bucket", "country", "metric_value"]
    refdesk.server.RunMetricOutput.model_validate(result)


def test_max_rows_caps_the_groups_and_says_how_many_there_are(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    days = sorted({r["order_date"].isoformat() for r in order_rows(wh.inner, *NOV)})
    result = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, date_grain="day", max_rows=5)
    assert [r["date_bucket"] for r in result["rows"]] == days[:5]
    assert (result["total_rows"], result["truncated"], result["truncated_reason"]) == (len(days), True, "row_cap")
    assert result["hint"].startswith(f"Only 5 of {len(days)} groups returned.")
    refdesk.server.RunMetricOutput.model_validate(result)
    for bad in (0, -1, 1001, True, "5"):
        message = refusal(rt.run_metric, "net_revenue", *NOV, date_grain="day", max_rows=bad)
        assert message == "Metric query rejected: `max_rows` must be a whole number from 1 to 1000."


def test_different_filter_values_never_share_a_cached_result(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    rows = order_rows(wh.inner, *NOV)
    first = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "email"}])
    second = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "organic"}])
    assert Decimal(first["value"]) == total(r for r in rows if r["channel"] == "email")
    assert Decimal(second["value"]) == total(r for r in rows if r["channel"] == "organic")
    assert first["value"] != second["value"] and second["served_from"] != "refdesk_cache"
    again = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "email"}])
    assert (again["value"], again["served_from"]) == (first["value"], "refdesk_cache")


def test_parameters_are_bound_in_the_dry_run_and_the_job(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[
        {"column": "channel", "value": "email"}, {"column": "country", "values": ["NL", "BE"]},
    ])
    metric_jobs = [(sql, config) for sql, config in wh.sent if "@p0" in sql]
    assert [bool(config.dry_run) for _, config in metric_jobs] == [True, False]
    for _, config in metric_jobs:
        scalar, array = config.query_parameters
        assert (scalar.name, scalar.type_, scalar.value) == ("p0", "STRING", "email")
        assert (array.name, array.array_type, list(array.values)) == ("p1", "STRING", ["NL", "BE"])


# --- Closed world -------------------------------------------------------------------------------------------------

def test_a_hidden_metric_reads_like_an_unknown_one_whatever_the_filters(estate, wh, events):
    cfg = with_dimensions(estate)
    cfg = dataclasses.replace(cfg, metrics=tuple(
        dataclasses.replace(m, executable=True, date_field="ticket_date") if m.name == "csat" else m for m in cfg.metrics
    ))
    rt = GatewayRuntime(cfg, bq_client=wh)
    unknown = refusal(rt.run_metric, "no_such_metric", *NOV, groups=MARKETING)
    for kwargs in (
        {}, {"filters": [{"column": "nope", "value": 1}]}, {"group_by": ["a", "b", "c", "d"]}, {"date_grain": "year"},
        {"max_rows": 0}, {"filters": [{"column": "channel", "value": "email", "extra": 1}]},
    ):
        assert refusal(rt.run_metric, "csat", *NOV, groups=MARKETING, **kwargs) == unknown, kwargs
    assert wh.sent == []
    assert not [e for e in events if e.get("policy_rule") == "run_metric.request"]


def test_a_dimension_the_caller_may_not_read_is_never_offered_or_named(estate, wh, events):
    rt = GatewayRuntime(
        with_dimensions(estate, forbid(FINANCE, "country"), net_revenue_eur=DIM), bq_client=wh,
    )
    message = refusal(rt.run_metric, "net_revenue", *NOV, group_by=["country"])  # denied to finance
    assert message == (
        "Metric query rejected: A name in `filters` or `group_by` is not a dimension you can filter or group "
        "`net_revenue` by. Its dimensions you can use: `channel`."
    )
    # Not a dimension, ineligible (NUMERIC), and no column at all: byte-identical answers.
    assert refusal(rt.run_metric, "net_revenue", *NOV, filters=[{"column": "orders", "value": 1}]) == message
    assert refusal(rt.run_metric, "net_revenue", *NOV, group_by=["net_revenue_eur"]) == message
    assert refusal(rt.run_metric, "net_revenue", *NOV, group_by=["no_such_column"]) == message
    assert wh.sent == []
    (rejected, *_) = [e for e in events if e.get("policy_rule") == "run_metric.request"]
    assert rejected["reason"] == "Refused run_metric request (unknown_dimension)."
    assert (rejected["event"], rejected["tool"], rejected["metric_query"]) == (
        "query_rejected", "run_metric", "metric:commerce/net_revenue",
    )
    assert rejected["matched_metrics"] == ["metric:commerce/net_revenue"]
    assert all("country" not in json.dumps(e) and "orders" not in json.dumps(e) for e in events if "reason" in e)
    valid_telemetry(events)
    # Another group still has both, and with every dimension denied the list is empty.
    assert as_groups(MARKETING, rt.list_metrics)[0]["metric_id"]
    none = GatewayRuntime(with_dimensions(estate, forbid(FINANCE, "country", "channel")), bq_client=wh)
    assert refusal(none.run_metric, "net_revenue", *NOV, group_by=["channel"]).endswith(
        "Its dimensions you can use: none."
    )


def test_a_refusal_quotes_values_in_telemetry_only_where_refused_sql_may_be(estate, wh, events):
    cfg = with_dimensions(estate)
    secret = "zz-value-only-in-the-request"
    refusal(GatewayRuntime(cfg, bq_client=wh).run_metric, "net_revenue", *NOV, filters=[{"column": "country", "value": 7}])
    loud = dataclasses.replace(cfg, telemetry=dataclasses.replace(cfg.telemetry, log_refused_sql=True))
    refusal(GatewayRuntime(loud, bq_client=wh).run_metric, "net_revenue", *NOV, filters=[
        {"column": "country", "value": secret * 20},  # over 512 characters: the refusal quotes it
    ])
    quiet, logged = [e for e in events if e.get("policy_rule") == "run_metric.request"]
    assert quiet["reason"] == "Refused run_metric request (bad_value)."  # which check, never the caller's text
    assert secret in logged["reason"]
    valid_telemetry(events)


def test_run_query_refuses_a_query_parameter(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    message = refusal(
        rt.run_query, f"SELECT SUM(net_revenue_eur) FROM `{ORDERS}` WHERE order_date >= DATE '2026-11-01' "
        "AND order_date <= DATE '2026-11-30' AND channel = @channel",
    )
    assert "Query parameters (`@name`, `?`) are not allowed" in message
    assert wh.sent == []
    with pytest.raises(ValueError, match="Only a compiled metric query"):
        as_groups(FINANCE, rt._run_sql, "SELECT 1", 1, "other", parameters=(
            query_guard.MetricParameter("p0", "STRING", ("x",), False),
        ))


# --- What callers are told ----------------------------------------------------------------------------------------

def test_list_get_and_the_skill_show_each_caller_its_own_dimensions(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate, forbid(MARKETING, "country")), bq_client=wh)
    listed = {m["name"]: m for m in as_groups(FINANCE, rt.list_metrics)}
    assert listed["net_revenue"]["dimensions"] == ["channel", "country"]
    assert all("dimensions" not in m for name, m in listed.items() if name != "net_revenue")
    assert as_groups(FINANCE, rt.get_metric, "net_revenue")["dimensions"] == ["channel", "country"]
    marketing = {m["name"]: m for m in as_groups(MARKETING, rt.list_metrics)}
    assert marketing["net_revenue"]["dimensions"] == ["channel"]
    assert as_groups(MARKETING, rt.get_metric, "net_revenue")["dimensions"] == ["channel"]

    finance_skill = rt.semantic.export_claude_skill(FINANCE)
    marketing_skill = rt.semantic.export_claude_skill(MARKETING)
    assert "- `net_revenue`: `channel`, `country`" in finance_skill
    assert "- `net_revenue`: `channel`, `country`" in rt.semantic.export_claude_skill()  # no rule denies it to all
    assert "- `net_revenue`: `channel`\n" in marketing_skill and "`country`" not in marketing_skill.split(
        "## Approved Tables"
    )[0].split("bucket them by")[1]


# --- Over MCP -----------------------------------------------------------------------------------------------------

@contextmanager
def http_gateway(config: GatewayConfig, bq: FakeBQClient):
    app, rt = build_asgi_app(config, bq_client=bq, keys_json=KEYS_JSON)
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, rt=rt, bq=bq)


class KeyedWire(Wire):
    def __init__(self, client, version):
        super().__init__(client, version, headers={"Authorization": f"Bearer {KEYS['alpha']}"})


def _acme_with_dimensions() -> GatewayConfig:
    return with_dimensions(ACME)


@pytest.mark.parametrize("version", VERSIONS)
def test_both_result_shapes_validate_against_the_published_output_schema(version):
    bq = FakeBQClient(rows=[{"metric_value": Decimal("12.50"), "_refdesk_matched_rows": 3}], referenced_tables=[ORDERS_REF])
    with http_gateway(_acme_with_dimensions(), bq) as gw:
        wire = KeyedWire(gw.client, version)
        (tool,) = [t for t in wire.result("tools/list")["tools"] if t["name"] == "run_metric"]
        output_schema, props = tool["outputSchema"], tool["inputSchema"]["properties"]
        assert props["filters"]["maxItems"] == 10 and props["filters"]["items"]["additionalProperties"] is False
        assert props["group_by"]["maxItems"] == 3
        assert props["date_grain"]["enum"] == ["", "day", "week", "month"]
        assert (props["max_rows"]["minimum"], props["max_rows"]["maximum"]) == (1, ACME.limits.max_rows)

        args = {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1]}
        scalar = wire.call("run_metric", {**args, "filters": [{"column": "channel", "value": "email"}]})
        structured = scalar.message["result"]["structuredContent"]
        jsonschema.validate(structured, output_schema)
        assert (structured["value"], structured["matched_rows"]) == ("12.50", 3)
        assert structured["filters"] == [{"column": "channel", "value": "email"}]
        (exec_config,) = bq.job_configs
        assert [(p.name, p.type_, p.value) for p in exec_config.query_parameters] == [("p0", "STRING", "email")]

        bq._rows = [{"date_bucket": dt.date(2026, 10, 26), "channel": "email", "metric_value": Decimal("1.5")},
                    {"date_bucket": dt.date(2026, 11, 2), "channel": "email", "metric_value": Decimal("2")}]
        grouped = wire.call("run_metric", {**args, "group_by": ["channel"], "date_grain": "week", "max_rows": 1})
        structured = grouped.message["result"]["structuredContent"]
        jsonschema.validate(structured, output_schema)
        assert structured["rows"] == [{"date_bucket": "2026-10-26", "channel": "email", "metric_value": "1.5"}]
        assert (structured["total_rows"], structured["truncated_reason"], structured["date_grain"]) == (2, "row_cap", "week")

        listed = wire.call("list_metrics", {}).message["result"]["structuredContent"]
        assert next(m for m in listed["metrics"] if m["name"] == "net_revenue")["dimensions"] == ["channel", "country"]


@pytest.mark.parametrize("version", VERSIONS)
def test_malformed_arguments_are_refused_before_anything_runs(version):
    bq = FakeBQClient(rows=[{"metric_value": 1, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF])
    with http_gateway(_acme_with_dimensions(), bq) as gw:
        wire = KeyedWire(gw.client, version)
        args = {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1]}
        for bad in (
            {"filters": [{"column": "channel", "value": "email", "op": "!="}]},
            {"filters": [{"column": "channel", "value": 1.5}]},
            {"filters": [{"column": "channel", "values": []}]},
            {"group_by": ["channel", "country", "orders", "x"]},
            {"date_grain": "year"},
            {"max_rows": 0},
            {"filters": [{"column": "channel", "value": "EMAIL"}]} | {"group_by": "channel"},
        ):
            reply = wire.call("run_metric", {**args, **bad})
            assert "error" in reply.message or reply.message["result"].get("isError"), bad
        assert bq.executed_sql == []


# --- R1 review fixes ----------------------------------------------------------------------------------------------

def overlaid(cfg: GatewayConfig, **changes: dict) -> GatewayConfig:
    """`cfg` (from `with_dimensions`) with net_revenue's source named by its contract `id`, and orders_daily declared a
    second time under another `id`, as a `gateway.yaml` overlay of its ODCS contract is, with `changes` to columns."""
    (contract,) = [t for t in cfg.tables if t.fq_name == ORDERS]
    overlay = dataclasses.replace(contract, dataset_id="curated_mart.orders_daily", columns=tuple(
        dataclasses.replace(c, **changes[c.name]) if c.name in changes else c for c in contract.columns
    ))
    metrics = tuple(
        dataclasses.replace(m, source_tables=(contract.dataset_id,)) if m.name == "net_revenue" else m
        for m in cfg.metrics
    )
    permit = PolicyRule(  # the overlay's own `id` needs its own permit, as in a gateway.yaml
        rule_id="test.overlay_read", effect="permit", resource_kind="dataset", resource_id=overlay.dataset_id,
        principal_groups=FINANCE + MARKETING,
    )
    return dataclasses.replace(cfg, tables=(*cfg.tables, overlay), metrics=metrics, policies=(*cfg.policies, permit))


def _offered_everywhere(rt: GatewayRuntime, groups) -> list[list[str]]:
    listed = next(m for m in as_groups(groups, rt.list_metrics) if m["name"] == "net_revenue")
    skill = rt.semantic.export_claude_skill(groups)
    note = next(line for line in skill.splitlines() if line.startswith("- `net_revenue`: "))
    return [listed["dimensions"], as_groups(groups, rt.get_metric, "net_revenue")["dimensions"],
            [name.strip("`") for name in note.removeprefix("- `net_revenue`: ").split(", ")]]


def test_an_overlay_that_demotes_a_dimension_takes_it_away_from_run_metric(estate, wh):
    cfg = overlaid(with_dimensions(estate), channel={"semantic_type": "column"})
    rt = GatewayRuntime(cfg, bq_client=wh)
    assert rt.semantic.executable_metrics["metric:commerce/net_revenue"].table.dataset_id == "curated_mart.orders_daily"
    assert _offered_everywhere(rt, FINANCE) == [["country"]] * 3
    message = refusal(rt.run_metric, "net_revenue", *NOV, group_by=["channel"])
    assert message.endswith("Its dimensions you can use: `country`.")
    assert refusal(rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "email"}]) == message
    assert wh.sent == []
    assert as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, group_by=["country"])["rows"]  # the rest still runs


def test_an_overlay_that_policy_tags_a_dimension_hides_it_and_its_enum(estate, wh):
    tag = "projects/acme-analytics/locations/eu/taxonomies/1/policyTags/2"
    cfg = overlaid(
        with_dimensions(estate, channel={**DIM, "enum_values": ("email", "zz-secret-channel")}),
        channel={"expected_policy_tag": tag},
    )
    rt = GatewayRuntime(cfg, bq_client=wh)
    assert _offered_everywhere(rt, FINANCE) == [["country"]] * 3
    answers = [
        refusal(rt.run_metric, "net_revenue", *NOV, group_by=["channel"]),
        refusal(rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "value": "not-a-listed-value"}]),
    ]
    assert answers == [answers[0]] * 2 and answers[0].endswith("Its dimensions you can use: `country`.")
    assert all("zz-secret-channel" not in text for text in answers)
    assert "zz-secret-channel" not in rt.semantic.export_claude_skill(FINANCE)
    assert wh.sent == []


def _nonfinite_gateway():
    rows = [
        {"channel": "a", "metric_value": float("nan")},
        {"channel": "b", "metric_value": float("inf")},
        {"channel": "c", "metric_value": float("-inf")},
        {"channel": "d", "metric_value": 1.5},
    ]
    return http_gateway(_acme_with_dimensions(), FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF]))


@pytest.mark.parametrize("version", VERSIONS)
def test_grouped_nan_and_infinities_stay_text_never_null(version):
    expected = [["a", "NaN"], ["b", "Infinity"], ["c", "-Infinity"], ["d", 1.5]]
    with _nonfinite_gateway() as gw:
        wire = KeyedWire(gw.client, version)
        args = {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1], "group_by": ["channel"]}
        for served_from in ("bigquery", "refdesk_cache"):  # fresh, then from the shared entry
            result = wire.call("run_metric", args).message["result"]
            structured, text = result["structuredContent"], json.loads(result["content"][0]["text"])
            assert structured["served_from"] == served_from
            for shown in (structured, text):
                assert [[r["channel"], r["metric_value"]] for r in shown["rows"]] == expected
        assert len(gw.bq.job_configs) == 1


def _displacing_rows() -> FakeBQClient:
    """Groups of about 1 KiB each: run_query's envelope keeps more of them than run_metric's with a long filter echo."""
    rows = [{"channel": f"{i:03d}" + "g" * 1000, "metric_value": i} for i in range(120)]
    return FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF])


def test_telemetry_logs_the_groups_the_caller_received_fresh_and_cached(events):
    bq = _displacing_rows()
    rt = GatewayRuntime(_acme_with_dimensions(), bq_client=bq)
    filters = [{"column": "country", "values": [f"{i:02d}" + "c" * 400 for i in range(25)]}]
    results = [
        as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, group_by=["channel"], filters=filters, max_rows=1000)
        for _ in range(2)
    ]
    assert [r["served_from"] for r in results] == ["bigquery", "refdesk_cache"] and len(bq.job_configs) == 1
    logged = [e for e in events if e["event"] == "query" and e.get("tool") == "run_metric"]
    assert len(logged) == 2
    for result, event in zip(results, logged, strict=True):
        assert 0 < len(result["rows"]) < 120 and result["truncated_reason"] == "response_size_cap"
        assert (event["rows_returned"], event["truncated"], event["truncated_reason"]) == (
            len(result["rows"]), result["truncated"], result["truncated_reason"],
        )
        assert event["total_rows"] == 120
    valid_telemetry(events)


def _long_filters(count: int = 50) -> list[dict]:
    return [
        {"column": column, "values": [f"{column[:2]}{i:03d}" + "v" * 507 for i in range(count)]}
        for column in ("channel", "country")
    ]


@pytest.mark.parametrize("grouped", [False, True])
def test_filters_whose_echo_cannot_fit_are_refused_before_any_job(grouped, events):
    bq = FakeBQClient(rows=[{"metric_value": 1, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(_acme_with_dimensions(), bq_client=bq)
    extra = {"group_by": ["channel"]} if grouped else {}
    message = refusal(rt.run_metric, "net_revenue", *NOV, groups=MARKETING, filters=_long_filters(), **extra)
    assert bq.executed_sql == []  # no dry run, no job
    assert message.startswith("Metric query rejected: The filters are too large")
    assert message == "Metric query rejected: " + refdesk.server.RUN_METRIC_FILTERS_TOO_LARGE
    (rejected,) = [e for e in events if e.get("policy_rule") == "run_metric.request"]
    assert rejected["reason"] == "Refused run_metric request (too_large)."
    # A shorter echo still runs.
    as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, filters=_long_filters(10), **extra)
    assert bq.executed_sql


@pytest.mark.parametrize("version", VERSIONS)
def test_an_oversized_filter_echo_is_refused_over_mcp_without_a_job(version):
    bq = FakeBQClient(rows=[{"metric_value": 1, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF])
    with http_gateway(_acme_with_dimensions(), bq) as gw:
        wire = KeyedWire(gw.client, version)
        args = {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1], "filters": _long_filters()}
        for extra in ({}, {"group_by": ["channel"]}):
            result = wire.call("run_metric", {**args, **extra}).message["result"]
            assert result["isError"] is True and bq.executed_sql == []
            assert "The filters are too large" in result["content"][0]["text"]
            assert refdesk.server.RUN_METRIC_FILTERS_TOO_LARGE in result["content"][0]["text"]


class _NoGroups(FakeBQClient):
    """BigQuery's answer when no group matches: no rows, but the query's result columns all the same."""

    def __init__(self, columns: list[str]):
        super().__init__(rows=[], referenced_tables=[ORDERS_REF])
        self._columns = columns

    def query(self, sql, job_config=None):
        job = super().query(sql, job_config)
        if not hasattr(job, "result"):  # the dry run
            return job
        inner = job.result

        def result(timeout=None, max_results=None):
            answer = inner(timeout=timeout, max_results=max_results)
            answer.schema = [SimpleNamespace(name=name) for name in self._columns]
            return answer

        job.result = result
        return job


def test_an_empty_grouped_result_just_under_the_cap_is_served(events):
    """Three 250-character group names and a filter echo whose zero-match answer (no groups, the no-match note) fits
    with 110 bytes to spare: the size check before the job must not count a group the answer does not have."""
    names = [letter * 250 for letter in "abc"]
    cfg = _acme_with_dimensions()
    cfg = dataclasses.replace(cfg, tables=tuple(
        dataclasses.replace(t, columns=(*t.columns, *(dim(name) for name in names))) if t.fq_name == ORDERS else t
        for t in cfg.tables
    ))
    filters = [
        {"column": column, "values": [f"{column[:2]}{i:03d}" + "v" * 479 for i in range(30)]}
        for column in ("channel", "country")
    ]
    bq = _NoGroups([*names, "metric_value"])
    rt = GatewayRuntime(cfg, bq_client=bq)
    result = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, group_by=names, filters=filters)
    assert len(bq.job_configs) == 1
    assert (result["rows"], result["total_rows"], result["note"]) == ([], 0, NO_MATCH)
    assert result["columns"] == [*names, "metric_value"] and result["filters"] == filters
    size = refdesk.mcp_common.estimate_tool_result_bytes(result, stamp_reserve=rt.stamp_reserve)
    assert refdesk.server.MAX_RESULT_BYTES - 200 < size <= refdesk.server.MAX_RESULT_BYTES  # near the boundary


@pytest.mark.parametrize("grouped", [False, True])
@pytest.mark.parametrize("with_filters", [True, False])
def test_caveats_too_large_on_their_own_are_refused_before_any_job(grouped, with_filters, events):
    """No answer can fit when the metric's caveats alone exceed the cap, whatever the filters add: refused before the
    dry run, with advice for the data team rather than the caller's filters."""
    cfg = _acme_with_dimensions()
    cfg = dataclasses.replace(cfg, metrics=tuple(
        dataclasses.replace(m, caveats="Restated monthly. " * 4_000) if m.name == "net_revenue" else m
        for m in cfg.metrics
    ))
    bq = FakeBQClient(rows=[{"metric_value": 1, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(cfg, bq_client=bq)
    extra = {
        **({"group_by": ["channel"]} if grouped else {}),
        **({"filters": _long_filters()} if with_filters else {}),
    }
    message = refusal(rt.run_metric, "net_revenue", *NOV, groups=MARKETING, **extra)
    assert bq.executed_sql == []  # no dry run, no job
    assert message == "Metric query rejected: " + refdesk.server.RUN_METRIC_FIELDS_TOO_LARGE
    assert "filter" not in message
    (rejected,) = [e for e in events if e.get("policy_rule") == "run_metric.request"]
    assert rejected["reason"] == "Refused run_metric request (metric_too_large)."


@pytest.mark.parametrize("version", VERSIONS)
def test_a_grouped_result_too_large_for_any_group_gets_run_metric_advice(version):
    rows = [{"channel": "a", "x" * 70_000: 1, "metric_value": 1}]
    rt = GatewayRuntime(_acme_with_dimensions(), bq_client=FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF]))
    message = refusal(rt.run_metric, "net_revenue", *NOV, groups=MARKETING, group_by=["channel"])
    assert "group_by" in message and "SQL" not in message  # run_metric's advice, not run_query's
    expected = refdesk.mcp_common.oversize_text(refdesk.server.RUN_METRIC_GROUPED_OVERSIZE_HINT)
    assert message == expected
    with http_gateway(_acme_with_dimensions(), FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF])) as gw:
        args = {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1], "group_by": ["channel"]}
        result = KeyedWire(gw.client, version).call("run_metric", args).message["result"]
        assert result["isError"] is True and result["content"][0]["text"] == expected
        assert "SQL" not in expected


@pytest.mark.parametrize("version", VERSIONS)
def test_the_published_filter_schema_requires_exactly_one_of_value_and_values(version):
    bq = FakeBQClient(rows=[{"metric_value": 1, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF])
    with http_gateway(_acme_with_dimensions(), bq) as gw:
        (tool,) = [t for t in KeyedWire(gw.client, version).result("tools/list")["tools"] if t["name"] == "run_metric"]
    items = jsonschema.Draft202012Validator(tool["inputSchema"]["properties"]["filters"]["items"])
    assert items.is_valid({"column": "channel", "value": "email"})
    assert items.is_valid({"column": "channel", "values": ["email", "organic"]})
    assert not items.is_valid({"column": "channel"})
    assert not items.is_valid({"column": "channel", "value": "email", "values": ["email"]})


@pytest.mark.parametrize("version", VERSIONS)
def test_denied_ineligible_and_missing_dimensions_get_byte_identical_responses(version):
    cfg = with_dimensions(ACME, forbid(MARKETING, "country"), net_revenue_eur=DIM)
    bq = FakeBQClient(rows=[{"metric_value": 1, "_refdesk_matched_rows": 1}], referenced_tables=[ORDERS_REF])
    with http_gateway(cfg, bq) as gw:
        wire = KeyedWire(gw.client, version)
        args = {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1]}
        results = [
            wire.call("run_metric", {**args, "group_by": [name]}).message["result"]
            for name in ("country", "net_revenue_eur", "no_such_column")
        ]
        assert results[0]["isError"] is True and results == [results[0]] * 3
        assert all(name not in json.dumps(results[0]) for name in ("country", "net_revenue_eur", "no_such_column"))
        assert bq.executed_sql == []


def test_gate_1_refuses_every_parameter_form_but_not_an_at_sign_in_a_quoted_name():
    for sql in (
        "SELECT channel FROM curated_mart.orders_daily WHERE order_date = ?",
        "SELECT channel FROM curated_mart.orders_daily WHERE order_date = @1",
        "SELECT channel FROM curated_mart.orders_daily WHERE order_date = @p0",
        "SELECT channel FROM curated_mart.orders_daily WHERE order_date = @`p0`",
    ):
        with pytest.raises(query_guard.QueryRejected, match="Query parameters") as caught:
            query_guard.check_sql_text(sql)
        assert caught.value.error_class == "unsupported_construct"
    with pytest.raises(query_guard.QueryRejected, match="System variables"):
        query_guard.check_sql_text("SELECT @@project_id")
    for sql in (
        "SELECT amount AS `amount@source` FROM curated.orders",
        "SELECT `what?` FROM curated.orders",
        "SELECT '@p0 ?' AS x FROM curated.orders -- @p1 ?\n",
    ):
        query_guard.check_sql_text(sql)


def test_run_query_serves_a_quoted_alias_holding_an_at_sign():
    bq = FakeBQClient(rows=[{"channel@source": "email"}], referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(ACME, bq_client=bq)
    sql = (
        "SELECT channel AS `channel@source` FROM `acme-analytics.curated_mart.orders_daily` "
        "WHERE order_date >= DATE '2026-11-01' AND order_date <= DATE '2026-11-30'"
    )
    assert as_groups(MARKETING, rt.run_query, sql)["rows"] == [{"channel@source": "email"}]


# --- Values a multi-value filter matched no row with (`unmatched_filter_values`) ----------------------------------

UNMATCHED_LEAD = (
    "Some filter values matched no rows in the date range with the other filters, so the result covers only the "
    "other values; check spelling and letter case"
)
UNMATCHED_UNLISTED = (
    UNMATCHED_LEAD + ". Which values they are does not fit in this result; pass fewer filter values to see them."
)


def with_orders_columns(cfg: GatewayConfig, *columns: ColumnSpec) -> GatewayConfig:
    """`cfg` with `columns` added to orders_daily's contract."""
    return dataclasses.replace(cfg, tables=tuple(
        dataclasses.replace(t, columns=(*t.columns, *columns)) if t.fq_name == ORDERS else t for t in cfg.tables
    ))


def no_mask_leaks(result: dict) -> None:
    """No match bitmask column, value or name reaches the caller."""
    assert "_refdesk_fmask" not in json.dumps(result)


def test_a_multi_value_filter_names_the_values_no_row_matched(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    rows = order_rows(wh.inner, *NOV)
    email = [r for r in rows if r["channel"] == "email"]

    def run(*filters):
        result = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=list(filters))
        refdesk.server.RunMetricOutput.model_validate(result)
        no_mask_leaks(result)
        return result

    typo = run({"column": "channel", "values": ["email", "TYPO"]})
    assert typo["unmatched_filter_values"] == {"channel": ["TYPO"]}
    assert typo["note"] == UNMATCHED_LEAD + ': channel: "TYPO".'
    assert (Decimal(typo["value"]), typo["matched_rows"]) == (total(email), len(email))  # the email rows only

    both = run({"column": "channel", "values": ["email", "organic"]})
    assert "unmatched_filter_values" not in both and "note" not in both

    neither = run({"column": "channel", "values": ["TYPO1", "TYPO2"]})
    assert (neither["value"], neither["matched_rows"], neither["note"]) == (None, 0, NO_MATCH)
    assert "unmatched_filter_values" not in neither

    repeated = run({"column": "channel", "values": ["email", "TYPO", "email", "TYPO"]})
    assert repeated["unmatched_filter_values"] == {"channel": ["TYPO"]}  # each value once, in the caller's order
    assert repeated["filters"] == [{"column": "channel", "values": ["email", "TYPO", "email", "TYPO"]}]

    # Every multi-value filter is checked, each with the others applied.
    two = run({"column": "channel", "values": ["XX", "email", "YY"]}, {"column": "country", "values": ["NL", "QQ", "BE"]})
    assert two["unmatched_filter_values"] == {"channel": ["XX", "YY"], "country": ["QQ"]}
    assert two["note"] == UNMATCHED_LEAD + ': channel: "XX", "YY"; country: "QQ".'
    picked = [r for r in email if r["country"] in ("NL", "BE")]
    assert (Decimal(two["value"]), two["matched_rows"]) == (total(picked), len(picked))

    # A single value, or one value given twice, is the no-match note's case, not this one.
    single = run({"column": "channel", "values": ["email", "email"]}, {"column": "country", "value": "NL"})
    assert "unmatched_filter_values" not in single and "note" not in single


def test_unmatched_values_of_int64_and_date_dimensions(estate, wh):
    rt = GatewayRuntime(with_dimensions(estate, orders=DIM, order_date=DIM), bq_client=wh)
    sql = (
        f"SELECT order_date, orders, net_revenue_eur FROM `{ORDERS}` "
        f"WHERE order_date BETWEEN DATE '{NOV[0]}' AND DATE '{NOV[1]}'"
    )
    raw = [dict(row) for row in wh.inner.query(sql).result()]
    present = min(r["orders"] for r in raw)
    counts = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[
        {"column": "orders", "values": [-1, present, 10**9]},
    ])
    assert counts["unmatched_filter_values"] == {"orders": [-1, 10**9]}
    assert counts["note"] == UNMATCHED_LEAD + ": orders: -1, 1000000000."
    picked = [r for r in raw if r["orders"] == present]
    assert (Decimal(counts["value"]), counts["matched_rows"]) == (total(picked), len(picked))

    days = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=[
        {"column": "order_date", "values": ["2026-11-03", "2026-10-15"]},
    ])
    assert days["unmatched_filter_values"] == {"order_date": ["2026-10-15"]}  # in the table, outside the date range
    picked = [r for r in raw if r["order_date"] == dt.date(2026, 11, 3)]
    assert (Decimal(days["value"]), days["matched_rows"]) == (total(picked), len(picked))
    for result in (counts, days):
        refdesk.server.RunMetricOutput.model_validate(result)
        no_mask_leaks(result)


def test_unmatched_values_of_a_bool_dimension_are_typed_parameters():
    cfg = with_orders_columns(_acme_with_dimensions(), dim("is_promo", "BOOL"))
    bq = FakeBQClient(rows=[{"metric_value": 3, "_refdesk_matched_rows": 2, "_refdesk_fmask_0": 1}],
                      referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(cfg, bq_client=bq)
    result = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV,
                       filters=[{"column": "is_promo", "values": [True, False]}])
    assert result["unmatched_filter_values"] == {"is_promo": [False]}
    assert result["note"] == UNMATCHED_LEAD + ": is_promo: false."
    ((_, executed),) = [(dry, sql) for dry, sql in bq.executed_sql if not dry]
    assert "CASE `__refdesk_src`.`is_promo` WHEN @p0[OFFSET(0)] THEN 1 WHEN @p0[OFFSET(1)] THEN 2 ELSE 0 END" in executed
    (param,) = bq.job_configs[0].query_parameters
    assert (param.name, param.array_type, param.values) == ("p0", "BOOL", [True, False])
    no_mask_leaks(result)


def test_grouped_results_name_unmatched_values_only_when_every_group_is_returned(estate, wh, events):
    rt = GatewayRuntime(with_dimensions(estate), bq_client=wh)
    rows = order_rows(wh.inner, *NOV)
    filters = [{"column": "channel", "values": ["email", "TYPO"]}]
    for group_by, expected_groups in ((["channel"], ["email"]), (["country"], sorted({r["country"] for r in rows}))):
        for served_from in ("bigquery", "refdesk_cache"):
            result = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=filters, group_by=group_by)
            assert result["served_from"] == served_from
            assert result["columns"] == [*group_by, "metric_value"]
            assert [r[group_by[0]] for r in result["rows"]] == expected_groups and result["truncated"] is False
            assert result["unmatched_filter_values"] == {"channel": ["TYPO"]}
            assert result["note"] == UNMATCHED_LEAD + ': channel: "TYPO".'
            refdesk.server.RunMetricOutput.model_validate(result)
            no_mask_leaks(result)

    weekly = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=filters, date_grain="week")
    assert weekly["unmatched_filter_values"] == {"channel": ["TYPO"]} and weekly["columns"] == ["date_bucket", "metric_value"]

    # Cut by max_rows: TYPO could be in a group that was not returned, so nothing is claimed.
    cut = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=filters, group_by=["country"], max_rows=2)
    assert (len(cut["rows"]), cut["truncated"], cut["truncated_reason"]) == (2, True, "row_cap")
    assert "unmatched_filter_values" not in cut and "note" not in cut and cut["hint"].startswith("Only 2 of 6 groups")
    no_mask_leaks(cut)

    logged = [e for e in events if e["event"] == "query" and e.get("tool") == "run_metric"]
    assert [(e["rows_returned"], e["truncated"]) for e in logged[-2:]] == [(len(weekly["rows"]), False), (2, True)]
    valid_telemetry(events)


class DryRunSchemas(Recording):
    """The warehouse, its dry runs reporting the result schema as BigQuery's do (the local engine's report none): the
    schema the engine types for the same query and parameters when it runs them."""

    def query(self, sql, job_config=None):
        job = super().query(sql, job_config=job_config)
        if getattr(job_config, "dry_run", False):
            parameters = list(job_config.query_parameters or ())
            ran = self.inner.query(sql, job_config=bigquery.QueryJobConfig(query_parameters=parameters))
            job.schema = list(ran.result().schema)
        return job


def test_the_bitmask_columns_are_flat_and_strict_flat_schema_serves_them(estate, wh):
    cfg = with_dimensions(estate)
    cfg = dataclasses.replace(cfg, strict_flat_schema=True, limits=dataclasses.replace(cfg.limits, result_cache_s=0))
    wh = DryRunSchemas(wh.inner)
    rt = GatewayRuntime(cfg, bq_client=wh)
    filters = [{"column": "channel", "values": ["email", "TYPO"]}]
    scalar = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=filters)
    grouped = as_groups(FINANCE, rt.run_metric, "net_revenue", *NOV, filters=filters, group_by=["country"])
    for result in (scalar, grouped):
        assert result["unmatched_filter_values"] == {"channel": ["TYPO"]} and result["served_from"] == "bigquery"
        no_mask_leaks(result)
    executed = [sql for sql, config in wh.sent if not getattr(config, "dry_run", False)]
    simple_case = "BIT_OR(CASE `__refdesk_src`.`channel` WHEN @p0[OFFSET(0)] THEN 1 WHEN @p0[OFFSET(1)] THEN 2 ELSE 0 END)"
    assert len(executed) == 2 and all(simple_case in sql for sql in executed)


def test_the_bitmask_never_takes_a_group_by_dimensions_name():
    clash = "_refdesk_fmask_0"
    cfg = with_orders_columns(_acme_with_dimensions(), dim(clash))
    rows = [{clash: "x", "metric_value": 1, "_refdesk_fmask1_0": 1}]
    bq = FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(cfg, bq_client=bq)
    result = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV,
                       filters=[{"column": "channel", "values": ["email", "TYPO"]}], group_by=[clash])
    ((_, executed),) = [(dry, sql) for dry, sql in bq.executed_sql if not dry]
    assert "AS `_refdesk_fmask1_0`" in executed and f"AS `{clash}`," in executed
    assert result["columns"] == [clash, "metric_value"] and result["rows"] == [{clash: "x", "metric_value": 1}]
    assert result["unmatched_filter_values"] == {"channel": ["TYPO"]}


def test_each_distinct_value_gets_one_bit_up_to_the_fiftieth():
    compiled = SimpleNamespace(column_sql=lambda name: f"`s`.`{name}`")
    item = query_guard.MetricFilter("channel", "STRING", ("a", "b", "a", "c"), True)
    (mask,) = query_guard.ExecutableMetric.filter_masks(compiled, query_guard.MetricRequest(filters=(
        query_guard.MetricFilter("country", "STRING", ("NL",), False),
        item,
        query_guard.MetricFilter("tier", "INT64", (1, 1), True),
    )))
    assert (mask.column, mask.name, mask.parameter, mask.values, mask.offsets) == (
        "channel", "_refdesk_fmask_1", "p1", ("a", "b", "c"), (0, 1, 3),
    )
    assert mask.unmatched(0b101) == ["b"] and mask.unmatched(0) == ["a", "b", "c"]
    many = query_guard.MetricFilter("channel", "STRING", tuple(f"v{i}" for i in range(50)), True)
    (wide,) = query_guard.ExecutableMetric.filter_masks(compiled, query_guard.MetricRequest(filters=(many,)))
    sql = query_guard.ExecutableMetric._mask_sql(compiled, wide)
    assert sql.startswith("COALESCE(BIT_OR(CASE `s`.`channel` WHEN @p0[OFFSET(0)] THEN 1 WHEN @p0[OFFSET(1)] THEN 2 ")
    assert f" WHEN @p0[OFFSET(49)] THEN {2**49} ELSE 0 END" in sql and 2**49 < 2**63 - 1 and str(2**50) not in sql


def _unmatched_gateway(rows: list[dict]):
    return http_gateway(_acme_with_dimensions(), FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF]))


@pytest.mark.parametrize("version", VERSIONS)
def test_unmatched_values_validate_against_the_published_output_schema(version):
    with _unmatched_gateway([{"metric_value": 4, "_refdesk_matched_rows": 2, "_refdesk_fmask_0": 2}]) as gw:
        wire = KeyedWire(gw.client, version)
        (tool,) = [t for t in wire.result("tools/list")["tools"] if t["name"] == "run_metric"]
        published = tool["outputSchema"]["properties"]["unmatched_filter_values"]
        assert "additionalProperties" in json.dumps(published)
        args = {"metric_id": "net_revenue", "start_date": NOV[0], "end_date": NOV[1],
                "filters": [{"column": "channel", "values": ["TYPO", "email"]}]}
        result = wire.call("run_metric", args).message["result"]
        for shown in (result["structuredContent"], json.loads(result["content"][0]["text"])):
            jsonschema.validate(shown, tool["outputSchema"])
            assert shown["unmatched_filter_values"] == {"channel": ["TYPO"]}
            no_mask_leaks(shown)
        gw.bq._rows = [{"channel": "email", "metric_value": 4, "_refdesk_fmask_0": 2}]
        result = wire.call("run_metric", {**args, "group_by": ["channel"]}).message["result"]
        for shown in (result["structuredContent"], json.loads(result["content"][0]["text"])):
            jsonschema.validate(shown, tool["outputSchema"])
            assert shown["unmatched_filter_values"] == {"channel": ["TYPO"]} and shown["columns"] == ["channel", "metric_value"]
            no_mask_leaks(shown)


def _many_values(width: int) -> list[dict]:
    return [{"column": "channel", "values": [f"{i:02d}" + "v" * (width - 2) for i in range(50)]}]


def test_a_long_unmatched_list_never_breaks_the_64_kib_cap():
    size = refdesk.mcp_common.estimate_tool_result_bytes
    cap = refdesk.server.MAX_RESULT_BYTES
    row = {"metric_value": 1, "_refdesk_matched_rows": 1, "_refdesk_fmask_0": 1}  # only the first value matched
    rt = GatewayRuntime(_acme_with_dimensions(), bq_client=FakeBQClient(rows=[row], referenced_tables=[ORDERS_REF]))

    short = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, filters=_many_values(40))
    assert short["unmatched_filter_values"] == {"channel": _many_values(40)[0]["values"][1:]}
    assert short["note"].startswith(UNMATCHED_LEAD + ': channel: "01') and short["note"].endswith(" and 24 more.")
    assert size(short, stamp_reserve=rt.stamp_reserve) <= cap

    long = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, filters=_many_values(400))
    assert "unmatched_filter_values" not in long and long["note"] == UNMATCHED_UNLISTED
    assert size(long, stamp_reserve=rt.stamp_reserve) <= cap

    # Grouped: when the listed values do not fit (300-character values), or fit only by cutting groups (25 groups
    # of 100-character values keep 19), the note alone is added and every group stays.
    for width, count in ((300, 10), (100, 25)):
        groups = [{"country": f"{i:02d}" + "c" * 900, "metric_value": i, "_refdesk_fmask_0": 1} for i in range(count)]
        rt = GatewayRuntime(_acme_with_dimensions(), bq_client=FakeBQClient(rows=groups, referenced_tables=[ORDERS_REF]))
        grouped = as_groups(
            MARKETING, rt.run_metric, "net_revenue", *NOV, filters=_many_values(width), group_by=["country"],
        )
        assert (len(grouped["rows"]), grouped["truncated"]) == (count, False)
        assert "unmatched_filter_values" not in grouped and grouped["note"] == UNMATCHED_UNLISTED
        assert size(grouped, stamp_reserve=rt.stamp_reserve) <= cap


def _fresh_and_cached(rows: list[dict], cfg: GatewayConfig | None = None, **kwargs) -> tuple[dict, dict]:
    """A run_metric call made twice: once from BigQuery, once from the shared cache, both inside the 64 KiB cap."""
    bq = FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(cfg or _acme_with_dimensions(), bq_client=bq)
    fresh = as_groups(MARKETING, rt.run_metric, "net_revenue", **kwargs)
    cached = as_groups(MARKETING, rt.run_metric, "net_revenue", **kwargs)
    assert (fresh["served_from"], cached["served_from"]) == ("bigquery", "refdesk_cache")
    assert len([sql for dry, sql in bq.executed_sql if not dry]) == 1
    for result in (fresh, cached):
        no_mask_leaks(result)
        assert refdesk.mcp_common.estimate_tool_result_bytes(result, stamp_reserve=rt.stamp_reserve) <= (
            refdesk.server.MAX_RESULT_BYTES
        )
    return fresh, cached


def _day_channel_rows() -> list[dict]:
    """90 days x 4 channels, filtered on two countries that both matched: 360 groups that fit 64 KiB only without
    the bitmask column."""
    first = dt.date(2026, 5, 1)
    return [
        {"date_bucket": first + dt.timedelta(days=day), "channel": channel, "metric_value": Decimal("1234.56"),
         "_refdesk_fmask_0": bits}
        for day in range(90) for channel, bits in (("email", 3), ("organic", 3), ("paid_search", 1), ("social", 2))
    ]


def _country_rows(bits: int) -> list[dict]:
    """650 short country groups, filtered on two channels: they fit 64 KiB only without the bitmask column."""
    return [{"country": f"C{i:03d}", "metric_value": 12345, "_refdesk_fmask_0": bits} for i in range(650)]


@pytest.mark.parametrize("rows, request_args", [
    (_day_channel_rows(), {"start_date": "2026-05-01", "end_date": "2026-07-29", "date_grain": "day",
                           "group_by": ["channel"], "filters": [{"column": "country", "values": ["NL", "BE"]}]}),
    (_country_rows(3), {"start_date": NOV[0], "end_date": NOV[1], "group_by": ["country"],
                        "filters": [{"column": "channel", "values": ["email", "organic"]}]}),
], ids=["360-day-channel-groups", "650-country-groups"])
def test_the_hidden_bitmask_never_costs_a_group_that_fits(rows, request_args):
    fresh, cached = _fresh_and_cached(rows, max_rows=1000, **request_args)
    expected = [{key: value for key, value in row.items() if key != "_refdesk_fmask_0"} for row in rows]
    for result in (fresh, cached):
        assert (len(result["rows"]), result["total_rows"], result["truncated"]) == (len(rows), len(rows), False)
        assert [{**row, "date_bucket": dt.date.fromisoformat(row["date_bucket"])} if "date_bucket" in row else row
                for row in result["rows"]] == [
            {**row, "metric_value": str(row["metric_value"])} if isinstance(row["metric_value"], Decimal) else row
            for row in expected
        ]
        assert "unmatched_filter_values" not in result and "note" not in result
    assert fresh["rows"] == cached["rows"]


def test_a_many_group_partial_match_reports_its_unmatched_values_fresh_and_cached():
    fresh, cached = _fresh_and_cached(
        _country_rows(1), start_date=NOV[0], end_date=NOV[1], group_by=["country"], max_rows=1000,
        filters=[{"column": "channel", "values": ["email", "TYPO"]}],
    )
    for result in (fresh, cached):
        assert (len(result["rows"]), result["truncated"]) == (650, False)
        assert result["unmatched_filter_values"] == {"channel": ["TYPO"]}
        assert result["note"] == UNMATCHED_LEAD + ': channel: "TYPO".'
    scalar = [{"metric_value": 4, "_refdesk_matched_rows": 2, "_refdesk_fmask_0": 1}]
    for result in _fresh_and_cached(scalar, start_date=NOV[0], end_date=NOV[1],
                                    filters=[{"column": "channel", "values": ["email", "TYPO"]}]):
        assert result["unmatched_filter_values"] == {"channel": ["TYPO"]} and result["value"] == 4


def _long_dimensions() -> list[str]:
    """Ten dimension names at the published 160-character limit of a filter's `column`."""
    return [f"d{i}_" + "x" * (refdesk.semantic.MAX_LOOKUP_QUERY_CHARS - 3) for i in range(10)]


def test_the_largest_published_filter_shape_compiles_well_under_the_sql_limit():
    names = _long_dimensions()
    cfg = with_orders_columns(_acme_with_dimensions(), *(dim(name) for name in names))
    row = {"metric_value": 4, "_refdesk_matched_rows": 2, **{f"_refdesk_fmask_{i}": 2**50 - 1 for i in range(10)}}
    bq = FakeBQClient(rows=[row], referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(cfg, bq_client=bq)
    filters = [{"column": name, "values": [f"v{j:02d}" for j in range(50)]} for name in names]
    result = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, filters=filters)
    assert result["value"] == 4 and "unmatched_filter_values" not in result
    ((_, executed),) = [(dry, sql) for dry, sql in bq.executed_sql if not dry]
    # Each bitmask names its column once: 10 filters x 50 values stay a fraction of the default 100,000 characters.
    assert executed.count("BIT_OR(CASE ") == 10 and cfg.limits.max_sql_chars == 100_000
    assert len(executed) < 25_000
    query_guard.check_sql_text(executed, max_chars=cfg.limits.max_sql_chars, allow_parameters=True)


@pytest.mark.parametrize("group_by, rows", [
    ([], [{"metric_value": 4, "_refdesk_matched_rows": 2}]),
    (["country"], [{"country": "NL", "metric_value": 4}]),
], ids=["scalar", "grouped"])
def test_bitmasks_that_would_pass_the_operators_sql_limit_are_left_out(group_by, rows):
    filters = [{"column": "channel", "values": ["email", "TYPO"]}]
    compiled = query_guard.check_executable_metrics(_acme_with_dimensions())["metric:commerce/net_revenue"]
    dims = query_guard.metric_dimensions(compiled.table)
    days = (dt.date.fromisoformat(NOV[0]), dt.date.fromisoformat(NOV[1]))
    masked, _ = compiled.query(*days, query_guard.metric_request(compiled, dims, filters=filters, group_by=group_by))
    plain, _ = compiled.query(*days, query_guard.metric_request(compiled, dims, group_by=group_by, filters=[
        {"column": "channel", "values": ["email"]},  # one value: the same query without a bitmask
    ]))
    assert "_refdesk_fmask" in masked and "_refdesk_fmask" not in plain
    cfg = _acme_with_dimensions()
    cap = (len(plain) + len(masked)) // 2  # the query fits; its bitmask would not
    cfg = dataclasses.replace(cfg, limits=dataclasses.replace(cfg.limits, max_sql_chars=cap))
    bq = FakeBQClient(rows=rows, referenced_tables=[ORDERS_REF])
    result = as_groups(MARKETING, GatewayRuntime(cfg, bq_client=bq).run_metric, "net_revenue", *NOV,
                       filters=filters, group_by=group_by)
    assert "unmatched_filter_values" not in result and "note" not in result
    assert result["value"] == 4 if not group_by else result["rows"] == [{"country": "NL", "metric_value": 4}]
    ((_, executed),) = [(dry, sql) for dry, sql in bq.executed_sql if not dry]
    assert "_refdesk_fmask" not in executed and len(executed) <= cap


def test_one_filter_column_keeps_one_fingerprint_whatever_its_list_length(events):
    bq = FakeBQClient(rows=[{"metric_value": 4, "_refdesk_matched_rows": 2}], referenced_tables=[ORDERS_REF])
    rt = GatewayRuntime(_acme_with_dimensions(), bq_client=bq)
    for values in (["email"], ["email", "organic"], ["email", "organic", "TYPO"]):
        as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "values": values}])
    as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "country", "values": ["NL", "BE"]}])
    executed = [sql for dry, sql in bq.executed_sql if not dry]
    assert len(set(executed)) == 4  # the bitmasks differ, so the query texts do
    channel_1, channel_2, channel_3, country = [e["sql_fingerprint"] for e in events if e.get("event") == "query"]
    assert channel_1 == channel_2 == channel_3 != country
    valid_telemetry(events)


def test_the_note_shows_non_ascii_values_legibly_and_escapes_control_characters():
    long = "Ünïcödé-" * 12  # 96 characters
    values = ["email", "Zürich", long, "a\u202eb\x85c\x07"]
    row = {"metric_value": 4, "_refdesk_matched_rows": 2, "_refdesk_fmask_0": 1}
    rt = GatewayRuntime(_acme_with_dimensions(), bq_client=FakeBQClient(rows=[row], referenced_tables=[ORDERS_REF]))
    result = as_groups(MARKETING, rt.run_metric, "net_revenue", *NOV, filters=[{"column": "channel", "values": values}])
    assert result["unmatched_filter_values"] == {"channel": values[1:]}
    assert result["note"] == (
        UNMATCHED_LEAD + ': channel: "Zürich", "' + long[:60] + '\u2026", "a\\u202eb\\u0085c\\u0007".'
    )
    assert "\u202e" not in result["note"] and "\x85" not in result["note"]
