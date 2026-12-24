"""v0.4 #25: run_query's `format: "columns"`, a compact row shape for wide results.

Every tool result carries its rows twice, in the text block and as structuredContent, inside one 64 KiB budget, so the
default row objects leave roughly 30 KiB for row data and repeat every column name on every row. `format: "columns"`
sends each row as an array of its values in `columns` order and marks the result `format: "columns"`; the default stays
exactly as it was. Rows are fitted in the shape they are sent, and each shape has its own cached and in-flight
results, so a "columns" caller gets every row its shape fits and a "rows" caller never receives arrays.

Each test calls run_query with `format`, which a gateway without the feature refuses, or asserts the hint it brought,
so each fails on its own there.
"""
from __future__ import annotations

import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import date, datetime, timezone
from decimal import Decimal

import jsonschema
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from test_mcp_contract import (
    ACME,
    BOUNDED_SQL,
    MODERN,
    ORDERS_REF,
    VERSIONS,
    _call,
    _gateway,
    _listed_tools,
    _success,
    _tool_error,
    _wire,
)
from test_server_and_triage import (
    OBS_CONFIG,
    REQUEST_SQL,
    FakeBQClient,
    _assert_longest_fitting_prefix,
    _caller,
    _events,
)

import refdesk.server
from refdesk.config import load_gateway_config
from refdesk.mcp_common import MAX_RESULT_BYTES, result_bytes, tool_result
from refdesk.query_guard import jsonable
from refdesk.server import GatewayRuntime

# A wide reporting table: 14 descriptive column names, short values.
WIDE_COLUMNS = (
    "order_date", "order_id", "customer_segment", "marketing_channel", "campaign_name", "device_category",
    "country_code", "region_name", "product_category", "gross_revenue_eur", "net_revenue_eur", "discount_eur",
    "units_sold", "is_first_order",
)
NAN = float("nan")  # one object, so rows that hold it compare equal to themselves


def _wide_row(i: int) -> dict:
    values = (
        date(2026, 11, 1 + i % 28), 100_000 + i, "smb", "paid_search", "bf_2026", "mobile", "NL", "north_holland",
        "audio", Decimal("123.45"), Decimal("100.00"), Decimal("23.45"), i % 7, i % 2 == 0,
    )
    return dict(zip(WIDE_COLUMNS, values))


WIDE_ROWS = [_wide_row(i) for i in range(1_000)]


def _special_row(i: int) -> dict:
    """Every cell kind `jsonable` converts or `tool_result` rewrites: NaN and infinities (sent as null), NUMERIC as
    exact strings (a non-finite one as its name), DATE and TIMESTAMP as ISO strings, BYTES as hex, NULL, and text that
    costs 2 to 6 escaped bytes per character in the text copy."""
    return {
        "nan": NAN, "inf": float("inf"), "neg_inf": float("-inf"), "amount": Decimal("1234.50"),
        "bad_amount": Decimal("NaN"), "ts": datetime(2026, 12, 1, 8, 30, tzinfo=timezone.utc), "day": date(2026, 12, 1),
        "raw": b"\x00\xff", "missing": None, "n": i, "note": '中"\\\n' * 50,
    }


SPECIAL_ROWS = [_special_row(i) for i in range(400)]


def _sent(rows: list[dict], columnar: bool) -> list:
    """`rows` as run_query builds them: cells through `jsonable`, as objects or as arrays in column order."""
    columns = list(rows[0])
    cells = [{key: jsonable(value) for key, value in row.items()} for row in rows]
    return [[row[name] for name in columns] for row in cells] if columnar else cells


def _runtime(rows: list[dict], **limits) -> tuple[GatewayRuntime, FakeBQClient]:
    cfg = load_gateway_config(OBS_CONFIG)
    bq = FakeBQClient(rows=rows)
    return GatewayRuntime(replace(cfg, limits=replace(cfg.limits, **limits)), bq_client=bq), bq


def test_columns_follow_the_column_order_and_the_default_shape_is_unchanged():
    rows = [
        {"order_date": date(2026, 12, 1), "channel": "email", "net_revenue_eur": Decimal("10.50"), "orders": 3},
        # The same columns, keys in another order: positions follow `columns`, never a row's own key order.
        {"orders": 4, "net_revenue_eur": Decimal("7.25"), "channel": "paid_search", "order_date": date(2026, 12, 2)},
    ]
    rt, bq = _runtime(rows)
    default = rt.run_query(REQUEST_SQL)
    explicit = rt.run_query(REQUEST_SQL, format="rows")
    compact = rt.run_query(REQUEST_SQL, format="columns")

    assert "format" not in default and default["columns"] == ["order_date", "channel", "net_revenue_eur", "orders"]
    assert default["rows"] == [
        {"order_date": "2026-12-01", "channel": "email", "net_revenue_eur": "10.50", "orders": 3},
        {"order_date": "2026-12-02", "channel": "paid_search", "net_revenue_eur": "7.25", "orders": 4},
    ]
    # Omitting format is format "rows": the same result, served from the same cache entry.
    assert explicit["served_from"] == "refdesk_cache" and explicit["rows"] == default["rows"] and "format" not in explicit
    assert compact["format"] == "columns" and compact["columns"] == default["columns"]
    assert compact["rows"] == [["2026-12-01", "email", "10.50", 3], ["2026-12-02", "paid_search", "7.25", 4]]
    assert compact["rows"] == [[row[name] for name in compact["columns"]] for row in default["rows"]]
    for key in ("job_id", "total_rows", "truncated", "truncated_reason", "bytes_scanned", "data_as_of_utc"):
        assert compact[key] == default[key], key
    assert compact["served_from"] == "bigquery" and len(bq.job_configs) == 2  # its own job, not the rows entry


def test_a_wide_table_fits_far_more_rows_as_columns_under_the_same_cap():
    as_rows = _runtime(WIDE_ROWS)[0].run_query(REQUEST_SQL, max_rows=1_000)
    as_columns = _runtime(WIDE_ROWS)[0].run_query(REQUEST_SQL, max_rows=1_000, format="columns")
    kept_rows, kept_columns = len(as_rows["rows"]), len(as_columns["rows"])
    assert kept_columns >= 2 * kept_rows > 0, (kept_rows, kept_columns)  # 14 names no longer repeated on every row
    for result in (as_rows, as_columns):
        assert (result["truncated"], result["truncated_reason"], result["total_rows"]) == (True, "response_size_cap", 1_000)
    # Each holds the longest prefix whose whole result fits 64 KiB in its own shape: one more row would not.
    _assert_longest_fitting_prefix(as_rows, _sent(WIDE_ROWS, columnar=False))
    _assert_longest_fitting_prefix(as_columns, _sent(WIDE_ROWS, columnar=True))
    # The hint says why so few rows fit, and offers format "columns" only to a result not already in it.
    common = "rows. The limit counts every row twice (text and structuredContent)."
    assert as_rows["hint"] == (
        f"Result truncated at the 64 KiB response limit after {kept_rows} of 1000 {common} Pass format \"columns\" to "
        "fit more rows, select fewer or narrower columns, or aggregate in SQL. Dashboards must display a partial-data "
        "warning."
    )
    assert as_columns["hint"] == (
        f"Result truncated at the 64 KiB response limit after {kept_columns} of 1000 {common} Select fewer or narrower "
        "columns, or aggregate in SQL. Dashboards must display a partial-data warning."
    )


def test_a_cut_that_kept_no_row_never_offers_format_columns():
    """A 40 KB cell is too big for the budget however its row is shaped, so when not even the first row fits, the hint
    in the default row objects keeps only the advice that can help."""
    rows = [{"order_date": date(2026, 12, 1), "note": "x" * 40_000}, {"order_date": date(2026, 12, 2), "note": "y"}]
    result = _runtime(rows)[0].run_query(REQUEST_SQL, max_rows=2)
    assert "format" not in result and (result["rows"], result["total_rows"]) == ([], 2)
    assert (result["truncated"], result["truncated_reason"]) == (True, "response_size_cap")
    assert result["hint"] == (
        "Result truncated at the 64 KiB response limit after 0 of 2 rows. The limit counts every row twice (text and "
        "structuredContent). Select fewer or narrower columns, or aggregate in SQL. Dashboards must display a "
        "partial-data warning."
    )


@pytest.mark.parametrize("row_format", ["rows", "columns"])
def test_each_shape_is_measured_exactly_with_nan_decimals_dates_and_escapes(row_format):
    columnar = row_format == "columns"
    result = _runtime(SPECIAL_ROWS)[0].run_query(REQUEST_SQL, max_rows=400, format=row_format)
    assert result["truncated_reason"] == "response_size_cap" and 0 < len(result["rows"]) < 400
    _assert_longest_fitting_prefix(result, _sent(SPECIAL_ROWS, columnar))
    # What the client gets: NaN and infinities as null in both copies, every other cell as `jsonable` wrote it.
    sent = tool_result(result)
    first = {
        "nan": None, "inf": None, "neg_inf": None, "amount": "1234.50", "bad_amount": "NaN",
        "ts": "2026-12-01T08:30:00+00:00", "day": "2026-12-01", "raw": "00ff", "missing": None, "n": 0,
        "note": '中"\\\n' * 50,
    }
    assert sent.structured_content["rows"][0] == (list(first.values()) if columnar else first)
    assert json.loads(sent.content[0].text) == sent.structured_content


@pytest.mark.parametrize("first_format", ["rows", "columns"])
def test_rows_and_columns_never_share_a_cached_result(first_format, caplog):
    second_format = "columns" if first_format == "rows" else "rows"
    rt, bq = _runtime(WIDE_ROWS)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        results = {
            (fmt, served): rt.run_query(REQUEST_SQL, max_rows=1_000, format=fmt)
            for fmt, served in ((first_format, "fresh"), (second_format, "fresh"),
                                (first_format, "cached"), (second_format, "cached"))
        }
    assert len(bq.job_configs) == 2  # one job per shape, whichever came first
    for (fmt, served), result in results.items():
        assert result["served_from"] == ("bigquery" if served == "fresh" else "refdesk_cache"), (fmt, served)
        _assert_longest_fitting_prefix(result, _sent(WIDE_ROWS, columnar=fmt == "columns"))
        if fmt == "rows":
            assert "format" not in result and all(isinstance(row, dict) for row in result["rows"])
        else:
            assert result["format"] == "columns" and all(isinstance(row, list) for row in result["rows"])
    # A cached "columns" answer keeps its own, larger capacity, never the rows-format cut.
    for served in ("fresh", "cached"):
        assert len(results["columns", served]["rows"]) >= 2 * len(results["rows", served]["rows"])
    logged = [(e["served_from"], e["rows_returned"]) for e in _events(caplog) if e["event"] == "query"]
    assert logged == [(r["served_from"], len(r["rows"])) for r in results.values()]


@pytest.mark.parametrize("result_cache_s", [300, 0])
def test_concurrent_rows_and_columns_callers_never_share_a_job(monkeypatch, result_cache_s):
    """Three identical queries race past their own policy checks: the two "columns" callers share one job
    (singleflight, also with the result cache off), and the "rows" caller runs its own."""
    rt, bq = _runtime(WIDE_ROWS, result_cache_s=result_cache_s)
    bq._result_delay = 0.2  # the leader's job is still running when the others arrive
    formats = ("rows", "columns", "columns")
    checked = threading.Barrier(len(formats), timeout=10)
    real_check = refdesk.server.check_ast_and_policies

    def check_then_wait(*args, **kwargs):
        out = real_check(*args, **kwargs)
        checked.wait()
        return out

    monkeypatch.setattr(refdesk.server, "check_ast_and_policies", check_then_wait)

    def call(i: int):
        with _caller(client=f"client_{i}", actor=f"a_{i}"):
            return rt.run_query(REQUEST_SQL, max_rows=1_000, format=formats[i])

    with ThreadPoolExecutor(max_workers=len(formats)) as pool:
        as_rows, *as_columns = pool.map(call, range(len(formats)))
    assert len(bq.job_configs) == 2 and not rt._inflight
    assert as_rows["served_from"] == "bigquery" and "format" not in as_rows
    assert all(isinstance(row, dict) for row in as_rows["rows"])
    assert sorted(r["served_from"] for r in as_columns) == ["bigquery", "refdesk_cache"]
    for result in as_columns:
        assert result["format"] == "columns" and len(result["rows"]) >= 2 * len(as_rows["rows"])
        _assert_longest_fitting_prefix(result, _sent(WIDE_ROWS, columnar=True))


def test_the_runtime_refuses_an_unknown_format_before_any_work(caplog):
    rt, bq = _runtime(WIDE_ROWS, actor_requests_per_minute=1)
    with caplog.at_level(logging.INFO, logger="refdesk"):
        for bad in ("csv", "COLUMNS", "", None, ["columns"]):
            with pytest.raises(ToolError) as raised:
                rt.run_query(REQUEST_SQL, format=bad)
            assert str(raised.value) == 'format must be "rows" or "columns".'
    assert bq.executed_sql == [] and _events(caplog) == []
    # A refused call is not counted against the caller's one query per minute.
    assert rt.run_query(REQUEST_SQL, format="columns")["format"] == "columns"


def _row_format_rows() -> list[dict]:
    return [
        {"order_date": date(2026, 12, 1), "channel": "email", "net_revenue_eur": Decimal("10.50"), "share": NAN,
         "orders": 3, "returning": True, "coupon": None},
        {"order_date": date(2026, 12, 2), "channel": "paid_search", "net_revenue_eur": Decimal("7.25"), "share": 0.5,
         "orders": 4, "returning": False, "coupon": "XMAS"},
    ]


@pytest.mark.parametrize("version", VERSIONS)
def test_both_row_shapes_validate_against_the_advertised_output_schema(version):
    bq = FakeBQClient(rows=_row_format_rows(), referenced_tables=[ORDERS_REF])
    with _wire(_gateway(ACME, bq=bq), version) as wire:
        tool = next(t for t in _listed_tools(wire) if t["name"] == "run_query")
        default = _success(_call(wire, "run_query", {"sql": BOUNDED_SQL}))
        as_rows = _success(_call(wire, "run_query", {"sql": BOUNDED_SQL, "format": "rows"}))
        as_columns = _success(_call(wire, "run_query", {"sql": BOUNDED_SQL, "format": "columns"}))
    advertised = tool["inputSchema"]["properties"]["format"]
    assert (advertised["type"], advertised["enum"], advertised["default"]) == ("string", ["rows", "columns"], "rows")
    assert 'format "columns"' in tool["description"] and len(tool["description"]) < 250
    validator = jsonschema.Draft202012Validator(tool["outputSchema"])
    for structured in (default, as_rows, as_columns):
        validator.validate(structured)  # what a client checking structuredContent against outputSchema does
    assert "format" not in default and "format" not in as_rows
    assert (as_rows["columns"], as_rows["rows"]) == (default["columns"], default["rows"])
    assert default["rows"][0] == {
        "order_date": "2026-12-01", "channel": "email", "net_revenue_eur": "10.50", "share": None, "orders": 3,
        "returning": True, "coupon": None,
    }
    assert as_columns["format"] == "columns" and as_columns["columns"] == default["columns"]
    assert as_columns["rows"] == [[row[name] for name in default["columns"]] for row in default["rows"]]
    # The schema still tells the shapes apart: no mixed rows, and no format value the server never sends.
    assert not validator.is_valid({**as_columns, "rows": [as_columns["rows"][0], default["rows"][0]]})
    assert not validator.is_valid({**as_columns, "format": "rows"})


@pytest.mark.parametrize("version", VERSIONS)
def test_columns_on_the_wire_keep_the_longest_prefix_that_fits(version):
    bq = FakeBQClient(rows=SPECIAL_ROWS, referenced_tables=[ORDERS_REF])
    with _wire(_gateway(ACME, bq=bq), version) as wire:
        reply = _call(wire, "run_query", {"sql": BOUNDED_SQL, "max_rows": 400, "format": "columns"})
    structured = _success(reply)  # under 64 KiB, its text block the same JSON as structuredContent
    kept = len(structured["rows"])
    assert structured["format"] == "columns" and structured["truncated_reason"] == "response_size_cap" and kept > 0
    on_the_wire = tool_result({"rows": _sent(SPECIAL_ROWS, columnar=True)}).structured_content["rows"]  # NaN as null
    assert structured["rows"] == on_the_wire[:kept]
    if version == MODERN:  # the serverInfo stamp the runtime reserves is on the wire: the fit is exact
        more = {**structured, "rows": on_the_wire[:kept + 1],
                "hint": structured["hint"].replace(f"after {kept} of", f"after {kept + 1} of")}
        text = json.dumps(more, separators=(",", ":"), ensure_ascii=False)
        bigger = {**reply.message["result"], "structuredContent": more, "content": [{"type": "text", "text": text}]}
        assert result_bytes(bigger) > MAX_RESULT_BYTES  # one more row would not have fit


@pytest.mark.parametrize("version", VERSIONS)
def test_an_unknown_format_is_refused_before_bigquery(version):
    bq = FakeBQClient(referenced_tables=[ORDERS_REF])
    with _wire(_gateway(ACME, bq=bq), version) as wire:
        for bad in ("csv", "COLUMNS", "", ["columns"], None, 1, True):
            text = _tool_error(_call(wire, "run_query", {"sql": BOUNDED_SQL, "format": bad}))
            assert text.startswith("Invalid arguments for run_query: format: "), (bad, text)
            assert "csv" not in text and "COLUMNS" not in text  # no value the caller sent is echoed
    assert bq.executed_sql == []
