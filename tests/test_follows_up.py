"""`follows_up` (#26): one request per root report in `v_demand_clusters`, and a clear error for views that predate it.

The view cases run the real `terraform/views.tf` SQL in the DuckDB eval warehouse; the writer cases assert on the
CloudEvent and the sink line `report_feedback` emits.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
from collections import Counter

import jsonschema
import pytest
from google.api_core.exceptions import BadRequest
from google.cloud import bigquery
from test_demand import FB, _row
from test_mcp_contract import GATEWAY_PROFILES, VALID_ARGS, VERSIONS, _call, _gateway, _listed_tools, _success, _tool_error, _wire
from test_triage_live import CONFIG, FEEDBACK, ROOT, FakeBigQuery

from evals.warehouse import sink
from evals.warehouse.client import LocalBigQueryClient
from refdesk import evidence, notify
from refdesk import server as server_module
from refdesk import spec as S
from refdesk.cli import main
from refdesk.config import load_gateway_config
from refdesk.feedback import FOLLOWS_UP_INPUT_PATTERN, FeedbackRejected, RateLimiter, build_feedback_event
from refdesk.server import GatewayRuntime
from refdesk.shipped import ShippedEntry

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 15, 5, 30, tzinfo=UTC)
SCHEMAS = ROOT / "schemas"
FEEDBACK_SCHEMA = jsonschema.Draft202012Validator(json.loads((SCHEMAS / "feedback.v1.schema.json").read_text()))
TELEMETRY_SCHEMA = jsonschema.Draft202012Validator(json.loads((SCHEMAS / "telemetry.v1.schema.json").read_text()))
ACME_CONFIG = load_gateway_config(ROOT / "examples/acme-commerce/gateway.yaml")
ROOT_ID = "fb_0123456789abcdef"
STALE = (
    "The telemetry/feedback views in BigQuery are from an older Refdesk version (missing column `follows_up`). "
    "Refresh them with `refdesk views --print` or Terraform Stage 3."
)

FOLLOWS_UP_ACCEPTED = {
    "fb_0123456789abcdef": "fb_0123456789abcdef",
    "fb_0123456789ab": "fb_0123456789ab",                      # 12 hex, the schema's shortest id
    "fb_" + "a" * 32: "fb_" + "a" * 32,                       # 32 hex, its longest
    " \tfb_0123456789abcdef\u3000": "fb_0123456789abcdef",     # outer white space is stripped
    "": "",
}
FOLLOWS_UP_REJECTED = (
    "fb_0123456789ABCDEF", "FB_0123456789abcdef", "fb_0123456789a", "fb_" + "a" * 33, "fb_0123456789abcdeg",
    "feedback_0123456789ab", "fb_01234567 89abcdef", "`fb_0123456789abcdef`", "fb_0123456789abcdef\x1f",
    "fb_0123456789abcdef,fb_0123456789abcdee", "https://example.com/fb_0123456789abcdef",
)


def _build(limiter: RateLimiter | None = None, **kwargs):
    return build_feedback_event(
        config=ACME_CONFIG, rate_limiter=limiter or RateLimiter(100), client="claude_ai", actor_id="a_0123456789abcdef",
        actor_groups=("group:default/analytics",), rid="rid-1", trace_id="trace-1", kind="data_gap",
        summary="Need discount codes on daily orders for the promo review.", missing_entity="discount_code",
        related_tables=["curated_mart.orders_daily"], **kwargs,
    )


def _sink_line(payload) -> dict:
    return {**payload.log_record, "severity": "INFO", "logger": "refdesk"}


# --- The writer ----------------------------------------------------------------------------------------------------

def test_a_report_without_follows_up_is_unchanged():
    plain, empty = _build(), _build(follows_up="")
    for payload in (plain, empty):
        assert "follows_up" not in payload.cloudevent["data"] and "follows_up" not in payload.log_record

    def normalized(payload):  # the id and time differ per call; every other byte is the same
        record = {**payload.log_record, "feedback_id": "", "ce_time": "", "id": ""}
        return json.dumps(record), json.dumps({**payload.cloudevent, "id": "", "time": ""})

    assert normalized(plain) == normalized(empty)


@pytest.mark.parametrize(("sent", "stored"), [(k, v) for k, v in FOLLOWS_UP_ACCEPTED.items() if v])
def test_follows_up_is_stored_stripped_and_valid(sent, stored):
    payload = _build(follows_up=sent)
    assert payload.cloudevent["data"]["follows_up"] == stored
    assert payload.log_record["follows_up"] == stored
    FEEDBACK_SCHEMA.validate(payload.cloudevent)
    TELEMETRY_SCHEMA.validate(_sink_line(payload))


@pytest.mark.parametrize("sent", [*FOLLOWS_UP_REJECTED, None, 12345, ["fb_0123456789abcdef"]])
def test_invalid_follows_up_is_refused_before_the_rate_limit(sent):
    limiter = RateLimiter(max_per_hour=1)
    with pytest.raises(FeedbackRejected, match="Invalid `follows_up`"):
        _build(limiter, follows_up=sent)
    _build(limiter, follows_up=ROOT_ID)  # the refusal used none of the hour's single submission


def test_the_schemas_refuse_what_the_writer_refuses():
    payload = _build(follows_up=ROOT_ID)
    for bad in FOLLOWS_UP_REJECTED:
        assert not FEEDBACK_SCHEMA.is_valid({**payload.cloudevent, "data": {**payload.cloudevent["data"], "follows_up": bad}})
        assert not TELEMETRY_SCHEMA.is_valid({**_sink_line(payload), "follows_up": bad})


@pytest.mark.parametrize(("identity", "anonymous"), [("none", False), ("email", True)])
def test_anonymous_reports_drop_the_link_to_another_report(identity, anonymous):
    """Under `requester_identity: none` the earlier report may predate the switch and carry an actor and request id,
    so the link is left out of both the CloudEvent and the sink line, like the other joining keys."""
    cfg = dataclasses.replace(ACME_CONFIG, feedback=dataclasses.replace(ACME_CONFIG.feedback, requester_identity=identity))
    build = dict(config=cfg, rate_limiter=RateLimiter(10), client="claude_ai", actor_id="a_0123456789abcdef",
                 actor_groups=(), rid="rid-1", kind="data_gap", summary="Still need discount codes on daily orders.",
                 anonymous=anonymous)
    payload = build_feedback_event(**build, follows_up=ROOT_ID)
    for keys in (payload.cloudevent["data"], payload.log_record):
        assert "follows_up" not in keys and "actor_id" not in keys and "rid" not in keys
    FEEDBACK_SCHEMA.validate(payload.cloudevent)
    TELEMETRY_SCHEMA.validate(_sink_line(payload))
    with pytest.raises(FeedbackRejected, match="Invalid `follows_up`"):
        build_feedback_event(**build, follows_up="fb_not-an-id")  # still validated before it is dropped


@pytest.mark.parametrize("version", VERSIONS)
def test_follows_up_reaches_the_normalizer_through_tools_call(monkeypatch, version):
    built = []
    original = server_module.build_feedback_event
    monkeypatch.setattr(server_module, "build_feedback_event", lambda **kwargs: built.append(original(**kwargs)) or built[-1])
    arguments = VALID_ARGS["report_feedback"]
    with _wire(_gateway(GATEWAY_PROFILES["default"]), version) as wire:
        for sent in FOLLOWS_UP_ACCEPTED:
            _success(_call(wire, "report_feedback", {**arguments, "follows_up": sent}))
        for sent in FOLLOWS_UP_REJECTED:
            reply = _call(wire, "report_feedback", {**arguments, "follows_up": sent})
            assert _tool_error(reply).startswith("Invalid arguments for report_feedback: follows_up"), repr(sent)
        schema = {tool["name"]: tool for tool in _listed_tools(wire)}["report_feedback"]["inputSchema"]
    assert "follows_up" not in schema.get("required", [])
    field = jsonschema.Draft202012Validator(schema["properties"]["follows_up"])
    assert all(field.is_valid(sent) for sent in FOLLOWS_UP_ACCEPTED)
    assert not any(field.is_valid(sent) for sent in FOLLOWS_UP_REJECTED)
    assert schema["properties"]["follows_up"]["pattern"] == FOLLOWS_UP_INPUT_PATTERN
    assert [p.cloudevent["data"].get("follows_up", "") for p in built] == list(FOLLOWS_UP_ACCEPTED.values())


# --- v_demand_clusters in the DuckDB warehouse -------------------------------------------------------------------

@pytest.fixture(scope="module")
def shared():
    client = LocalBigQueryClient(now_utc=NOW)
    yield client
    client.close()


@pytest.fixture
def wh(shared):
    yield shared
    shared.clear_live_sink_rows()
    shared.clear_query_cache()
    shared.faults.clear()


def _report(wh, feedback_id: str, *, hours: float = 1, follows_up: str | None = None, entity: str = "",
            metric: str = "", actor: str = "a_actor_one", impact: str = "", urgency: str = "normal",
            related_tables: list[str] | None = None, requester_email: str = "") -> None:
    """One feedback sink row as the gateway logs it, `hours` before NOW."""
    payload = {
        "event": "feedback", "feedback_id": feedback_id, "client": "claude_ai", "actor_id": actor, "kind": "data_gap",
        "urgency": urgency, "impact": impact, "summary": f"Synthetic report {feedback_id}.", "missing_entity": entity,
        "stuck_metric": metric, "severity": "INFO", "logger": "refdesk",
    }
    if follows_up is not None:
        payload["follows_up"] = follows_up
    if related_tables is not None:
        payload["related_tables"] = related_tables
    if requester_email:
        payload["requester_email"] = requester_email
    with wh._lock:
        sink.insert_event(wh._con, wh.project, wh._routes["feedback"], timestamp=NOW - dt.timedelta(hours=hours),
                          insert_id=f"live-{feedback_id}-{hours}", payload=payload)


def _clusters(wh) -> dict[str, dict]:
    """v_demand_clusters rows by natural key (`<demand_type>:<target>`)."""
    rows = wh.query("SELECT * FROM `acme-analytics-mcp.mcp_telemetry.v_demand_clusters`").result()
    return {f"{r['demand_type']}:{r['target']}": dict(r.items()) for r in rows if r["demand_type"] != "query"}


def _fid(n: int) -> str:
    return f"fb_{0xF0000 + n:016x}"


COL = "column:curated_mart.orders_daily.gift_wrap_flag"
ENTITY = "curated_mart.orders_daily.gift_wrap_flag"


def _counted(row: dict) -> tuple[int, int, list[str]]:
    return row["feedback_count_28d"], row["blocked_count_28d"], row["feedback_ids"]


def test_unlinked_reports_on_one_column_still_count_each(wh):
    _report(wh, _fid(1), entity=ENTITY, actor="a_one", impact="blocked")
    _report(wh, _fid(2), entity=ENTITY, actor="a_two", impact="blocked", hours=30)
    _report(wh, _fid(3), entity=ENTITY, actor="a_one", hours=50)
    row = _clusters(wh)[COL]
    assert _counted(row) == (3, 2, [_fid(1), _fid(2), _fid(3)])
    assert row["distinct_actors_28d"] == 2
    assert row["cluster_key"] == S.cluster_key(COL)
    assert row["demand_score"] == (2 + 0) * 10 + 3 + 2 * 5 + 2 * 5  # actors, reports, normal urgency, blocked
    assert wh.faults == []


def test_a_root_and_two_follow_ups_are_one_request(wh):
    _report(wh, _fid(1), entity=ENTITY, impact="blocked", hours=40)
    _report(wh, _fid(2), follows_up=_fid(1), impact="blocked", hours=20)          # "still need this": no entity
    _report(wh, _fid(3), follows_up=_fid(1), entity="other_thing", impact="blocked", urgency="high", hours=2)
    _report(wh, _fid(9), entity="curated_mart.orders_daily.gift_card_code", impact="blocked", hours=40)  # control
    clusters = _clusters(wh)
    row, control = clusters[COL], clusters["column:curated_mart.orders_daily.gift_card_code"]
    assert _counted(row) == (1, 1, [_fid(1), _fid(2), _fid(3)])
    assert row["max_urgency"] == "high" and row["sample_feedback_id"] == _fid(3)
    assert row["demand_score"] == control["demand_score"] + 5  # one request, like the control, at high urgency
    assert not [k for k in clusters if _fid(2) in k or k == "entity:other_thing"]
    # An independent report on the same column is a second request; the linked ones stay one.
    _report(wh, _fid(4), entity=ENTITY, actor="a_two", hours=5)
    assert _counted(_clusters(wh)[COL]) == (2, 1, [_fid(1), _fid(2), _fid(3), _fid(4)])
    assert wh.faults == []


def test_a_follow_up_to_a_root_older_than_28_days_joins_its_cluster(wh):
    _report(wh, _fid(1), entity=ENTITY, hours=40 * 24)
    _report(wh, _fid(2), follows_up=_fid(1), hours=3)
    row = _clusters(wh)[COL]
    assert _counted(row) == (1, 0, [_fid(1), _fid(2)])  # the root is listed though it is outside the 28 days
    assert row["sample_feedback_id"] == _fid(2) and row["first_seen"] == NOW - dt.timedelta(hours=3)
    cluster = S.cluster_from_row(row)
    assert cluster.feedback_ids == (_fid(1), _fid(2))
    assert wh.faults == []


@pytest.mark.parametrize("root_hours", [None, 200 * 24])  # never logged, or older than the 180-day lookup
def test_follow_ups_to_a_report_it_cannot_find_keep_their_own_key(wh, root_hours):
    """A wrong or expired id must not pull a report out of its column or metric cluster; only a report with no key of
    its own groups under the id. Follow-ups to the same missing root count as one request in each cluster."""
    missing = _fid(1)
    if root_hours is not None:
        _report(wh, missing, entity=ENTITY, hours=root_hours)
    _report(wh, _fid(2), follows_up=missing, entity=ENTITY, hours=4)
    _report(wh, _fid(3), follows_up=missing, entity=ENTITY, actor="a_two", hours=3)
    _report(wh, _fid(4), follows_up=missing, metric="Gift wrap rate", hours=2)
    _report(wh, _fid(5), follows_up=missing, hours=2)
    _report(wh, _fid(6), follows_up=missing, actor="a_two", hours=1)
    clusters = _clusters(wh)
    assert _counted(clusters[COL]) == (1, 0, [_fid(2), _fid(3)])
    assert clusters[COL]["distinct_actors_28d"] == 2
    assert _counted(clusters["metric:gift_wrap_rate"]) == (1, 0, [_fid(4)])
    row = clusters[f"feedback:{missing}"]
    assert _counted(row) == (1, 0, [_fid(5), _fid(6)])  # an id it never found is not listed
    assert row["cluster_key"] == S.cluster_key(f"feedback:{missing}") == S.cluster_from_row(row).cluster_key
    _report(wh, _fid(7), entity=ENTITY, actor="a_three", hours=1)  # an unlinked report is a request of its own
    assert _counted(_clusters(wh)[COL]) == (2, 0, [_fid(2), _fid(3), _fid(7)])
    assert wh.faults == []


def test_a_follow_up_lists_every_report_on_its_chain(wh):
    """The reports between a follow-up and its root are listed in its cluster even when older than 28 days, so
    notify-shipped and the spec see them; they add no demand."""
    a, b, c, d = (_fid(n) for n in range(1, 5))
    _report(wh, a, entity=ENTITY, hours=100 * 24)
    _report(wh, b, follows_up=a, hours=60 * 24)
    _report(wh, c, follows_up=b, hours=40 * 24)
    _report(wh, d, follows_up=c, hours=1)    # d -> c -> b -> a: only d is within 28 days
    row = _clusters(wh)[COL]
    assert _counted(row) == (1, 0, [a, b, c, d])
    assert row["distinct_actors_28d"] == 1 and S.cluster_from_row(row).feedback_ids == (a, b, c, d)
    assert wh.faults == []


def test_a_three_hop_chain_resolves_and_a_longer_one_is_cut(wh):
    a, b, c, d, e = (_fid(n) for n in range(1, 6))
    _report(wh, a, entity=ENTITY, hours=100)
    _report(wh, b, follows_up=a, hours=80)
    _report(wh, c, follows_up=b, hours=60)
    _report(wh, d, follows_up=c, hours=40)   # d -> c -> b -> a: three hops
    clusters = _clusters(wh)
    assert _counted(clusters[COL]) == (1, 0, [a, b, c, d])
    _report(wh, e, follows_up=d, hours=20)   # e -> d -> c -> b -> a: cut at its third ancestor, b
    clusters = _clusters(wh)
    assert _counted(clusters[COL]) == (1, 0, [a, b, c, d])
    assert _counted(clusters[f"feedback:{b}"]) == (1, 0, [b, c, d, e])  # with the reports between e and b
    assert wh.faults == []


def test_follow_up_loops_count_as_unlinked_reports(wh):
    a, b, s, c = _fid(1), _fid(2), _fid(3), _fid(4)
    _report(wh, a, follows_up=b, entity=ENTITY, hours=10)   # a -> b -> a: forged ids, never written by the gateway
    _report(wh, b, follows_up=a, entity=ENTITY, actor="a_two", hours=9)
    _report(wh, s, follows_up=s, entity=ENTITY, hours=8)    # a report that follows itself
    _report(wh, c, follows_up=a, entity="curated_mart.orders_daily.gift_card_code", hours=7)  # into the loop
    clusters = _clusters(wh)
    assert _counted(clusters[COL]) == (3, 0, [a, b, s])
    assert _counted(clusters["column:curated_mart.orders_daily.gift_card_code"]) == (1, 0, [c])
    assert wh.faults == []


def test_a_malformed_follows_up_on_the_sink_is_ignored(wh):
    _report(wh, _fid(1), entity=ENTITY, hours=10)
    _report(wh, _fid(2), entity=ENTITY, follows_up="FB_NOT_AN_ID", hours=5)
    _report(wh, _fid(3), entity=ENTITY, follows_up="", hours=4)
    assert _counted(_clusters(wh)[COL]) == (3, 0, [_fid(1), _fid(2), _fid(3)])
    assert wh.faults == []


def test_feedback_views_project_follows_up(wh):
    _report(wh, _fid(1), entity=ENTITY, hours=10)
    _report(wh, _fid(2), follows_up=_fid(1), hours=5)
    _report(wh, _fid(3), follows_up="", hours=4)
    for view in ("v_feedback", "v_feedback_inbox"):
        rows = wh.query(f"SELECT feedback_id, follows_up FROM `acme-analytics-mcp.mcp_feedback.{view}` "
                        "WHERE feedback_id LIKE 'fb_00000000000f%' ORDER BY feedback_id").result()
        assert [tuple(r.values()) for r in rows] == [(_fid(1), None), (_fid(2), _fid(1)), (_fid(3), None)]
    assert wh.faults == []


def test_report_feedback_follow_up_counts_once_end_to_end(wh):
    config = dataclasses.replace(ACME_CONFIG, billing_project=wh.project)
    runtime = GatewayRuntime(config, bq_client=wh)
    wh.attach_logging()
    try:
        with wh.sink_scope():
            first = runtime.report_feedback(kind="data_gap", summary="Need gift wrap flags on daily orders.",
                                            missing_entity=ENTITY)["feedback_id"]
            second = runtime.report_feedback(kind="data_gap", summary="Still blocked on the gift wrap report.",
                                             follows_up=f" {first} ")["feedback_id"]
    finally:
        wh.detach_logging()
    row = _clusters(wh)[COL]
    assert _counted(row) == (1, 0, sorted([first, second]))
    rows = list(evidence.list_feedback_inbox(wh, config, days=1, limit=10))
    assert {r["feedback_id"]: r["follows_up"] for r in rows if r["feedback_id"] in (first, second)} == {
        first: None, second: first}
    assert wh.faults == []


def test_a_metric_spec_reads_the_related_tables_of_a_root_older_than_28_days(wh):
    root, follow = _fid(1), _fid(2)
    _report(wh, root, metric="Gift wrap rate", related_tables=["curated_mart.orders_daily"], hours=40 * 24)
    _report(wh, follow, follows_up=root, hours=2)   # "still need this": no tables of its own
    natural = "metric:gift_wrap_rate"
    assert _clusters(wh)[natural]["feedback_ids"] == [root, follow]
    config = dataclasses.replace(ACME_CONFIG, billing_project=wh.project)
    spec = evidence.synthesize_spec(wh, config, cluster_key=S.cluster_key(natural)).spec
    assert spec["feedback_ids"] == [root, follow]
    assert spec["target"]["related_tables"] == ["curated_mart.orders_daily"]
    assert wh.faults == []


def test_an_opted_in_follow_up_without_its_own_entity_is_told_when_its_root_ships(wh):
    """The root report left no address; the follow-up did, and names nothing itself. The requesters view returns the
    root as well, as a report another one follows up, and the notifier keys the follow-up by it."""
    root, follow, stranger = _fid(1), _fid(2), _fid(3)
    _report(wh, root, entity=ENTITY, hours=10 * 24)
    _report(wh, follow, follows_up=root, requester_email="asker@example.com", hours=2)
    _report(wh, stranger, requester_email="stranger@example.com", hours=1)  # unrelated, never listed
    row = _clusters(wh)[COL]
    assert row["feedback_ids"] == [root, follow]
    config = dataclasses.replace(ACME_CONFIG, billing_project=wh.project)
    rows = evidence.fetch_requester_emails(wh, config, list(row["feedback_ids"]))
    assert [(r["feedback_id"], r["requester_email"], r["follows_up"]) for r in rows] == [
        (root, None, None), (follow, "asker@example.com", root)]
    entry = ShippedEntry(id=row["cluster_key"], shipped=NOW.date(), change_type="expose_existing_column",
                         tables=("curated_mart.orders_daily",), column="gift_wrap_flag",
                         feedback_ids=tuple(row["feedback_ids"]))
    counts: Counter = Counter()
    assert notify.requester_recipients(entry, rows, counts) == ["asker@example.com"]
    assert counts == Counter(requester_rows=1)
    # The root must be listed on the entry too: without it the follow-up is keyed by the id alone, and dropped.
    unlisted = dataclasses.replace(entry, feedback_ids=(follow,))
    counts = Counter()
    assert notify.requester_recipients(unlisted, rows, counts) == []
    assert counts == Counter(requester_rows=1, dropped_cluster_mismatch=1)
    assert wh.faults == []


def test_requester_chains_resolve_as_v_demand_clusters_does():
    def row(n, email, up=None, entity=""):
        return {"feedback_id": _fid(n), "requester_email": email, "missing_entity": entity, "stuck_metric": "",
                "related_tables": None, "follows_up": _fid(up) if up else None}

    rows = [
        row(1, None, entity=ENTITY),                 # the root, without an address
        row(2, "b@example.com", up=1),
        row(3, "c@example.com", up=2),
        row(4, "d@example.com", up=3),               # three hops to the root
        row(5, "e@example.com", up=4),               # four: cut at report 2, keyed `feedback:` report 2
        row(6, "l@example.com", up=7),               # a loop counts as unlinked
        row(7, "m@example.com", up=6),
        row(8, "x@example.com", up=9),               # a root not listed, and no key of its own
        row(10, "y@example.com", up=11, entity=ENTITY),  # a root not listed: keeps its own column key
        {**row(12, "forged@example.com", entity=ENTITY), "follows_up": "FB_NOT_AN_ID"},  # not listed at all
    ]
    entry = ShippedEntry(id=S.cluster_key(COL), shipped=NOW.date(), change_type="expose_existing_column",
                         tables=("curated_mart.orders_daily",), column="gift_wrap_flag",
                         feedback_ids=tuple(_fid(n) for n in (1, 2, 3, 4, 5, 6, 7, 8, 10)))
    counts: Counter = Counter()
    assert notify.requester_recipients(entry, rows, counts) == [
        "b@example.com", "c@example.com", "d@example.com", "y@example.com"]
    assert counts == Counter(requester_rows=9, dropped_cluster_mismatch=5)


# --- Views from an older release ---------------------------------------------------------------------------------

def _stale(column: str = "follows_up") -> BadRequest:
    return BadRequest(f"Unrecognized name: {column} at [2:52]; reason: invalidQuery, location: query")


READERS = {
    "list_feedback_inbox": lambda bq: evidence.list_feedback_inbox(bq, CONFIG),
    "fetch_feedback_by_id": lambda bq: evidence.fetch_feedback_by_id(bq, CONFIG, FB),
    "fetch_latest_feedback": lambda bq: evidence.fetch_latest_feedback(bq, CONFIG),
    "list_gap_summary": lambda bq: evidence.list_gap_summary(bq, CONFIG),
    "fetch_telemetry_evidence": lambda bq: evidence.fetch_telemetry_evidence(bq, CONFIG, FEEDBACK),
    "list_dashboard_candidates": lambda bq: evidence.list_dashboard_candidates(bq, CONFIG),
    "list_demand_clusters": lambda bq: evidence.list_demand_clusters(bq, CONFIG),
    "fetch_demand_cluster": lambda bq: evidence.fetch_demand_cluster(bq, CONFIG, S.cluster_key(COL)),
    "fetch_feedback_related_tables": lambda bq: evidence.fetch_feedback_related_tables(bq, CONFIG, [FB]),
    "fetch_requester_emails": lambda bq: evidence.fetch_requester_emails(bq, CONFIG, [FB]),
}


@pytest.mark.parametrize("reader", READERS)
def test_a_view_missing_a_column_names_the_refresh(reader):
    with pytest.raises(evidence.EvidenceUnavailable) as caught:
        READERS[reader](FakeBigQuery(_stale()))
    assert str(caught.value) == STALE
    qualified = BadRequest("Name follows_up not found inside v_feedback at [3:9]")
    with pytest.raises(evidence.EvidenceUnavailable, match=r"\(missing column `follows_up`\)"):
        READERS[reader](FakeBigQuery(qualified))


@pytest.mark.parametrize("message", [
    "Syntax error: Unexpected keyword WHERE at [4:1]",
    "Query exceeded limit for bytes billed: 10485760. 20971520 or higher required.",
    "Unrecognized name: `follows_up` at [1:8]",  # not an identifier as BigQuery writes it: not echoed
])
def test_other_bad_requests_are_not_called_stale_views(message):
    with pytest.raises(BadRequest):
        evidence.list_demand_clusters(FakeBigQuery(BadRequest(message)), CONFIG)


def test_only_an_identifier_is_echoed_from_the_error():
    assert evidence.stale_views_error(BadRequest("Unrecognized name: " + "x" * 200 + " at [1:1]")) is None
    assert evidence.stale_views_error(BadRequest("Unrecognized name: " + "x" * 128 + " at [1:1]")) is not None


@pytest.mark.parametrize("argv", [
    ["triage"],
    ["demand"],
    ["spec", "--cluster-key", S.cluster_key(COL)],
    ["synth-ticket", "--feedback-id", FB],
])
def test_cli_commands_print_the_refresh_instead_of_a_traceback(monkeypatch, capsys, argv):
    monkeypatch.setattr("refdesk.cli.load_gateway_config", lambda _: CONFIG)
    monkeypatch.setattr(bigquery, "Client", lambda **_: FakeBigQuery(_stale()))
    with pytest.raises(SystemExit) as exc:
        main([argv[0], "--config", "unused", *argv[1:]])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.strip() == STALE and "Traceback" not in err


def test_notify_shipped_dm_lookup_reports_the_refresh():
    entry = ShippedEntry(id=S.cluster_key(COL), shipped=NOW.date(), change_type="expose_existing_column",
                         tables=("curated_mart.orders_daily",), column="gift_wrap_flag", feedback_ids=(FB,))
    with pytest.raises(notify.NotifyError, match=r"older Refdesk version \(missing column `follows_up`\)"):
        notify.dm_requesters(FakeBigQuery(_stale()), CONFIG, (entry,), visible={}, token="unused", dry_run=True)


def test_triage_mcp_tools_return_the_refresh():
    import asyncio

    from mcp import Client

    from refdesk.triage_mcp import create_triage_mcp_server

    async def call(name, args):
        async with Client(create_triage_mcp_server(CONFIG, bq_client=FakeBigQuery(_stale()))) as client:
            return await client.call_tool(name, args)

    for name, args in (("list_feedback_inbox", {}), ("list_demand_clusters", {}),
                       ("draft_cluster_spec", {"cluster_key": S.cluster_key(COL)})):
        result = asyncio.run(call(name, args))
        assert result.is_error and result.content[0].text == f"Error executing tool {name}: {STALE}", name


def test_only_the_inbox_reads_the_new_column(wh):
    # `v_demand_clusters` keeps its v0.3.3 columns, and synth-ticket reads none it did not read before, so only the
    # inbox and notify-shipped's requester lookup (`v_feedback_requesters`) need refreshed views.
    (row, *_) = wh.query("SELECT * FROM `acme-analytics-mcp.mcp_telemetry.v_demand_clusters`").result()
    columns = set(dict(row.items()))
    assert columns == set(_row(COL)) == {c.strip() for c in evidence._CLUSTER_COLUMNS.split(",")}
    assert "follows_up" in evidence._INBOX_COLUMNS and "follows_up" not in evidence._FEEDBACK_COLUMNS
