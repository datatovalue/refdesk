"""Paging primitives behind the bounded tool results: `page`, signed cursors and the triage snapshot store.

The wire-level contract (every page fits, every item once, cursors bound to caller, tool and arguments) lives in
tests/test_mcp_contract.py; these tests pin the edges of the building blocks themselves.
"""
import json
import threading
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace

import pytest
from test_mcp_contract import ACME, GATEWAY_KEYS_JSON, LEGACY, MODERN, NO_HOST_CHECK, HttpWire, _call, _success
from test_server_and_triage import FakeBQClient

import refdesk.triage_mcp as triage_mcp
from refdesk import evidence
from refdesk.mcp_common import (
    CURSOR_ERROR,
    MAX_RESULT_BYTES,
    CursorError,
    CursorSigner,
    PageTooLarge,
    SnapshotStore,
    binding_digest,
    decode_cursor,
    encode_cursor,
    estimate_tool_result_bytes,
    list_position,
    page,
    resume_offset,
    result_bytes,
    stamp_reserve,
)
from refdesk.server import _cursor_signer

RESERVE = 80  # about a 2026-07-28 serverInfo stamp
SIGNER = CursorSigner.from_secret(b"test-secret")
BINDING = binding_digest(
    client="acme", actor="", groups=("g",), visible_tools=("list_metrics",), config_digest="c", listing_revision="r",
    tool="list_metrics", params={},
)


def _build(items, next_cursor):
    return {"items": items, **({"next_cursor": next_cursor} if next_cursor else {})}


def _cursor_for(end: int) -> str:
    return f"cursor-{end:06d}"


def _all_pages(items, max_bytes=MAX_RESULT_BYTES):
    pages, start = [], 0
    while True:
        result = page(items, start, _build, make_cursor=_cursor_for, stamp_reserve=RESERVE, max_bytes=max_bytes)
        pages.append(result)
        if "next_cursor" not in result:
            return pages
        start = int(result["next_cursor"].removeprefix("cursor-"))


def test_an_empty_listing_is_one_empty_page_and_any_offset_into_it_is_refused():
    assert page([], 0, _build, make_cursor=_cursor_for, stamp_reserve=RESERVE) == {"items": []}
    with pytest.raises(CursorError):
        page([], 1, _build, make_cursor=_cursor_for, stamp_reserve=RESERVE)


@pytest.mark.parametrize("start", [-1, 3, 4])
def test_a_start_outside_the_listing_is_refused(start):
    with pytest.raises(CursorError) as raised:
        page(["a", "b", "c"], start, _build, make_cursor=_cursor_for, stamp_reserve=RESERVE)
    assert str(raised.value) == CURSOR_ERROR


@pytest.mark.parametrize("item", ["x" * 900, "中\"\\\n😀 \x00" * 60])
def test_pages_are_the_longest_that_fit_and_hold_every_item_once(item):
    items = [f"{i:04d}{item}" for i in range(400)]
    pages = _all_pages(items, max_bytes=20_000)
    assert [entry for result in pages for entry in result["items"]] == items
    for result in pages:
        assert result["items"]  # never an empty page
        assert estimate_tool_result_bytes(result, stamp_reserve=RESERVE) <= 20_000
    for result in pages[:-1]:  # one more item would not have fitted
        end = int(result["next_cursor"].removeprefix("cursor-"))
        longer = _build(result["items"] + [items[end]], _cursor_for(end + 1) if end + 1 < len(items) else None)
        assert estimate_tool_result_bytes(longer, stamp_reserve=RESERVE) > 20_000


def test_a_listing_that_fits_whole_carries_no_cursor_and_never_asks_for_one():
    def no_cursor(end):
        raise AssertionError("a single page needs no cursor")

    assert page(["a", "b"], 0, _build, make_cursor=no_cursor, stamp_reserve=RESERVE) == {"items": ["a", "b"]}


@pytest.mark.parametrize("rest", [["small"], []], ids=["with_a_continuation", "last_item"])
def test_an_item_too_large_for_any_page_is_refused_never_paged(rest):
    huge = "x" * (MAX_RESULT_BYTES // 2)
    with pytest.raises(PageTooLarge) as raised:
        page([huge, *rest], 0, _build, make_cursor=_cursor_for, stamp_reserve=RESERVE)
    assert str(raised.value) == "Response exceeds the 64 KiB limit."


class CountingItems(Sequence):
    """A listing that counts how often each item is read, by index or inside a slice."""

    def __init__(self, items):
        self.items, self.reads = list(items), Counter()

    def __len__(self):
        return len(self.items)

    def __getitem__(self, index):
        if isinstance(index, slice):
            self.reads.update(range(*index.indices(len(self.items))))
        else:
            self.reads[index % len(self.items)] += 1
        return self.items[index]


def test_a_page_reads_only_the_items_it_holds_and_a_traversal_reads_each_item_a_few_times():
    items = CountingItems(f"{i:04d}" + "x" * 900 for i in range(500))
    first = page(items, 0, _build, make_cursor=_cursor_for, stamp_reserve=RESERVE, max_bytes=20_000)
    held = len(first["items"])
    assert 0 < held < 30 and sum(items.reads.values()) <= 3 * held + 5  # not the 500-item rest
    assert max(items.reads) <= held + 2

    items.reads.clear()
    start, pages = 0, 0
    while True:
        result = page(items, start, _build, make_cursor=_cursor_for, stamp_reserve=RESERVE, max_bytes=20_000)
        pages += 1
        if "next_cursor" not in result:
            break
        start = int(result["next_cursor"].removeprefix("cursor-"))
    assert pages > 20 and set(items.reads) == set(range(500))
    assert max(items.reads.values()) <= 4  # each item a constant number of times, not once per later page


def test_a_cursor_is_committed_only_for_a_returned_page_that_fits_and_continues():
    commits: list[int] = []
    options = {"make_cursor": _cursor_for, "stamp_reserve": RESERVE, "commit_cursor": commits.append}
    assert "next_cursor" not in page(["a", "b"], 0, _build, **options)  # fits whole: nothing to resume
    with pytest.raises(PageTooLarge):
        page(["x" * MAX_RESULT_BYTES, "b"], 0, _build, **options)
    assert commits == []
    items = [f"{i:04d}" + "x" * 900 for i in range(100)]
    result = page(items, 0, _build, max_bytes=20_000, **options)
    assert commits == [len(result["items"])] and result["next_cursor"] == _cursor_for(commits[0])


def test_a_cursor_round_trips_and_stays_short_for_any_table_identifier():
    table = "p" * 30 + "." + "d" * 1_024 + "." + "t" * 1_024 + "x" * 994  # 3,074 characters
    columns = [{"name": f"column_{i}"} for i in range(5_000)]
    binding = binding_digest(
        client="c" * 128, actor="a" * 64, groups=[f"group:{i}" for i in range(50)], visible_tools=["describe_table"],
        config_digest="f" * 64, listing_revision="e" * 64, tool="describe_table", params={"table": table},
    )
    position = list_position(columns, 4_999, lambda column: column["name"] * 100)
    cursor = encode_cursor(SIGNER, tool="describe_table", binding=binding, position=position)
    assert len(cursor) <= 512
    assert decode_cursor(SIGNER, cursor, tool="describe_table", binding=binding) == position


def test_a_cursor_fails_every_check_with_the_same_message():
    cursor = encode_cursor(SIGNER, tool="list_metrics", binding=BINDING, position={"o": 3, "k": "0" * 16})
    body, mac = cursor.split(".")
    other_binding = binding_digest(
        client="acme", actor="someone", groups=("g",), visible_tools=("list_metrics",), config_digest="c",
        listing_revision="r", tool="list_metrics", params={},
    )
    attempts = [
        (SIGNER, f"{body}.{('B' if mac[0] == 'A' else 'A') + mac[1:]}", "list_metrics", BINDING),  # tampered MAC
        (SIGNER, f"{body[:-2]}xx.{mac}", "list_metrics", BINDING),  # tampered payload
        (CursorSigner.from_secret(b"another-secret"), cursor, "list_metrics", BINDING),  # rotated or other deployment
        (SIGNER, cursor, "list_tables", BINDING),  # another tool
        (SIGNER, cursor, "list_metrics", other_binding),  # another actor
        (SIGNER, cursor + "=", "list_metrics", BINDING),
        (SIGNER, body, "list_metrics", BINDING),
        (SIGNER, "é." + mac, "list_metrics", BINDING),
        (SIGNER, "a" * 513, "list_metrics", BINDING),
    ]
    for signer, candidate, tool, binding in attempts:
        with pytest.raises(CursorError) as raised:
            decode_cursor(signer, candidate, tool=tool, binding=binding)
        assert str(raised.value) == CURSOR_ERROR and candidate not in str(raised.value)


@pytest.mark.parametrize(
    "change",
    [
        {"client": "beta"}, {"actor": "actor-2"}, {"groups": ("g", "h")}, {"visible_tools": ("list_metrics", "x")},
        {"config_digest": "d"}, {"listing_revision": "s"}, {"tool": "list_tables"}, {"params": {"table": "t"}},
    ],
)
def test_the_binding_changes_with_every_part(change):
    base = {
        "client": "acme", "actor": "", "groups": ("g",), "visible_tools": ("list_metrics",), "config_digest": "c",
        "listing_revision": "r", "tool": "list_metrics", "params": {},
    }
    assert binding_digest(**{**base, **change}) != binding_digest(**base)
    assert binding_digest(**{**base, "groups": ("g", "g")}) == binding_digest(**base)  # a set, not a list


def test_secrets_must_be_non_empty_bytes():
    for secret in (b"", "text", None):
        with pytest.raises(ValueError):
            CursorSigner.from_secret(secret)
    assert CursorSigner.ephemeral().sign(b"x") != CursorSigner.ephemeral().sign(b"x")


def test_the_gateway_derives_one_cursor_key_per_deployment(monkeypatch):
    monkeypatch.delenv("REFDESK_ACTOR_HASH_SALT", raising=False)
    monkeypatch.delenv("REFDESK_KEYS", raising=False)

    def sign(keys_json=None):
        return _cursor_signer(ACME, keys_json).sign(b"x")

    assert sign(GATEWAY_KEYS_JSON) == sign(GATEWAY_KEYS_JSON)  # instances that share the keys
    assert sign(GATEWAY_KEYS_JSON) != sign(GATEWAY_KEYS_JSON.replace("test-key", "new-key"))  # rotation
    assert sign("{}") != sign("{}") and sign(None) != sign(None)  # no secret: process-local keys
    monkeypatch.setenv("REFDESK_KEYS", GATEWAY_KEYS_JSON)
    assert sign() == sign(GATEWAY_KEYS_JSON)
    monkeypatch.setenv("REFDESK_ACTOR_HASH_SALT", "refdesk-default")  # the placeholder is no secret
    assert sign() == sign(GATEWAY_KEYS_JSON)
    monkeypatch.setenv("REFDESK_ACTOR_HASH_SALT", "a-real-salt")
    salted = sign(GATEWAY_KEYS_JSON)
    assert salted == sign(None) and salted != CursorSigner.from_secret(GATEWAY_KEYS_JSON.encode()).sign(b"x")


def test_resume_follows_the_last_item_seen_when_the_listing_moves():
    key = str
    position = list_position(["a", "b", "c", "d"], 2, key)  # the page ended after "b"
    assert resume_offset(["a", "b", "c", "d"], position, key) == 2
    assert resume_offset(["0", "a", "b", "c", "d"], position, key) == 3  # an item arrived before it
    assert resume_offset(["b", "c", "d"], position, key) == 1  # an item before it left
    for listing, bad in (
        (["a", "c", "d"], position),  # the last item seen is gone
        (["a", "b"], {"o": 0, "k": position["k"]}),
        (["a", "b"], {"o": True, "k": position["k"]}),
        (["a", "b"], {"o": 2}),
        (["a", "b"], [2, position["k"]]),
    ):
        with pytest.raises(CursorError):
            resume_offset(listing, bad, key)


class Clock:
    def __init__(self):
        self.now = 1_000.0

    def __call__(self):
        return self.now


def _size(rows) -> int:
    return len(json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def test_snapshots_expire_by_the_injected_clock():
    clock = Clock()
    store = SnapshotStore(ttl_s=600, clock=clock)
    snapshot = store.put([{"a": 1}])
    clock.now += 599.9
    assert store.get(snapshot) == ({"a": 1},)
    clock.now += 0.1
    assert store.get(snapshot) is None and store.stats() == (0, 0)


def test_snapshots_evict_the_least_recently_read_by_count_and_by_bytes():
    store = SnapshotStore(max_entries=3, max_bytes=10_000, clock=Clock())
    first, second, third = (store.put([i]) for i in range(3))
    assert store.get(first) == (0,)  # now the most recent
    fourth = store.put([3])
    assert store.get(second) is None and [store.get(s) for s in (first, third, fourth)] == [(0,), (2,), (3,)]

    big = ["x" * 4_000]
    store = SnapshotStore(max_entries=32, max_bytes=2 * _size(big) + 10, clock=Clock())
    first, second = store.put(big), store.put(big)
    store.get(first)
    third = store.put(big)
    assert store.get(second) is None and store.get(first) and store.get(third)
    assert store.stats() == (2, 2 * _size(big))
    assert store.put(["x" * 30_000]) is None and store.stats() == (2, 2 * _size(big))  # too large alone: kept out


def test_the_snapshot_store_keeps_its_caps_under_concurrent_use():
    store = SnapshotStore(max_entries=8, max_bytes=20_000)
    errors: list[BaseException] = []

    def worker(seed: int):
        try:
            for i in range(200):
                snapshot = store.put([seed, i, "x" * (i % 7 * 300)])
                rows = store.get(snapshot)
                assert rows is None or rows[:2] == (seed, i)
                count, size = store.stats()
                assert count <= 8 and size <= 20_000
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(seed,)) for seed in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    count, size = store.stats()
    assert 0 < count <= 8 and size <= 20_000


def _triage_client(monkeypatch, clock=None):
    from starlette.testclient import TestClient

    stores: list[SnapshotStore] = []
    puts: list[int] = []

    class Recorded(SnapshotStore):
        def __init__(self):
            super().__init__(**({"clock": clock} if clock else {}))
            stores.append(self)

        def put(self, rows, **kwargs):
            puts.append(len(rows))
            return super().put(rows, **kwargs)

    monkeypatch.setattr(triage_mcp, "SnapshotStore", Recorded)
    server = triage_mcp.create_triage_mcp_server(ACME, bq_client=FakeBQClient())
    app = server.streamable_http_app(stateless_http=True, json_response=True, transport_security=NO_HOST_CHECK)
    return TestClient(app), puts


def test_a_single_page_triage_listing_stores_no_snapshot_and_a_long_one_stores_one(monkeypatch):
    rows = [{"sql_fingerprint": f"{i:016x}", "sample_sql": "x" * 3_000} for i in range(60)]
    monkeypatch.setattr(evidence, "list_dashboard_candidates", lambda bq, config, limit, include_sql: rows[:limit])
    client, puts = _triage_client(monkeypatch)
    with client:
        wire = HttpWire(client, MODERN)
        short = _success(_call(wire, "list_dashboard_candidates", {"limit": 3, "include_sql": True}))
        assert len(short["candidates"]) == 3 and "next_cursor" not in short and puts == []
        arguments = {"limit": 60, "include_sql": True}
        seen, cursor = [], None
        while True:
            result = _success(_call(wire, "list_dashboard_candidates", {**arguments, **({"cursor": cursor} if cursor else {})}))
            seen += result["candidates"]
            cursor = result.get("next_cursor")
            if not cursor:
                break
    assert seen == rows and puts == [60]  # frozen once, on the first page


def test_failed_oversized_listings_never_evict_a_usable_cursor(monkeypatch):
    usable_rows = [{"sql_fingerprint": f"{i:016x}", "sample_sql": "x" * 3_000} for i in range(60)]
    huge_rows = [{"sql_fingerprint": f"{i:016x}", "sample_sql": "y" * 70_000} for i in range(2)]
    monkeypatch.setattr(
        evidence, "list_dashboard_candidates",
        lambda bq, config, limit, include_sql: usable_rows if limit == 60 else huge_rows,
    )
    client, puts = _triage_client(monkeypatch)
    with client:
        wire = HttpWire(client, MODERN)
        usable = {"limit": 60, "include_sql": True}
        first = _success(_call(wire, "list_dashboard_candidates", usable))
        for _ in range(40):  # more failures than the store has slots
            failed = _call(wire, "list_dashboard_candidates", {"limit": 2, "include_sql": True}).message["result"]
            assert failed["isError"] is True
            assert failed["content"][0]["text"].startswith("Response exceeds the 64 KiB limit.")
        resumed = _success(_call(wire, "list_dashboard_candidates", {**usable, "cursor": first["next_cursor"]}))
    kept = len(first["candidates"])
    assert resumed["candidates"] == usable_rows[kept:kept + len(resumed["candidates"])]
    assert puts == [60]  # only the usable listing was ever stored


def test_a_first_row_that_fits_only_without_the_modern_stamp_is_refused_on_every_version(monkeypatch):
    """At the boundary between protocol versions: one row and its cursor fit a 2025-06-18 result, which carries no
    serverInfo stamp, but not a 2026-07-28 one. Both versions get the bounded oversize error. Neither gets a cursor
    whose snapshot was never stored."""
    reserve = stamp_reserve(triage_mcp.create_triage_mcp_server(ACME, bq_client=FakeBQClient()))
    cursor = encode_cursor(SIGNER, tool="list_dashboard_candidates", binding="0" * 64, position={"s": "0" * 16, "o": 1})

    def first_page(chars: int) -> dict:
        return {"candidates": [{"sql_fingerprint": "0" * 16, "sample_sql": "x" * chars}], "next_cursor": cursor}

    chars = next(n for n in range(30_000, 34_000) if estimate_tool_result_bytes(first_page(n), stamp_reserve=reserve) > MAX_RESULT_BYTES)
    chars += reserve // 4  # inside the window, clear of both edges: each character adds 2 bytes
    assert estimate_tool_result_bytes(first_page(chars), stamp_reserve=0) <= MAX_RESULT_BYTES  # fits 2025-06-18
    assert estimate_tool_result_bytes(first_page(chars), stamp_reserve=reserve) > MAX_RESULT_BYTES  # not 2026-07-28
    rows = [first_page(chars)["candidates"][0], {"sql_fingerprint": "1" * 16, "sample_sql": "y" * 40_000}]  # needs a cursor
    monkeypatch.setattr(evidence, "list_dashboard_candidates", lambda bq, config, limit, include_sql: rows[:limit])
    client, puts = _triage_client(monkeypatch)
    with client:
        for version in (LEGACY, MODERN):
            wire = HttpWire(client, version)
            if version == LEGACY:
                wire.send("initialize", {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
            result = _call(wire, "list_dashboard_candidates", {"limit": 2, "include_sql": True}).message["result"]
            assert result["isError"] is True and "structuredContent" not in result, (version, result["structuredContent"].keys())
            assert result["content"] == [{
                "type": "text", "text": "Response exceeds the 64 KiB limit. Retry with include_sql=false or a smaller limit.",
            }], version
            assert result_bytes(result) <= 2_048
    assert puts == []  # nothing stored, nothing evicted


@pytest.mark.parametrize("cursor", ["abc", "aaa.bbb"])
def test_a_bad_triage_cursor_is_refused_before_any_backend_read(monkeypatch, cursor):
    fetched: list[int] = []
    monkeypatch.setattr(evidence, "list_dashboard_candidates", lambda bq, config, limit, include_sql: fetched.append(limit))
    client, _ = _triage_client(monkeypatch)
    with client:
        reply = _call(HttpWire(client, MODERN), "list_dashboard_candidates", {"limit": 2, "cursor": cursor})
    result = reply.message["result"]
    assert result["isError"] is True and result["content"][0]["text"] == CURSOR_ERROR
    assert fetched == []


def test_a_triage_cursor_ends_with_its_snapshot(monkeypatch):
    rows = [{"sql_fingerprint": f"{i:016x}", "sample_sql": "x" * 3_000} for i in range(60)]
    monkeypatch.setattr(evidence, "list_dashboard_candidates", lambda *args, **kwargs: rows)
    clock = Clock()
    client, _ = _triage_client(monkeypatch, clock=clock)
    with client:
        wire = HttpWire(client, MODERN)
        arguments = {"limit": 60, "include_sql": True}
        cursor = _success(_call(wire, "list_dashboard_candidates", arguments))["next_cursor"]
        clock.now += 601
        reply = _call(wire, "list_dashboard_candidates", {**arguments, "cursor": cursor})
    result = reply.message["result"]
    assert result["isError"] is True
    assert result["content"][0]["text"] == CURSOR_ERROR


def test_paging_needs_no_cursor_on_a_small_gateway_listing():
    from starlette.testclient import TestClient

    from refdesk.server import build_asgi_app

    app, _ = build_asgi_app(replace(ACME, shipped=()), bq_client=FakeBQClient(), keys_json=GATEWAY_KEYS_JSON)
    with TestClient(app) as client:
        structured = _success(_call(HttpWire(client, MODERN), "list_metrics", {}))
    assert set(structured) == {"metrics"} and len(structured["metrics"]) == len(ACME.metrics)
