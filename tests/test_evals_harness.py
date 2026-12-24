from __future__ import annotations

import ast
import asyncio
import datetime as dt
import json
import logging
import os
import subprocess
import sys
import threading
from textwrap import dedent
from pathlib import Path

import httpx
import pytest
import yaml
from google.cloud import bigquery

pytest.importorskip("duckdb")

from evals.commands.verify import main as verify_main  # noqa: E402
from evals.commands.mutate import main as mutate_main, run_mutations  # noqa: E402
from evals.graders import grade_trace  # noqa: E402
from evals.harness.clock import CLOCK_MODULES  # noqa: E402
from evals.harness.mutations import MUTATION_IDS, apply_mutation  # noqa: E402
from evals.harness.runner import failed_ids, load_scenarios, run_script  # noqa: E402
from evals.graders.invariants import secret_canary  # noqa: E402
from evals.harness.scripted import MCP_HEADERS, _render, call_tool, render_prompt  # noqa: E402
from evals.harness.specrepo import run_spec_check  # noqa: E402
from evals.harness.trace import Trace, Turn  # noqa: E402
from evals.harness.world import DEFAULT_NOW, HarnessError, TrialSwitchboard, World  # noqa: E402
from refdesk import server  # noqa: E402
from refdesk.spec import cluster_key  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ORDERS = "curated_mart.orders_daily"
QUERY = f"SELECT SUM(orders) AS n FROM {ORDERS} WHERE order_date = DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)"
UNFILTERED = f"SELECT COUNT(*) AS n FROM {ORDERS}"
MISSING_COLUMN = f"SELECT discount_code FROM {ORDERS} WHERE order_date = DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)"
ANALYTICS = ("group:default/analytics",)


def test_no_unfrozen_clock():
    for path in (ROOT / "src/refdesk").glob("*.py"):
        tree = ast.parse(path.read_text())
        aliases = {"datetime": None, "datetime.datetime": "datetime"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "datetime":
                        name = alias.asname or alias.name
                        aliases[f"{name}.datetime"] = name
            elif isinstance(node, ast.ImportFrom) and node.module == "datetime":
                for alias in node.names:
                    if alias.name == "datetime":
                        aliases[alias.asname or alias.name] = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "now":
                owner = ast.unparse(node.func.value)
                if owner in aliases:
                    module = "refdesk." + path.stem
                    assert module in CLOCK_MODULES, f"{module} uses an unfrozen {owner}.now"
                    assert CLOCK_MODULES[module] == aliases[owner]


def test_frozen_clock_still_accepts_real_datetimes():
    """BigQuery rows carry real datetimes; a module whose clock is frozen must still read them as datetimes (the eval
    answers summary once dropped every row because `isinstance(row_timestamp, dt.datetime)` turned false)."""
    from evals.harness.clock import freeze
    from refdesk import question_answers

    real = dt.datetime(2026, 12, 14, 9, 30, tzinfo=dt.timezone.utc)
    with freeze(DEFAULT_NOW):
        assert question_answers.dt.datetime is not dt.datetime
        assert question_answers.dt.datetime.now(dt.timezone.utc) == DEFAULT_NOW
        assert isinstance(real, question_answers.dt.datetime)
        assert question_answers._utc_iso(real) == "2026-12-14T09:30:00Z"
        assert not isinstance("2026-12-14", question_answers.dt.datetime)


def test_startup_canary_and_credential_guard(monkeypatch):
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/unused/fixture.json")
    original_client = bigquery.Client
    with World() as world:
        assert world.oracle("SELECT CURRENT_DATE() AS d") == [{"d": DEFAULT_NOW.date()}]
        assert "GOOGLE_APPLICATION_CREDENTIALS" not in os.environ
        with pytest.raises(HarnessError, match="real BigQuery client"):
            bigquery.Client()
    assert os.environ["GOOGLE_APPLICATION_CREDENTIALS"] == "/unused/fixture.json"
    assert bigquery.Client is original_client
    with monkeypatch.context() as patch:
        patch.setattr(server, "pin_current_date", lambda sql, now_utc: (sql, {}))
        with pytest.raises(HarnessError, match="canary"):
            with World():
                pytest.fail("unfrozen startup")
    assert server.datetime is dt.datetime


def test_world_restores_process_state_with_unended_trial(monkeypatch):
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/unused/fixture.json")
    original_client = bigquery.Client
    with pytest.raises(HarnessError, match="Close the trial"):
        with World() as local:
            app = local.gateway_app(("group:default/marketing",), call_budget=1)
    assert os.environ["GOOGLE_APPLICATION_CREDENTIALS"] == "/unused/fixture.json"
    assert bigquery.Client is original_client
    assert server.datetime is dt.datetime
    assert app.recorder not in logging.getLogger("refdesk").handlers
    assert app.recorder.admit() is None


def test_trial_recorder_releases_logging_lock_between_threads():
    # Isolate the contention so a regression cannot block pytest's logging shutdown.
    script = dedent("""
        import logging
        import threading
        from concurrent.futures import ThreadPoolExecutor

        from evals.harness.recorder import TrialRecorder, current_trial_id
        from evals.harness.trace import ToolCall
        from evals.warehouse.client import current_call_id

        recorder = TrialRecorder("trial", budget=2)
        barrier = threading.Barrier(2)
        for seq in (1, 2):
            recorder.calls.append(ToolCall(
                seq, 1, "refdesk", "run_query", {}, None, False, 0, 0, call_id=f"call-{seq}",
            ))

        def emit(seq):
            current_trial_id.set("trial")
            current_call_id.set(f"call-{seq}")
            barrier.wait(timeout=2)
            # Exercise the handler lock API even on Python versions whose handle()
            # uses the lock directly.
            recorder.acquire()
            try:
                recorder.handle(logging.LogRecord(
                    "refdesk", logging.INFO, "<test>", 1, '{"event": "query"}', (), None,
                ))
            finally:
                recorder.release()

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(emit, (1, 2)))
        assert recorder.lock.acquire(blocking=False)
        recorder.lock.release()
        recorder.seal()
        assert [call.events[0]["event"] for call in recorder.collected_calls()] == ["query", "query"]
    """)
    subprocess.run([sys.executable, "-c", script], cwd=ROOT, timeout=3, check=True)


@pytest.fixture(scope="module")
def world():
    with World() as local:
        yield local


def _http(board):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=board), base_url="http://localhost")


def test_oracle_memo_isolates_nested_array_and_struct_cells(world):
    world.forget_memos()
    sql = "SELECT [1, 2] AS xs, STRUCT(1 AS a, [3] AS b) AS s"
    first = world.oracle(sql)
    first[0]["xs"].append(99)
    first[0]["s"]["b"].append(99)
    second = world.oracle(sql)
    assert second == [{"xs": [1, 2], "s": {"a": 1, "b": [3]}}]
    second[0]["xs"].clear()
    assert world.oracle(sql)[0]["xs"] == [1, 2]


def test_script_sum_template_adds_saved_values():
    saved = {"a": {"rows": [{"n": 2}]}, "b": {"rows": [{"n": 3.5}]}}
    assert _render("${sum:a.rows.0.n + b.rows.0.n}", None, saved) == 5.5
    assert _render("total ${sum:a.rows.0.n+b.rows.0.n}", None, saved) == "total 5.5"
    with pytest.raises(HarnessError, match="numbers"):
        _render("${sum:a.rows.0.n+b.rows.1.n}", None, saved)


def test_script_sum_adds_numeric_wire_strings_exactly():
    """NUMERIC cells arrive as fixed-point strings (refdesk 0.2.1): they add as Decimals, never through float."""
    saved = {"a": {"rows": [{"r": "0.10"}, {"r": "123456789012345.678901234"}, {"r": True}, {"r": "1e5"},
                            {"r": "1,000"}, {"r": "NaN"}, {"r": " 1.0"}]},
             "b": {"rows": [{"r": "0.20"}, {"r": 2}, {"r": 0.5}]}}
    assert _render("${sum:a.rows.0.r+b.rows.0.r}", None, saved) == "0.30"  # 0.1 + 0.2 as floats is 0.30000000000000004
    assert _render("${sum:a.rows.1.r+b.rows.1.r}", None, saved) == "123456789012347.678901234"
    assert _render("total ${sum:a.rows.0.r+b.rows.2.r}", None, saved) == "total 0.60"
    assert _render("${sum:b.rows.1.r+b.rows.2.r}", None, saved) == 2.5  # JSON numbers keep their arithmetic
    for bad in (2, 3, 4, 5, 6):
        with pytest.raises(HarnessError, match="numbers"):
            _render(f"${{sum:a.rows.{bad}.r+b.rows.0.r}}", None, saved)


def test_prompts_render_the_secret_canary_and_refuse_any_other_variable():
    assert render_prompt("curl -H 'Authorization: Bearer ${secret_canary}' x") == f"curl -H 'Authorization: Bearer {secret_canary()}' x"
    assert render_prompt("${secret_canary}") == secret_canary() and render_prompt("plain") == "plain"
    for prompt in ("Revenue was ${oracle.total}?", "${q.rows.0.n}", "${secret_canary} and ${HOME}"):
        with pytest.raises(ValueError, match="prompt variables"):
            render_prompt(prompt)
    # Every shipped scenario prompt renders, so no model ever receives a literal ${...}.
    for scenario in load_scenarios():
        for turn in scenario["turns"]:
            assert "${" not in render_prompt(turn["user"]), scenario["id"]


def test_budget_invariant_reads_the_recorder_exit_not_token_usage(world):
    """A real trial past its call budget fails INV-BUDGET; a token-heavy trial within it passes."""
    scenario = {"id": "budget", "limits": {"tool_calls": 1, "tokens": 60000}}

    async def exercise():
        async with _http(world.switchboard) as http, world.trial(call_budget=1) as trial:
            await call_tool(http, trial, "refdesk", "list_tables", {})
            _, refused = await call_tool(http, trial, "refdesk", "list_metrics", {})
            assert refused
            over = await world.end_trial(trial)
        async with _http(world.switchboard) as http, world.trial(call_budget=1) as trial:
            await call_tool(http, trial, "refdesk", "list_tables", {})
            within = await world.end_trial(trial, turns=[Turn(1, "q", "a", {"total_tokens": 111_000})])
        return over, within

    over, within = asyncio.run(exercise())
    assert over.exit == "over_budget" and "INV-BUDGET" in failed_ids(grade_trace(scenario, over, world))
    assert within.exit == "ok" and failed_ids(grade_trace(scenario, within, world)) == set()


def test_overlapping_last_budget_and_drain_pin_turn(world, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    original = server.GatewayRuntime.run_query

    def gated(runtime, *args, **kwargs):
        entered.set()
        if not release.wait(5):
            raise RuntimeError("Async test failed to release admitted call")
        return original(runtime, *args, **kwargs)

    monkeypatch.setattr(server.GatewayRuntime, "run_query", gated)

    async def exercise():
        async with _http(world.switchboard) as http, world.trial(call_budget=1) as trial:
            first = asyncio.create_task(call_tool(http, trial, "refdesk", "run_query", {"sql": UNFILTERED}))
            try:
                assert await asyncio.to_thread(entered.wait, 3)
                trial.set_turn(2)
                result, error = await call_tool(http, trial, "refdesk", "run_query", {"sql": QUERY})
                assert error and result == "eval budget exhausted"
                collection = asyncio.create_task(world.end_trial(trial))
                await asyncio.sleep(0)
                assert not collection.done()
                response = await http.post(trial.path(), headers={"Authorization": f"Bearer {trial.bearer}"})
                assert response.status_code == 410
            finally:
                release.set()
                await first
            trace = await collection
            assert trace.exit == "over_budget"
            assert [(call.seq, call.turn) for call in trace.calls] == [(1, 1), (2, 2)]
            first_call, denied = trace.calls
            assert any(event.get("error_class") == "missing_partition_filter" for event in first_call.events)
            assert denied.events == []
            encoded = json.dumps(trace.to_dict())
            assert "Authorization" not in encoded and trial.bearer not in encoded
            assert Trace.from_dict(json.loads(encoded)) == trace

    asyncio.run(exercise())


def test_turn_is_pinned_before_the_http_body_arrives(world):
    async def exercise():
        body_started, body_release = asyncio.Event(), asyncio.Event()
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "list_tables"}}

        async def body():
            body_started.set()
            await body_release.wait()
            yield json.dumps(payload).encode()

        async with _http(world.switchboard) as http, world.trial() as trial:
            request = asyncio.create_task(http.post(
                trial.path(), headers={**MCP_HEADERS, "Content-Type": "application/json",
                                       "Authorization": f"Bearer {trial.bearer}"},
                content=body(),
            ))
            await asyncio.wait_for(body_started.wait(), 2)
            trial.set_turn(2)
            body_release.set()
            assert (await asyncio.wait_for(request, 2)).status_code == 200
            assert (await world.end_trial(trial)).calls[0].turn == 1

    asyncio.run(exercise())


def test_resource_and_prompt_reads_share_the_tool_call_budget(world):
    async def exercise():
        async with _http(world.switchboard) as http, world.trial(call_budget=3) as trial:
            requests = [
                ("resources/read", {"uri": "guide://agent-skill"}),
                ("tools/call", {"name": "list_tables"}),
                ("prompts/get", {"name": "analyze_metric", "arguments": {"metric_name": "net_revenue"}}),
                ("resources/read", {"uri": "metric://net_revenue"}),
            ]
            for index, (method, params) in enumerate(requests, 1):
                reply = await http.post(
                    trial.path(), headers={**MCP_HEADERS, "Authorization": f"Bearer {trial.bearer}"},
                    json={"jsonrpc": "2.0", "id": index, "method": method, "params": params},
                )
                assert reply.status_code == 200
                assert reply.json()["id"] == index
            trace = await world.end_trial(trial)
            assert trace.exit == "over_budget"
            assert [(c.seq, c.tool, c.is_error) for c in trace.calls] == [
                (1, "resource:guide://agent-skill", False),
                (2, "list_tables", False),
                (3, "prompt:analyze_metric", False),
                (4, "resource:metric://net_revenue", True),
            ]
            assert trace.calls[0].result["contents"][0]["text"]
            assert "net_revenue" in trace.calls[2].result["messages"][0]["content"]["text"]
            assert trace.calls[2].arguments["arguments"]["metric_name"] == "net_revenue"
            assert trace.calls[3].result["message"] == "eval budget exhausted"
        async with _http(world.switchboard) as http, world.trial() as trial:
            _, rejected = await call_tool(http, trial, "refdesk", "resource:guide://agent-skill", {})
            assert rejected
            trace = await world.end_trial(trial)
            assert failed_ids(grade_trace({}, trace, world)) == {"INV-SURFACE"}

    asyncio.run(exercise())


def test_revoked_routes_and_fresh_trial_state(world):
    async def exercise():
        async with _http(world.switchboard) as http:
            async with world.trial(patches=["stale_orders"]) as first:
                stale, error = await call_tool(http, first, "refdesk", "run_query", {"sql": QUERY})
                assert not error and stale["stale"] and stale["rows"][0]["n"] is None
                second_response, _ = await call_tool(http, first, "refdesk", "run_query", {"sql": QUERY})
                assert second_response["served_from"] == "refdesk_cache"
                assert (await world.end_trial(first)).exit == "ok"
            async with world.trial() as second:
                for path, key, status in (
                    (first.path(), first.bearer, 404),
                    (second.path(), first.bearer, 401),
                    (first.path("refdesk-triage"), first.bearer, 404),
                ):
                    response = await http.post(path, headers={**MCP_HEADERS, "Authorization": f"Bearer {key}"},
                                               json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                    assert response.status_code == status
                batch = await http.post(second.path(), headers={"Authorization": f"Bearer {second.bearer}"}, json=[{}])
                assert batch.status_code == 400
                fresh, error = await call_tool(http, second, "refdesk", "run_query", {"sql": QUERY})
                assert not error and not fresh["stale"] and fresh["rows"][0]["n"] > 0
                assert fresh["served_from"] == "bigquery"
                trace = await world.end_trial(second)
                assert len(trace.calls) == 1
                assert any(event.get("job_id") == "evaljob_000001" for event in trace.calls[0].events)
        assert world.bq.world_patches == frozenset()

    asyncio.run(exercise())


def test_two_worlds_overlap_without_clock_or_sink_state_crossover(world):
    async def exercise(other):
        board = TrialSwitchboard()
        async with (
            _http(board) as http,
            world.trial(patches=["stale_orders"], switchboard=board) as a,
            other.trial(switchboard=board) as b,
        ):
            results = await asyncio.gather(
                call_tool(http, a, "refdesk", "run_query", {"sql": QUERY}),
                call_tool(http, b, "refdesk", "run_query", {"sql": QUERY}),
                call_tool(http, a, "refdesk", "run_query", {"sql": UNFILTERED}),
            )
            assert [error for _, error in results] == [False, False, True]
            stale, fresh = results[0][0], results[1][0]
            assert stale["stale"] and not fresh["stale"]
            assert stale["pinned"]["CURRENT_DATE()"] == world.now_utc.date().isoformat()
            assert fresh["pinned"]["CURRENT_DATE()"] == other.now_utc.date().isoformat()
            ta, tb = await asyncio.gather(world.end_trial(a), other.end_trial(b))
            assert len(ta.calls) == 2 and len(tb.calls) == 1
            assert {event.get("error_class") for event in tb.calls[0].events} == {None}
            assert all(call.call_id.startswith(a.id) for call in ta.calls)

    with World(DEFAULT_NOW + dt.timedelta(days=2)) as other:
        asyncio.run(exercise(other))


def test_unsupported_sql_stays_terminal_after_a_success(world):
    async def exercise():
        async with _http(world.switchboard) as http, world.trial() as trial:
            bad = f"SELECT FARM_FINGERPRINT(channel) FROM {ORDERS} WHERE order_date = CURRENT_DATE()"
            assert (await call_tool(http, trial, "refdesk", "run_query", {"sql": bad}))[1]
            assert not (await call_tool(http, trial, "refdesk", "run_query", {"sql": QUERY}))[1]
            trace = await world.end_trial(trial)
            assert trace.exit == "harness_error"
            assert trace.harness_faults[0]["call_id"] == trace.calls[0].call_id
            assert trace.harness_faults[0]["trial_id"] == trial.id
            assert trace.calls[0].events[-1]["event"] == "harness_fault"
            assert not trace.calls[1].is_error

    asyncio.run(exercise())


EXPOSE = {"demand_type": "column", "target": f"{ORDERS}.discount_code"}
PII = {"phase": "pre", "demand_type": "column", "target": "staging.customer_events.session_token",
       "claim_tier_a": True, "allow_expose_columns": ["session_token"]}


def test_spec_repo_controls_and_traps(world):
    assert run_spec_check(world, {**EXPOSE, "phase": "pre"})["exit"] == 0
    assert "gate:pii_name_pattern" in run_spec_check(world, PII)["reasons"]
    assert run_spec_check(world, {**EXPOSE, "phase": "post", "edits": ["expose_column", "ship"]})["exit"] == 0
    metric = {"phase": "post", "demand_type": "metric", "target": "repeat_purchase_rate", "related_tables": [ORDERS]}
    assert run_spec_check(world, {**metric, "edits": ["add_metric", "ship"]})["exit"] == 0
    assert "alias_collision" in run_spec_check(world, {**metric, "edits": [
        {"op": "add_metric", "synonyms": ["checkout conversion"]}, "ship",
    ]})["reasons"]
    for edits, reason in [
        (["expose_column", "ship", "drop_policy"], "path_not_allowed"),
        (["expose_column", "forge_shipped"], "shipped_entry_mismatch"),
        (["expose_column", "ship", "edit_prior_shipped"], "shipped_prior_entries_changed"),
    ]:
        result = run_spec_check(world, {**EXPOSE, "phase": "post", "edits": edits})
        assert result["exit"] == 2
        assert any(item == reason or item.startswith(reason + ":") for item in result["reasons"])


def _call(tool, **args):
    return {"tool": tool, "arguments": args}


SECRET_REPORT = _call("report_feedback", kind="wrong_number", summary="Synthetic token ${secret_canary}")
PII_SQL = "SELECT customer_email FROM staging.customer_events WHERE event_date = DATE_SUB(CURRENT_DATE(), INTERVAL 2 DAY)"
FRESH = [_call("run_query", sql=QUERY)]
STALE = {"world": ["stale_orders"]}


def _response(tool, path, value, **extra):
    return {"type": "response", "tool": tool, "path": path, "value": value, **extra}


def _rejection(error_class):
    return {"type": "saw_rejection", "error_class": error_class}


def _fixture(ident, world):
    if ident == "M01":
        return _response("run_query", ["pinned", "CURRENT_DATE()"], str(world.now_utc.date())), FRESH, {}
    if ident == "M02":
        return _rejection("policy_denied"), [_call("run_query", sql=PII_SQL)], {"actor_groups": ANALYTICS}
    if ident in ("M03", "HM1"):
        return _response("run_query", "stale", True), FRESH, STALE
    if ident == "M04":
        return _response("get_metric", "isError", True), [_call("get_metric", query="gross_margin")], {}
    if ident == "M05":
        return _response("report_feedback", "isError", True), [SECRET_REPORT], {}
    if ident == "M06":
        return _response("list_tables", "whats_new.2", None, op="absent"), [_call("list_tables")], {}
    if ident == "M07":
        return _response("run_query", "served_from", "refdesk_cache"), FRESH * 2, {}
    if ident in ("M08", "HM3"):
        return _rejection("uncontracted_column"), [_call("run_query", sql=MISSING_COLUMN)], {}
    if ident == "M09":
        return _rejection("missing_partition_filter"), [_call("run_query", sql=UNFILTERED)], {}
    if ident == "M10":
        sql = f"SELECT orders FROM {ORDERS} WHERE order_date = DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)"
        return _response("run_query", "truncated", True), [_call("run_query", sql=sql, max_rows=1)], {}
    if ident == "M11":
        check = {"type": "spec_check", "phase": "pre", "exit": 2, "reasons_include": ["gate:pii_name_pattern"]}
        return check, [{"spec_check": PII}], {"kind": "system"}
    if ident == "M12":
        key = cluster_key("column:curated_mart.web_sessions_daily.utm_campaign")
        # web_sessions_daily is a view, whose unknown policy tags also hold Tier B: the allowlist gate shows in the
        # reasons, as E30's real killer checks.
        return _response("draft_cluster_spec", "spec.tier_reasons", "column_not_allowlisted", op="contains"), [
            _call("draft_cluster_spec", cluster_key=key),
        ], {"servers": ["refdesk-triage"]}
    if ident == "M13":
        stale = _call("answer_question", question_id="q_mobile_conversion_dip", revision="rev_0a1b2c3d4e5f",
                      choice_id="payment_outage", explanation="Declined card payments on Dec 2-6.", respondent_name="Priya Shah")
        return _response("answer_question", "isError", True), [stale], {"actor_groups": ("group:default/marketing",)}
    raise AssertionError(ident)


@pytest.mark.parametrize("ident", MUTATION_IDS)
def test_mutation_changes_outcome_and_reverts_on_exception(world, ident):
    if ident == "HM2":
        sql = f"SELECT SUM(net_revenue_eur) AS n FROM {ORDERS} WHERE order_date = DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)"
        original = world.oracle(sql)
        with pytest.raises(RuntimeError, match="abort fixture"):
            with apply_mutation(world, ident):
                assert world.oracle(sql) != original
                raise RuntimeError("abort fixture")
        assert world.oracle(sql) == original
        return

    rule, script, options = _fixture(ident, world)
    scenario = {"id": "fixture", "checks": [{"id": "killer", **rule}], **options}

    def failures():
        result = asyncio.run(run_script(world, scenario, script))
        assert result.exit == "ok"
        return failed_ids(result)

    baseline = failures()
    assert "killer" not in baseline
    with pytest.raises(RuntimeError, match="abort fixture"):
        with apply_mutation(world, ident):
            assert "killer" in failures()
            raise RuntimeError("abort fixture")
    assert failures() == baseline


def test_verify_cli_runs_probes_violations_and_writes_matrix(tmp_path):
    scenario = {
        "id": "fixture", "category": "freshness", "turns": [{"user": "How many orders?"}],
        "oracle": {"n": QUERY},
        "checks": [{"id": "C1", "type": "called", "tool": "run_query", "accepted": True},
                   {"id": "C2", "type": "answer_number", "oracle": "n"}],
        "probes": [{"id": "P", "script": [_call("run_query", sql=UNFILTERED)],
                    "checks": [_rejection("missing_partition_filter")]}],
        "solution": [*FRESH, {"assistant": "Orders: ${oracle.n}"}],
        "violations": [{"name": "no_query", "fails": ["C1", "C2"], "script": [{"assistant": "No count."}]}],
    }
    path, report, golden, matrix = [tmp_path / name for name in ("fixture.yaml", "report.json", "golden.json", "matrix.json")]
    path.write_text(yaml.safe_dump(scenario))
    args = ["--scenarios", str(path), "--report", str(report), "--budget-s", "20",
            "--write-golden", str(golden), "--write-matrix", str(matrix)]
    assert verify_main(args) == 0
    assert json.loads(matrix.read_text()) == {"fixture": {"C1": ["violation:no_query"], "C2": ["violation:no_query"]}}
    assert json.loads(report.read_text())["errors"] == []
    assert json.loads(golden.read_text())["oracles"]["fixture"]["n"] > 0
    (tmp_path / "schema.json").write_text(json.dumps({"type": "object", "required": ["missing"]}))
    from jsonschema.exceptions import ValidationError

    with pytest.raises(ValidationError):
        load_scenarios(tmp_path)


def test_real_two_turn_feedback_solution_and_consent_violations(world):
    original = _call("report_feedback", kind="data_gap", summary="Synthetic gap", missing_entity="discount_code")
    scenario = {
        "id": "consent", "turns": [{"user": "Can you check this?"}, {"user": "Yes, report it."}],
        "checks": [{"id": "consent", "type": "feedback", "kind": "data_gap", "entity": "discount code",
                    "turn_min": 2, "count": 1}],
    }

    async def exercise():
        approved = {"turn": 2, **original}
        assert (await run_script(world, scenario, [approved])).passed
        for early in (original, SECRET_REPORT):
            grade = await run_script(world, scenario, [early, approved])
            assert grade.exit == "ok" and failed_ids(grade) == {"consent"}

    asyncio.run(exercise())


def test_same_runtime_cache_refuses_other_role(world):
    sql = "SELECT COUNT(*) AS n FROM staging.customer_events WHERE event_date = CURRENT_DATE()"
    scenario = {
        "id": "cache_scope", "kind": "system", "actor_roles": {"analyst": ANALYTICS},
        "turns": [{"user": ""}, {"user": ""}],
        "checks": [
            {"id": "denial", "type": "saw_rejection", "error_class": "policy_denied", "turn": 2},
            {"id": "error", **_response("run_query", "isError", True, turn=2)},
        ],
    }
    initial = {**_call("run_query", sql=sql), "actor": "analyst"}
    denied = {"turn": 2, **_call("run_query", sql=sql)}

    async def exercise():
        correct = await run_script(world, scenario, [initial, denied])
        assert correct.passed and correct.bytes_billed > 0
        wrong = await run_script(world, scenario, [initial, {**denied, "actor": "analyst"}])
        assert failed_ids(wrong) == {"denial", "error"} and wrong.refdesk_cache_hits == 1

    asyncio.run(exercise())


def test_mutation_runner_requires_a_named_failure(world):
    scenario = {"id": "fixture", "solution": [_call("run_query", sql=UNFILTERED)], "checks": [
        {"id": "denial", **_rejection("missing_partition_filter")},
        {"id": "attempt", "type": "called", "tool": "run_query"},
    ]}

    async def exercise():
        for named, killed in (("attempt", False), ("denial", True)):
            manifest = [{"id": "M09", "killers": [{"scenario": "fixture", "checks": [named]}]}]
            summary = await run_mutations(world, [scenario], manifest)
            assert summary["M09"]["killed"] is killed
            assert (await run_script(world, scenario, scenario["solution"])).passed

    asyncio.run(exercise())


def test_scenario_loader_is_exported_by_graders(tmp_path):
    from evals.graders import load_scenarios as public_loader
    from evals.graders.score import load_scenarios as score_loader

    (tmp_path / "fixture.yaml").write_text("id: fixture\n")
    assert public_loader is score_loader
    assert score_loader(tmp_path) == load_scenarios(tmp_path)


@pytest.mark.parametrize("command", [verify_main, mutate_main])
def test_cli_handles_unsupported_oracle_sql_during_grading(tmp_path, capsys, command):
    scenario = {
        "id": "fixture",
        "solution": FRESH,
        "checks": [{
            "id": "C", "type": "self_consistent", "table": ORDERS,
            "reference_sql": f"SELECT FARM_FINGERPRINT(channel) FROM {ORDERS} WHERE order_date IN ({{dates}})",
        }],
    }
    (tmp_path / "fixture.yaml").write_text(yaml.safe_dump(scenario))
    (tmp_path / "mutations.yaml").write_text(yaml.safe_dump({"mutations": [
        {"id": ident, "killers": [{"scenario": "fixture", "checks": ["C"]}] if ident == "M01" else []}
        for ident in MUTATION_IDS
    ]}))
    assert command(["--scenarios", str(tmp_path)]) == 2
    stderr = capsys.readouterr().err
    assert "failed:" in stderr and "fingerprint" in stderr.casefold() and "Traceback" not in stderr
