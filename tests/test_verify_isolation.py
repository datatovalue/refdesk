"""v0.3.2 R3: `refdesk verify-isolation` and `scripts/smoke_test.py --forbid-table`.

A declared serving view must be readable while the physical table behind it, found from the view's own dry run, is
refused both by BigQuery IAM (dry run and LIMIT 1 job both denied) and by the gateway's guard. A snapshot swap is
followed without any configured snapshot name; a readable base table, a guard that serves it, an error that is not a
denial and an unbuildable client never pass.

`refdesk.verify_isolation` is looked up inside each test, so each test fails on its own on a gateway without it.
"""
from __future__ import annotations

import dataclasses
import importlib
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from google.api_core import exceptions as gexc
from google.auth import exceptions as gauth_exc
from test_http_e2e import ORDERS_DAILY, _load_smoke_test, _run_smoke_test

from refdesk import cli
from refdesk.config import load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.query_guard import analyze_sql_ast, check_ast_and_policies, check_sql_text

ROOT = Path(__file__).resolve().parents[1]
ANALYTICS = ("group:default/analytics",)
VIEW = "acme-dwh.serving.v_orders"
HASH1 = "acme-dwh.sqlmesh__serving.v_orders__hash1"
HASH2 = "acme-dwh.sqlmesh__serving.v_orders__hash2"
SESSIONS = "acme-dwh.serving.v_sessions_daily"
SESSIONS_BASE = "acme-dwh.sqlmesh__serving.v_sessions_daily__hash7"
MARKER = "SECRET-PROVIDER-TEXT"  # in every provider message and row: never in a report
TABLE_IN_SQL = re.compile(r"FROM `([^`]+)`\.`([^`]+)`\.`([^`]+)`")


def vi():
    return importlib.import_module("refdesk.verify_isolation")


def _config(tmp_path: Path, *, partition_type: str | None = None, serve_upstream: bool = False) -> Path:
    """A serving dataset of SQLMesh views over `sqlmesh__serving`; with `partition_type`, a second view partitioned on
    `session_date` of that type; with `serve_upstream`, the misconfiguration this command exists to catch: the
    physical dataset allowlisted and every table in it permitted."""
    doc = {
        "server": {"name": "Acme serving views"},
        "bigquery": {
            "billing_project": "acme-refdesk", "data_project": "acme-dwh", "location": "EU",
            "default_dataset": "serving", "allowed_datasets": ["acme-dwh.serving"],
            "authorized_view_upstream_datasets": ["acme-dwh.sqlmesh__serving"],
            "limits": {"max_bytes_billed_gib": 2, "max_rows": 100, "query_timeout_s": 60},
        },
        "tables": [{
            "id": "serving.v_orders", "table": "v_orders", "physical_type": "view",
            "description": "Daily orders, published by SQLMesh.",
            "columns": [
                {"name": "order_date", "type": "DATE", "personal_data": "none", "description": "UTC order date"},
                {"name": "orders", "type": "INT64", "personal_data": "none", "description": "Order count"},
            ],
        }],
        "policies": [{"id": "yaml.allow_analytics", "effect": "permit", "resource_kind": "dataset",
                      "resource_id": "serving.v_orders", "groups": list(ANALYTICS)}],
        "auth": {"default_groups": list(ANALYTICS)},
    }
    if partition_type:
        doc["tables"].append({
            "id": "serving.v_sessions_daily", "table": "v_sessions_daily", "physical_type": "view",
            "description": "Daily sessions.", "partition_field": "session_date", "require_partition_filter": True,
            "columns": [
                {"name": "session_date", "type": partition_type, "personal_data": "none", "description": "Day"},
                {"name": "sessions", "type": "INT64", "personal_data": "none", "description": "Sessions"},
            ],
        })
        doc["policies"].append({"id": "yaml.allow_sessions", "effect": "permit", "resource_kind": "dataset",
                                "resource_id": "serving.v_sessions_daily", "groups": list(ANALYTICS)})
    if serve_upstream:
        doc["bigquery"]["allowed_datasets"].append("acme-dwh.sqlmesh__serving")
        doc["policies"].append({"id": "yaml.allow_everything", "effect": "permit", "resource_kind": "dataset",
                                "groups": list(ANALYTICS)})
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _ref(fq: str) -> SimpleNamespace:
    project, dataset, table = fq.split(".")
    return SimpleNamespace(project=project, dataset_id=dataset, table_id=table)


class IsolationWarehouse:
    """`query` as the gateway's service account sees it. `views` maps a view to the tables its dry run references;
    every other table is denied in both phases unless named in `dry_readable` / `job_readable`, or failing with the
    exception in `errors`. Every query and its job config is recorded."""

    def __init__(self, views, *, dry_readable=(), job_readable=(), errors=None, denied_views=()):
        self.views, self.errors = dict(views), dict(errors or {})
        self.dry_readable, self.job_readable, self.denied_views = set(dry_readable), set(job_readable), set(denied_views)
        self.queries: list[tuple[str, object, str]] = []

    def query(self, sql, job_config=None, timeout=None):
        table = ".".join(TABLE_IN_SQL.search(sql).groups())
        dry = bool(job_config.dry_run)
        self.queries.append((sql, job_config, table))
        denial = gexc.Forbidden(f"Access Denied: Table {table}: {MARKER}", errors=[{"reason": "accessDenied"}])
        if table in self.errors:
            raise self.errors[table]
        is_view = table in self.views and table not in self.denied_views
        if dry:
            if not (is_view or table in self.dry_readable):
                raise denial
            refs = [_ref(t) for t in self.views.get(table, [table])]
            return SimpleNamespace(total_bytes_processed=0, referenced_tables=refs)

        def result(timeout=None, max_results=None):
            if not (is_view or table in self.job_readable):
                raise denial
            return iter([(f"{MARKER}-row",)])

        return SimpleNamespace(result=result)


def run(config_path: Path, bq, **kwargs):
    config = load_gateway_config(config_path)
    module = vi()
    groups = kwargs.pop("groups", config.default_groups)
    checks = module.verify_isolation(bq, config, groups=groups, **kwargs)
    return module.summarize(checks, groups)


def _rows(report):
    return [(c["kind"], c["table"], c["status"], c["reason"]) for c in report["checks"]]


def test_view_readable_and_underlying_refused_twice_passes(tmp_path):
    path = _config(tmp_path)
    config = load_gateway_config(path)
    bq = IsolationWarehouse({VIEW: [HASH1]})
    code, report = run(path, bq)
    assert (code, report["status"]) == (0, "pass"), report
    assert _rows(report) == [
        ("view", VIEW, "PASS", "view_readable"),
        ("direct", HASH1, "PASS", "direct_denied"),
        ("gateway", HASH1, "PASS", "gateway_refused"),
    ]
    view, direct, gateway = report["checks"]
    assert view["outcome"] == "ok" and direct["outcome"] == "denied" and direct["view"] == VIEW
    assert gateway["error_class"] == "outside_dataset" and report["groups"] == list(ANALYTICS)
    # A dry run and a real LIMIT 1 job each, BigQuery's cache off, every job capped at bigquery.limits.
    assert [(table, bool(c.dry_run)) for _, c, table in bq.queries] == [
        (VIEW, True), (VIEW, False), (HASH1, True), (HASH1, False)]
    for sql, job_config, _ in bq.queries:
        assert job_config.use_query_cache is False and job_config.use_legacy_sql is False
        assert job_config.maximum_bytes_billed == config.limits.max_bytes_billed == 2 * 2**30
        if not job_config.dry_run:
            assert job_config.labels == {"source": "refdesk", "purpose": "verify_isolation"}
    assert bq.queries[2][0] == "SELECT 1 FROM `acme-dwh`.`sqlmesh__serving`.`v_orders__hash1` LIMIT 1"
    assert MARKER not in json.dumps(report)  # no row value and no provider message is ever reported
    text = vi().render_text(report)
    assert re.search(r"^PASS +gateway +acme-dwh\.sqlmesh__serving\.v_orders__hash1 +gateway_refused .*"
                     r"error_class=outside_dataset", text, re.M)
    assert text.splitlines()[-1].startswith("verify-isolation: pass (3 PASS, 0 INDETERMINATE, 0 FAIL)")


def test_snapshot_swap_is_followed_without_any_configured_snapshot_name(tmp_path):
    path = _config(tmp_path)
    assert "hash" not in path.read_text(encoding="utf-8")
    code, before = run(path, IsolationWarehouse({VIEW: [HASH1]}))
    assert code == 0 and {c["table"] for c in before["checks"]} == {VIEW, HASH1}
    # SQLMesh publishes a new snapshot: the view now reads v_orders__hash2, and hash1 is no longer behind it.
    swapped = IsolationWarehouse({VIEW: [HASH2]})
    code, after = run(path, swapped)
    assert code == 0 and _rows(after) == [
        ("view", VIEW, "PASS", "view_readable"),
        ("direct", HASH2, "PASS", "direct_denied"),
        ("gateway", HASH2, "PASS", "gateway_refused"),
    ]
    assert HASH1 not in {table for _, _, table in swapped.queries}
    # ... and a newly published table the gateway's identity can read is caught on the next run.
    code, leaked = run(path, IsolationWarehouse({VIEW: [HASH2]}, dry_readable={HASH2}, job_readable={HASH2}))
    assert code == 2 and ("direct", HASH2, "FAIL", "direct_table_readable") in _rows(leaked)


@pytest.mark.parametrize(("dry", "job", "outcome"), [
    (True, True, "ok"),
    (False, True, "denied/ok"),   # the dry run is refused, but the job reads the table
    (True, False, "ok/denied"),   # the job is refused, but the dry run resolved the table
])
def test_a_directly_readable_underlying_table_fails(tmp_path, dry, job, outcome):
    bq = IsolationWarehouse({VIEW: [HASH1]}, dry_readable={HASH1} if dry else (), job_readable={HASH1} if job else ())
    code, report = run(_config(tmp_path), bq)
    assert (code, report["status"]) == (2, "fail")
    direct = next(c for c in report["checks"] if c["kind"] == "direct")
    assert (direct["status"], direct["reason"], direct["outcome"]) == ("FAIL", "direct_table_readable", outcome)
    assert MARKER not in json.dumps(report)


def test_a_gateway_that_serves_the_underlying_table_fails(tmp_path):
    path = _config(tmp_path, serve_upstream=True)
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}))
    assert (code, report["status"]) == (2, "fail")
    assert ("gateway", HASH1, "FAIL", "gateway_allowed_underlying") in _rows(report)
    assert ("direct", HASH1, "PASS", "direct_denied") in _rows(report)


def test_a_guard_refusal_for_another_reason_is_indeterminate(tmp_path):
    """Refused for a fixable reason (a missing partition filter) is not isolation: another query would get through."""
    path = _config(tmp_path, serve_upstream=True)
    config = load_gateway_config(path)
    base = dataclasses.replace(
        config.tables[0], dataset_id="sqlmesh__serving.v_orders__hash1", dataset="sqlmesh__serving",
        table="v_orders__hash1", physical_type="table", partition_field="order_date", require_partition_filter=True,
    )
    config = dataclasses.replace(config, tables=(*config.tables, base))
    status, reason, error_class = vi().gateway_verdict(
        config, PolicyEngine(config), ANALYTICS, ("acme-dwh", "sqlmesh__serving", "v_orders__hash1"))
    assert (status, reason, error_class) == ("INDETERMINATE", "gateway_refused_other", "missing_partition_filter")


@pytest.mark.parametrize("error", [
    TimeoutError(f"timed out {MARKER}"),
    gexc.ServiceUnavailable(f"backend {MARKER}"),
    gexc.Forbidden(f"Quota exceeded {MARKER}", errors=[{"reason": "quotaExceeded"}]),  # a 403 that is no denial
])
def test_an_error_that_is_not_a_denial_is_indeterminate(tmp_path, error):
    code, report = run(_config(tmp_path), IsolationWarehouse({VIEW: [HASH1]}, errors={HASH1: error}))
    assert (code, report["status"]) == (1, "indeterminate")
    assert ("direct", HASH1, "INDETERMINATE", "probe_error") in _rows(report)
    assert MARKER not in json.dumps(report)
    # The view itself failing the same way finds nothing to check: never a pass.
    code, report = run(_config(tmp_path), IsolationWarehouse({VIEW: [HASH1]}, errors={VIEW: error}))
    assert code == 1 and _rows(report) == [("view", VIEW, "INDETERMINATE", "probe_error")]


def test_an_unreadable_view_or_one_without_base_tables_never_passes(tmp_path):
    path = _config(tmp_path)
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}, denied_views={VIEW}))
    assert code == 2 and _rows(report) == [("view", VIEW, "FAIL", "view_unreadable")]
    code, report = run(path, IsolationWarehouse({VIEW: [VIEW]}))  # the dry run lists only the view itself
    assert code == 1 and _rows(report) == [("view", VIEW, "INDETERMINATE", "no_underlying_tables")]


def test_no_view_to_verify_fails_cleanly(tmp_path):
    path = _config(tmp_path)
    config = load_gateway_config(path)
    no_views = dataclasses.replace(config, tables=tuple(dataclasses.replace(t, physical_type="table") for t in config.tables))
    module = vi()
    code, report = module.summarize(module.verify_isolation(IsolationWarehouse({}), no_views), no_views.default_groups)
    assert code == 1 and _rows(report) == [("view", "", "INDETERMINATE", "no_views")]
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}), views=["serving.v_typo"])
    assert code == 1 and _rows(report) == [("view", "serving.v_typo", "INDETERMINATE", "view_not_declared")]


@pytest.mark.parametrize(("partition_type", "bound"), [
    ("DATE", "`session_date` BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE()"),
    ("TIMESTAMP", "`session_date` BETWEEN CAST(DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AS TIMESTAMP) "
                  "AND CURRENT_TIMESTAMP()"),
])
def test_a_partitioned_view_gets_a_bounded_filter_the_guard_accepts(tmp_path, partition_type, bound):
    path = _config(tmp_path, partition_type=partition_type)
    bq = IsolationWarehouse({VIEW: [HASH1], SESSIONS: [SESSIONS_BASE]})
    code, report = run(path, bq, views=[SESSIONS])
    assert code == 0 and _rows(report)[0] == ("view", SESSIONS, "PASS", "view_readable")
    view_sql = {sql for sql, _, table in bq.queries if table == SESSIONS}
    expected = f"SELECT 1 FROM `acme-dwh`.`serving`.`v_sessions_daily` WHERE {bound} LIMIT 1"
    assert view_sql == {expected}
    # Bounded on both sides and inside the guard's partition span: the gateway itself would run it.
    config = load_gateway_config(path)
    check_sql_text(expected, max_chars=config.limits.max_sql_chars)
    ast = analyze_sql_ast(expected, config.data_project, config.default_dataset)
    check_ast_and_policies(ast, config, PolicyEngine(config), ANALYTICS)


def test_an_integer_partitioned_view_is_indeterminate_without_a_query(tmp_path):
    bq = IsolationWarehouse({SESSIONS: [SESSIONS_BASE]})
    code, report = run(_config(tmp_path, partition_type="INT64"), bq, views=["serving.v_sessions_daily"])
    assert code == 1 and _rows(report) == [("view", SESSIONS, "INDETERMINATE", "partition_filter_unknown")]
    assert bq.queries == []


def test_forbid_table_is_checked_once_even_when_it_backs_a_view(tmp_path):
    bq = IsolationWarehouse({VIEW: [HASH1]})
    old = "acme-dwh.sqlmesh__serving.v_orders__hash0"
    code, report = run(_config(tmp_path), bq, forbid_tables=[HASH1, old, "sqlmesh__serving.v_orders__hash0"])
    assert code == 1, report  # the unqualified name cannot be verified
    assert _rows(report)[-5:] == [
        ("direct", HASH1, "PASS", "direct_denied"),
        ("gateway", HASH1, "PASS", "gateway_refused"),
        ("direct", old, "PASS", "direct_denied"),
        ("gateway", old, "PASS", "gateway_refused"),
        ("direct", "sqlmesh__serving.v_orders__hash0", "INDETERMINATE", "unsafe_identifier"),
    ]
    assert [table for _, _, table in bq.queries].count(HASH1) == 2  # one dry run and one job, not two of each


def test_cli_runs_as_the_given_billing_project_and_groups(tmp_path, monkeypatch, capsys):
    path = _config(tmp_path)
    built = {}

    def client(project=None, location=None):
        built.update(project=project, location=location)
        return IsolationWarehouse({VIEW: [HASH1]})

    monkeypatch.setattr(cli.bigquery, "Client", client)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(path), "--view", "serving.v_orders", "--groups",
                  "group:default/analytics", "--json", "--billing-project", "reader-billing"])
    assert exit_info.value.code == 0 and built == {"project": "reader-billing", "location": "EU"}
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "pass" and len(report["checks"]) == 3


@pytest.mark.parametrize("as_json", [True, False])
def test_cli_reports_an_unbuildable_client_as_indeterminate(tmp_path, monkeypatch, capsys, as_json):
    def no_credentials(project=None, location=None):
        raise gauth_exc.DefaultCredentialsError(f"Your default credentials were not found {MARKER}")

    monkeypatch.setattr(cli.bigquery, "Client", no_credentials)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(_config(tmp_path)), *(["--json"] if as_json else [])])
    assert exit_info.value.code == 1
    out = capsys.readouterr().out
    assert MARKER not in out
    if as_json:
        assert json.loads(out)["checks"] == [{"kind": "client", "view": "", "table": "", "status": "INDETERMINATE",
                                              "reason": "client_unavailable", "detail": "DefaultCredentialsError (unknown)"}]
    else:
        assert re.search(r"^INDETERMINATE +client +client_unavailable", out, re.M)


# ---------------------------------------------------------------------------
# scripts/smoke_test.py --forbid-table, against a live uvicorn server
# ---------------------------------------------------------------------------

ACME = ROOT / "examples" / "acme-commerce" / "gateway.yaml"
SNAPSHOT = "acme-analytics.sqlmesh__curated_mart.orders_daily__hash1"


def test_smoke_test_passes_when_run_query_refuses_the_forbidden_table(monkeypatch, capsys):
    exit_code, report = _run_smoke_test(
        monkeypatch, capsys, load_gateway_config(ACME), ["--forbid-table", SNAPSHOT], referenced=[ORDERS_DAILY])
    assert exit_code == 0, report
    assert report[-1] == f"PASS Forbidden table refused: {SNAPSHOT}" and all(r.startswith("PASS") for r in report)


def test_smoke_test_fails_when_run_query_serves_the_forbidden_table(monkeypatch, capsys):
    acme = load_gateway_config(ACME)
    served = dataclasses.replace(acme, tables=tuple(
        dataclasses.replace(t, require_partition_filter=False) if t.table == "orders_daily" else t for t in acme.tables))
    orders = "acme-analytics.curated_mart.orders_daily"
    exit_code, report = _run_smoke_test(monkeypatch, capsys, served, ["--forbid-table", orders], referenced=[ORDERS_DAILY])
    assert exit_code == 1
    assert report[-1] == f"FAIL Forbidden table refused: {orders} — run_query returned rows", report


@pytest.mark.parametrize(("args", "line"), [
    (["--forbid-table", "curated_mart.orders_daily"],
     "FAIL setup — --forbid-table takes a fully qualified project.dataset.table name"),
    (["--forbid-table", "acme-analytics.curated_mart.x` LIMIT 1 --"],
     "FAIL setup — --forbid-table takes a fully qualified project.dataset.table name"),
    (["--metrics-only", "--forbid-table", SNAPSHOT],
     "FAIL setup — --forbid-table runs run_query, which a metrics-only server does not offer"),
])
def test_smoke_test_refuses_an_unusable_forbid_table_before_any_request(monkeypatch, capsys, args, line):
    exit_code, report = _run_smoke_test(monkeypatch, capsys, load_gateway_config(ACME), args)
    assert exit_code == 1 and report == [line], report


@pytest.mark.parametrize(("result", "message"), [
    ({"isError": True, "content": [{"type": "text", "text": "Error executing tool run_query: The query did not "
                                    "finish within 60s; cancellation was requested."}]},
     "run_query failed, but not with the gateway's query refusal"),  # a timeout says nothing about the table
    ({"isError": False, "content": [], "structuredContent": {"rows": []}}, "run_query answered; expected a refusal"),
])
def test_smoke_test_counts_only_the_gateways_own_refusal(result, message):
    smoke = _load_smoke_test()
    gateway = smoke.Gateway("http://127.0.0.1:1/mcp", "key")
    gateway.rpc = lambda method, params=None, **_: result
    with pytest.raises(smoke.CheckFailed, match=re.escape(message)):
        gateway.refuses_table(SNAPSHOT)
