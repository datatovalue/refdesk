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
import requests
import yaml
from google.api_core import exceptions as gexc
from google.auth import exceptions as gauth_exc
from test_http_e2e import ORDERS_DAILY, _load_smoke_test, _run_smoke_test

from refdesk import cli, verify_tags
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
    """`query` as the gateway's service account sees it. `views` maps a view to the tables its dry run and its job
    reference (`job_views`, when given, to those its job references instead: a snapshot published in between); every
    other table is denied in both phases unless named in `dry_readable` / `job_readable`, or failing with the exception
    in `errors`. Every query and its job config is recorded. Metadata (`get_table`, `get_dataset`) is readable unless
    the table or dataset is in `metadata_denied` (a 403 `accessDenied`) or `metadata_errors`; each read is recorded."""

    def __init__(self, views, *, dry_readable=(), job_readable=(), errors=None, denied_views=(), job_views=None,
                 metadata_denied=(), metadata_errors=None):
        self.views, self.errors = dict(views), dict(errors or {})
        self.job_views = dict(views if job_views is None else job_views)
        self.dry_readable, self.job_readable, self.denied_views = set(dry_readable), set(job_readable), set(denied_views)
        self.metadata_denied, self.metadata_errors = set(metadata_denied), dict(metadata_errors or {})
        self.queries: list[tuple[str, object, str]] = []
        self.metadata_reads: list[tuple[str, str, object, object]] = []  # (call, name, retry, timeout)

    def _metadata(self, call, name, retry, timeout):
        self.metadata_reads.append((call, name, retry, timeout))
        if name in self.metadata_errors:
            raise self.metadata_errors[name]
        if name in self.metadata_denied:
            raise gexc.Forbidden(f"Access Denied: {name}: {MARKER}", errors=[{"reason": "accessDenied"}])
        return SimpleNamespace(modified=None, description=MARKER)

    def get_table(self, table, retry=None, timeout=None):
        return self._metadata("get_table", table, retry, timeout)

    def get_dataset(self, dataset, retry=None, timeout=None):
        return self._metadata("get_dataset", dataset, retry, timeout)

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

        job = SimpleNamespace(referenced_tables=None)

        def result(timeout=None, max_results=None):
            if not (is_view or table in self.job_readable):
                raise denial
            job.referenced_tables = [_ref(t) for t in self.job_views.get(table, [table])]  # set once the job is done
            return iter([(f"{MARKER}-row",)])

        job.result = result
        return job


def run(config_path: Path, bq, **kwargs):
    config = load_gateway_config(config_path)
    module = vi()
    groups = kwargs.pop("groups", ())
    checks = module.verify_isolation(bq, config, groups=groups, **kwargs)
    return module.summarize(checks, module.phase3_groups(config, groups))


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
    # A dry run and a real LIMIT 1 job each, BigQuery's cache off, every real job capped at bigquery.limits (a dry run
    # bills nothing and carries no cap).
    assert [(table, bool(c.dry_run)) for _, c, table in bq.queries] == [
        (VIEW, True), (VIEW, False), (HASH1, True), (HASH1, False)]
    for sql, job_config, _ in bq.queries:
        assert job_config.use_query_cache is False and job_config.use_legacy_sql is False
        if job_config.dry_run:
            assert job_config.maximum_bytes_billed is None
        else:
            assert job_config.maximum_bytes_billed == config.limits.max_bytes_billed == 2 * 2**30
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
    status, reason, error_class, detail = vi().gateway_verdict(
        config, PolicyEngine(config), ("acme-dwh", "sqlmesh__serving", "v_orders__hash1"))
    assert (status, reason, error_class) == ("INDETERMINATE", "gateway_refused_other", "missing_partition_filter")
    assert detail == "for groups group:default/analytics"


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
    # v0.3.2 R1 review: a guard refusal that is not the table's own refusal says nothing about the table either.
    ({"isError": True, "content": [{"type": "text", "text": "Error executing tool run_query: Query rejected: "
                                    "Column `x` of `orders_daily` is not part of the data contract."}]},
     "run_query refused the query, but not as a table outside the approved datasets or denied by policy"),
])
def test_smoke_test_counts_only_the_gateways_own_refusal(result, message):
    smoke = _load_smoke_test()
    gateway = smoke.Gateway("http://127.0.0.1:1/mcp", "key")
    gateway.rpc = lambda method, params=None, **_: result
    with pytest.raises(smoke.CheckFailed, match=re.escape(message)):
        gateway.refuses_table(SNAPSHOT)


def test_smoke_test_fails_when_the_forbidden_table_is_refused_only_for_its_partition_filter(monkeypatch, capsys):
    """v0.3.2 R1 review: an allowed, readable table that requires a partition filter refuses `SELECT 1 ... LIMIT 1`,
    yet a bounded query reads it. That refusal proves nothing about the table, so the check fails."""
    acme = load_gateway_config(ACME)
    orders = "acme-analytics.curated_mart.orders_daily"
    assert acme.find_table(orders).require_partition_filter
    exit_code, report = _run_smoke_test(monkeypatch, capsys, acme, ["--forbid-table", orders], referenced=[ORDERS_DAILY])
    assert exit_code == 1
    assert report[-1] == (f"FAIL Forbidden table refused: {orders} — run_query refused it only for its partition "
                          "filter: a bounded query reads the table"), report


# ---------------------------------------------------------------------------
# v0.3.2 R1 review: truncated and changed resolutions, view names, every group, standalone views, transport errors
# ---------------------------------------------------------------------------

def _edit(path: Path, change) -> Path:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(doc)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


@pytest.mark.parametrize(("dry", "job"), [
    ([HASH1, *(f"acme-dwh.sqlmesh__serving.part_{i:02d}" for i in range(49))], None),  # 50 distinct base tables
    ([VIEW, *[HASH1] * 49], None),  # 50 entries, one distinct base table: the raw length decides
    ([HASH1], [HASH1] * 50),        # only the job's list may be cut short
])
def test_a_referenced_tables_list_bigquery_may_have_cut_short_never_passes(tmp_path, dry, job):
    """BigQuery lists at most 50 referenced tables; past that the list is incomplete, so a base table may be missing."""
    path = _config(tmp_path)
    code, report = run(path, IsolationWarehouse({VIEW: dry}, job_views=None if job is None else {VIEW: job}))
    assert (code, report["status"]) == (1, "indeterminate")
    assert _rows(report)[0] == ("view", VIEW, "INDETERMINATE", "referenced_tables_truncated")
    # 49 entries are a complete list: the control passes.
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1] * 49}))
    assert code == 0 and _rows(report)[0] == ("view", VIEW, "PASS", "view_readable")


def test_a_snapshot_published_between_the_dry_run_and_the_job_never_passes(tmp_path):
    path = _config(tmp_path)
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}, job_views={VIEW: [HASH2]}))
    assert code == 1 and _rows(report) == [
        ("view", VIEW, "INDETERMINATE", "snapshot_changed_mid_probe"),
        ("direct", HASH1, "PASS", "direct_denied"),
        ("gateway", HASH1, "PASS", "gateway_refused"),
        ("direct", HASH2, "PASS", "direct_denied"),  # the table only the job read is checked too
        ("gateway", HASH2, "PASS", "gateway_refused"),
    ]
    assert report["checks"][0]["detail"] == "referenced tables: dry run 1, job 1"
    # ... and caught when the gateway's identity can read it,
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}, job_views={VIEW: [HASH2]},
                                                dry_readable={HASH2}, job_readable={HASH2}))
    assert code == 2 and ("direct", HASH2, "FAIL", "direct_table_readable") in _rows(report)
    # a job that lists no table proves nothing,
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}, job_views={VIEW: []}))
    assert code == 1 and _rows(report)[0] == ("view", VIEW, "INDETERMINATE", "snapshot_changed_mid_probe")
    # and a project ID in another letter case is the same table (BigQuery project IDs are case-insensitive).
    same = HASH1.replace("acme-dwh", "ACME-DWH")
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}, job_views={VIEW: [same]}))
    assert code == 0 and _rows(report)[0] == ("view", VIEW, "PASS", "view_readable")


def test_a_view_name_resolves_by_physical_name_before_another_tables_dataset_id_alias(tmp_path):
    legacy = "acme-dwh.serving.v_orders_legacy"

    def alias_collision(doc):  # an earlier declaration whose `id` alias reads exactly like the later view's name
        doc["tables"].insert(0, {**doc["tables"][0], "id": VIEW, "table": "v_orders_legacy"})

    path = _edit(_config(tmp_path), alias_collision)
    bq = IsolationWarehouse({VIEW: [HASH1], legacy: [HASH2]})
    code, report = run(path, bq, views=[VIEW])
    assert code == 0 and _rows(report)[0] == ("view", VIEW, "PASS", "view_readable")
    assert {table for _, _, table in bq.queries} == {VIEW, HASH1}  # the legacy view is never read


def test_a_two_part_view_name_shared_by_two_projects_is_ambiguous_never_the_first(tmp_path):
    eu_view = "acme-eu.serving.v_orders"

    def second_project(doc):
        doc["bigquery"]["allowed_datasets"].append("acme-eu.serving")
        doc["tables"].append({**doc["tables"][0], "id": eu_view, "project": "acme-eu"})

    path = _edit(_config(tmp_path), second_project)
    bq = IsolationWarehouse({VIEW: [HASH1], eu_view: [HASH2]})
    code, report = run(path, bq, views=["serving.v_orders"])
    assert code == 1 and report["checks"] == [{
        "kind": "view", "view": "", "table": "serving.v_orders", "status": "INDETERMINATE", "reason": "view_ambiguous",
        "detail": f"matches {VIEW}, {eu_view}; name one as project.dataset.table",
    }]
    assert bq.queries == []
    code, report = run(path, bq, views=[eu_view])  # fully qualified: exactly one
    assert code == 0 and _rows(report)[0] == ("view", eu_view, "PASS", "view_readable")


def _serve_upstream(*policies):
    def change(doc):
        doc["bigquery"]["allowed_datasets"].append("acme-dwh.sqlmesh__serving")
        doc["policies"] += list(policies)
    return change


def test_phase3_fails_when_a_group_outside_the_default_groups_is_served_the_underlying_table(tmp_path):
    admin = "group:default/admin"
    path = _edit(_config(tmp_path), _serve_upstream(
        {"id": "yaml.admin_everything", "effect": "permit", "resource_kind": "dataset", "groups": [admin]}))
    assert admin not in load_gateway_config(path).default_groups
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}))  # no --groups
    assert code == 2 and ("gateway", HASH1, "FAIL", "gateway_allowed_underlying") in _rows(report)
    gateway = next(c for c in report["checks"] if c["kind"] == "gateway")
    assert gateway["detail"] == f"allowed for groups {admin}"
    assert report["groups"] == [admin, *ANALYTICS]


def test_phase3_asks_about_every_combination_of_groups_not_only_each_alone(tmp_path):
    """A `forbid ... unless` refuses each group alone, yet serves a caller in both: only a combination finds it."""
    admin, privacy = "group:default/admin", "group:default/privacy"
    path = _edit(_config(tmp_path), _serve_upstream(
        {"id": "yaml.admin_everything", "effect": "permit", "resource_kind": "dataset", "groups": [admin]},
        {"id": "yaml.admin_needs_privacy", "effect": "forbid", "resource_kind": "dataset", "groups": [admin],
         "unless_groups": [privacy]},
    ))
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}))
    gateway = next(c for c in report["checks"] if c["kind"] == "gateway")
    assert code == 2 and (gateway["status"], gateway["reason"]) == ("FAIL", "gateway_allowed_underlying")
    assert gateway["detail"] == f"allowed for groups {admin}, {privacy}"


# Admin is granted every table unless also in privacy, and contractors are refused: only admin and privacy together,
# without contractors, reach a base table. None, each group alone and all of them together are refused.
ADMIN, PRIVACY, CONTRACTORS = "group:default/admin", "group:default/privacy", "group:default/contractors"
ADMIN_UNLESS_PRIVACY = (
    {"id": "yaml.admin_everything", "effect": "permit", "resource_kind": "dataset", "groups": [ADMIN]},
    {"id": "yaml.admin_needs_privacy", "effect": "forbid", "resource_kind": "dataset", "groups": [ADMIN],
     "unless_groups": [PRIVACY]},
    {"id": "yaml.no_contractors", "effect": "forbid", "resource_kind": "dataset", "groups": [CONTRACTORS]},
)


def _gateway(report):
    return next(c for c in report["checks"] if c["kind"] == "gateway")


def test_phase3_combines_only_the_groups_deciding_a_tables_access_however_many_the_estate_names(tmp_path):
    """13 named groups, but only 3 decide the base table's access: every combination of those 3 finds admin+privacy."""
    teams = [{"id": f"yaml.team_{i}", "effect": "permit", "resource_kind": "dataset", "resource_id": "serving.v_orders",
              "groups": [f"group:default/team{i:02d}"]} for i in range(9)]  # rules on another table
    path = _edit(_config(tmp_path), _serve_upstream(*ADMIN_UNLESS_PRIVACY, *teams))
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}))
    assert len(report["groups"]) == 13
    gateway = _gateway(report)
    assert code == 2 and (gateway["status"], gateway["reason"]) == ("FAIL", "gateway_allowed_underlying")
    assert gateway["detail"] == f"allowed for groups {ADMIN}, {PRIVACY}"


def test_phase3_never_passes_when_too_many_groups_decide_a_tables_access_to_ask_every_combination(tmp_path):
    """13 groups decide the base table's access: none, each alone and all together are refused, yet admin+privacy is
    served. Without every combination asked the result is INDETERMINATE, never PASS."""
    teams = [{"id": f"yaml.no_team_{i}", "effect": "forbid", "resource_kind": "dataset",
              "groups": [f"group:default/team{i:02d}"]} for i in range(10)]
    path = _edit(_config(tmp_path), _serve_upstream(*ADMIN_UNLESS_PRIVACY, *teams))
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}))
    gateway = _gateway(report)
    assert (code, report["status"]) == (1, "indeterminate")
    assert (gateway["status"], gateway["reason"], gateway["error_class"]) == (
        "INDETERMINATE", "gateway_group_search_incomplete", "policy_denied")
    assert gateway["detail"].startswith("13 groups decide access to it, more than the 12")
    # Outside the allowlist the same table is refused for every caller, whatever the groups: no search is needed.
    (tmp_path / "boundary").mkdir()
    path = _edit(_config(tmp_path / "boundary"), lambda doc: doc["policies"].extend([*ADMIN_UNLESS_PRIVACY, *teams]))
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}))
    assert code == 0 and (_gateway(report)["status"], _gateway(report)["error_class"]) == ("PASS", "outside_dataset")


def test_a_three_part_view_name_resolves_its_project_in_any_case_before_another_tables_alias(tmp_path):
    """A project ID is case-insensitive: `ACME-DWH.serving.v_orders` is the physical view, not the `id` of another."""
    legacy, upper = "acme-dwh.serving.v_orders_legacy", VIEW.replace("acme-dwh", "ACME-DWH")

    def alias_in_another_case(doc):
        doc["tables"].insert(0, {**doc["tables"][0], "id": upper, "table": "v_orders_legacy"})

    path = _edit(_config(tmp_path), alias_in_another_case)
    bq = IsolationWarehouse({VIEW: [HASH1], legacy: [HASH2]})
    code, report = run(path, bq, views=[upper])
    assert code == 0 and _rows(report)[0] == ("view", VIEW, "PASS", "view_readable")
    assert {table for _, _, table in bq.queries} == {VIEW, HASH1}  # the legacy view is never read
    # Dataset and table names are case-sensitive: another spelling is no declared view.
    code, report = run(path, bq, views=["acme-dwh.serving.V_ORDERS"])
    assert code == 1 and _rows(report) == [("view", "acme-dwh.serving.V_ORDERS", "INDETERMINATE", "view_not_declared")]


def test_phase3_passes_a_policy_refusal_only_when_every_group_is_refused(tmp_path):
    path = _edit(_config(tmp_path), _serve_upstream())  # allowlisted, but no rule permits any group the base table
    code, report = run(path, IsolationWarehouse({VIEW: [HASH1]}))
    gateway = next(c for c in report["checks"] if c["kind"] == "gateway")
    assert code == 0 and (gateway["status"], gateway["error_class"]) == ("PASS", "policy_denied")


@pytest.mark.parametrize("value", ["", ",", " , "])
def test_cli_rejects_a_groups_value_without_a_group(tmp_path, monkeypatch, capsys, value):
    def no_client(project=None, location=None):
        raise AssertionError("an invalid invocation builds no BigQuery client")

    monkeypatch.setattr(cli.bigquery, "Client", no_client)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(_config(tmp_path)), "--groups", value])
    assert exit_info.value.code == 2
    assert "--groups needs at least one group name" in capsys.readouterr().err


def test_cli_groups_are_checked_besides_every_group_the_estate_names(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.bigquery, "Client", lambda project=None, location=None: IsolationWarehouse({VIEW: [HASH1]}))
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(_config(tmp_path)), "--groups", "group:default/contractors",
                  "--json"])
    assert exit_info.value.code == 0
    assert json.loads(capsys.readouterr().out)["groups"] == [*ANALYTICS, "group:default/contractors"]


def test_a_standalone_view_declared_in_any_letter_case_is_selected_and_probed(tmp_path):
    path = _edit(_config(tmp_path), lambda doc: doc["tables"][0].update(physical_type="VIEW"))
    assert load_gateway_config(path).tables[0].physical_type == "view"
    bq = IsolationWarehouse({VIEW: [HASH1]})
    code, report = run(path, bq)
    assert code == 0 and _rows(report)[0] == ("view", VIEW, "PASS", "view_readable")
    assert bq.queries[0][2] == VIEW


@pytest.mark.parametrize("value", ["materialized_view", "", 7])
def test_an_unknown_standalone_physical_type_fails_the_load(tmp_path, value):
    path = _edit(_config(tmp_path), lambda doc: doc["tables"][0].update(physical_type=value))
    with pytest.raises(ValueError, match=r"tables\[1\]\.physical_type"):
        load_gateway_config(path)


@pytest.mark.parametrize("failing", [VIEW, HASH1])
def test_a_transport_failure_is_indeterminate_never_a_traceback(tmp_path, monkeypatch, capsys, failing):
    error = requests.ConnectionError(f"Connection aborted: RemoteDisconnected {MARKER}")
    monkeypatch.setattr(cli.bigquery, "Client", lambda project=None, location=None: IsolationWarehouse(
        {VIEW: [HASH1]}, errors={failing: error}))
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(_config(tmp_path)), "--json"])
    assert exit_info.value.code == 1
    captured = capsys.readouterr()
    (check,) = [c for c in json.loads(captured.out)["checks"] if c["table"] == failing and c["kind"] != "gateway"]
    assert (check["status"], check["reason"]) == ("INDETERMINATE", "probe_error")
    assert check["detail"] == "dry run: ConnectionError (unknown); job: ConnectionError (unknown)"
    assert MARKER not in captured.out + captured.err and "Traceback" not in captured.err


# v0.4: upstream metadata. Isolation holds without `roles/bigquery.metadataViewer` on an authorized view's upstream
# dataset, but run_query and run_metric then cannot report `data_as_of_utc` for that view: a warning, never a check.

UPSTREAM = "acme-dwh.sqlmesh__serving"
RAW = "acme-dwh.raw_events"


def _table_warning(table: str, name: str = UPSTREAM) -> str:
    """tables.get on a base table behind a view was refused: that table's freshness is known to be missing."""
    return (
        f"Cannot read metadata on upstream table {table} (403); run_query and run_metric will omit data_as_of_utc for "
        f"authorized views. Grant roles/bigquery.metadataViewer on {name} (no row-read permission) to enable "
        "freshness timestamps."
    )


def _dataset_warning(name: str) -> str:
    """datasets.get, the fallback with no base table found, was refused: table freshness is unverified, not missing."""
    return (
        f"Dataset metadata on upstream {name} was denied (403). No base table behind a view was found there in this "
        "run, so table freshness (data_as_of_utc) could not be verified. Grant roles/bigquery.metadataViewer on "
        f"{name} (no row-read permission) if run_query and run_metric should report freshness timestamps for views "
        "over it."
    )


def _with_warnings(path: Path, bq, **kwargs):
    """`run` plus the upstream metadata check, as `refdesk verify-isolation` runs them."""
    config = load_gateway_config(path)
    module = vi()
    checks = module.verify_isolation(bq, config, **kwargs)
    warnings = module.upstream_metadata_warnings(bq, config, checks)
    return (*module.summarize(checks, module.phase3_groups(config, ()), warnings), warnings)


def test_readable_upstream_metadata_adds_no_warning_and_reads_each_base_table_once(tmp_path):
    path = _config(tmp_path, partition_type="DATE")
    bq = IsolationWarehouse({VIEW: [HASH1], SESSIONS: [HASH1, SESSIONS_BASE]})
    code, report, warnings = _with_warnings(path, bq)
    assert (code, report["status"], report["warnings"], warnings) == (0, "pass", [], [])
    # tables.get on each base table found behind a view, once however many views read it, bounded like
    # verify-tags' metadata reads; no query, so nothing is billed.
    assert [(call, name) for call, name, _, _ in bq.metadata_reads] == [("get_table", HASH1), ("get_table", SESSIONS_BASE)]
    assert all(retry is verify_tags._METADATA_RETRY and timeout == verify_tags.METADATA_TIMEOUT_S
               for _, _, retry, timeout in bq.metadata_reads)
    assert len(bq.queries) == 8  # the isolation probes only: dry run and job for 2 views and 2 base tables
    assert "Warning" not in vi().render_text(report)


def test_a_refused_upstream_table_is_a_warning_and_isolation_still_passes(tmp_path):
    bq = IsolationWarehouse({VIEW: [HASH1]}, metadata_denied={HASH1})
    code, report, warnings = _with_warnings(_config(tmp_path), bq)
    assert warnings == [_table_warning(HASH1)]
    assert (code, report["status"], report["counts"]) == (0, "pass", {"PASS": 3, "INDETERMINATE": 0, "FAIL": 0})
    assert report["warnings"] == warnings
    text = vi().render_text(report)
    lines = text.splitlines()
    assert lines[-2] == f"Warning: {_table_warning(HASH1)}"
    assert lines[-1].startswith("verify-isolation: pass (3 PASS, 0 INDETERMINATE, 0 FAIL)")
    assert MARKER not in json.dumps(report) + text  # never BigQuery's own message


def test_a_dataset_no_view_was_found_reading_is_checked_with_datasets_get(tmp_path):
    path = _edit(_config(tmp_path), lambda doc: doc["bigquery"]["authorized_view_upstream_datasets"].append(RAW))
    bq = IsolationWarehouse({VIEW: [HASH1]}, metadata_denied={RAW})
    code, report, warnings = _with_warnings(path, bq)
    assert [(call, name) for call, name, _, _ in bq.metadata_reads] == [("get_table", HASH1), ("get_dataset", RAW)]
    assert (code, warnings) == (0, [_dataset_warning(RAW)])
    # A view whose base tables this run could not find leaves its upstream dataset to datasets.get as well.
    bq = IsolationWarehouse({VIEW: [HASH1]}, denied_views={VIEW}, metadata_denied={UPSTREAM})
    code, report, warnings = _with_warnings(path, bq)
    assert code == 2 and _rows(report) == [("view", VIEW, "FAIL", "view_unreadable")]
    assert [(call, name) for call, name, _, _ in bq.metadata_reads] == [("get_dataset", UPSTREAM), ("get_dataset", RAW)]
    assert warnings == [_dataset_warning(UPSTREAM)]
    assert MARKER not in json.dumps(report) + vi().render_text(report)


def test_one_refused_table_warns_once_for_its_dataset(tmp_path):
    bq = IsolationWarehouse({VIEW: [HASH1, HASH2]}, metadata_denied={HASH1, HASH2})
    code, _, warnings = _with_warnings(_config(tmp_path), bq)
    assert (code, warnings) == (0, [_table_warning(HASH1)])
    assert [name for _, name, _, _ in bq.metadata_reads] == [HASH1]  # the dataset's answer is known at the first denial


@pytest.mark.parametrize(("error", "detail"), [
    (gexc.NotFound(f"Not found: Dataset {MARKER}", errors=[{"reason": "notFound"}]), "NotFound (notFound)"),
    # A quota refusal is a 403 too, but not a missing grant.
    (gexc.Forbidden(f"Exceeded rate limits {MARKER}", errors=[{"reason": "rateLimitExceeded"}]),
     "Forbidden (rateLimitExceeded)"),
    (requests.ConnectionError(f"Connection aborted {MARKER}"), "ConnectionError (unknown)"),
])
def test_a_metadata_error_that_is_not_a_denial_warns_without_the_provider_message(tmp_path, error, detail):
    code, report, warnings = _with_warnings(_config(tmp_path), IsolationWarehouse({VIEW: [HASH1]},
                                                                                 metadata_errors={HASH1: error}))
    assert code == 0 and warnings == [
        f"Could not check metadata access on upstream {UPSTREAM} ({detail}); if it is not readable, run_query and "
        "run_metric omit data_as_of_utc for authorized views."
    ]
    assert MARKER not in json.dumps(report) + vi().render_text(report)


def test_a_refused_table_and_a_refused_dataset_fallback_say_different_things(tmp_path):
    path = _edit(_config(tmp_path), lambda doc: doc["bigquery"]["authorized_view_upstream_datasets"].append(RAW))
    bq = IsolationWarehouse({VIEW: [HASH1]}, metadata_denied={HASH1, RAW})
    code, report, warnings = _with_warnings(path, bq)
    assert [(call, name) for call, name, _, _ in bq.metadata_reads] == [("get_table", HASH1), ("get_dataset", RAW)]
    assert (code, warnings) == (0, [_table_warning(HASH1), _dataset_warning(RAW)])
    # tables.get named the table run_query reads for data_as_of_utc; datasets.get read the dataset's metadata only, so
    # its warning never claims the timestamp will be missing.
    assert "will omit" not in warnings[1]


def test_an_unexpected_client_error_is_a_redacted_warning_and_the_report_survives(tmp_path, monkeypatch, capsys):
    error = KeyError(f"lastModifiedTime {MARKER}")  # a malformed API response: no client library documents it

    def warehouse():
        return IsolationWarehouse({VIEW: [HASH1]}, metadata_errors={HASH1: error})

    unchecked = (
        f"Could not check metadata access on upstream {UPSTREAM} (KeyError (unknown)); if it is not readable, run_query "
        "and run_metric omit data_as_of_utc for authorized views."
    )
    code, report, warnings = _with_warnings(_config(tmp_path), warehouse())
    assert (code, report["status"], warnings) == (0, "pass", [unchecked])
    monkeypatch.setattr(cli.bigquery, "Client", lambda project=None, location=None: warehouse())
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(_config(tmp_path)), "--json"])
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert (exit_info.value.code, report["status"], report["warnings"]) == (0, "pass", [unchecked])
    assert report["counts"] == {"PASS": 3, "INDETERMINATE": 0, "FAIL": 0}  # every isolation check still reported
    assert MARKER not in captured.out + captured.err and "Traceback" not in captured.err


def test_a_forbid_table_in_an_upstream_dataset_is_never_read_as_a_base_table(tmp_path):
    """A `--forbid-table` is a table that must stay refused, not one a view was found reading: fully qualified or not,
    the metadata check never takes it for a discovered base table, so its dataset still falls back to datasets.get."""
    path = _edit(_config(tmp_path), lambda doc: doc["bigquery"]["authorized_view_upstream_datasets"].append(RAW))
    forbid = (f"{UPSTREAM}.orders_raw", "sqlmesh__serving.orders_raw", f"{RAW}.events", "raw_events.events")
    bq = IsolationWarehouse({VIEW: [HASH1]}, metadata_denied=set(forbid))  # read as a table, any of them would warn
    code, report, warnings = _with_warnings(path, bq, forbid_tables=forbid)
    probed = {(c["kind"], c["table"], c["status"]) for c in report["checks"] if c["kind"] == "direct" and not c["view"]}
    assert probed == {
        ("direct", f"{UPSTREAM}.orders_raw", "PASS"), ("direct", f"{RAW}.events", "PASS"),
        ("direct", "sqlmesh__serving.orders_raw", "INDETERMINATE"), ("direct", "raw_events.events", "INDETERMINATE"),
    }
    assert [(call, name) for call, name, _, _ in bq.metadata_reads] == [("get_table", HASH1), ("get_dataset", RAW)]
    assert (code, warnings) == (1, [])  # 1 for the unqualified names only


def test_no_upstream_dataset_means_no_metadata_read(tmp_path, monkeypatch, capsys):
    path = _edit(_config(tmp_path), lambda doc: doc["bigquery"].pop("authorized_view_upstream_datasets"))
    bq = IsolationWarehouse({VIEW: [HASH1]}, metadata_denied={HASH1, UPSTREAM})
    code, report, warnings = _with_warnings(path, bq)
    assert (code, warnings, report["warnings"], bq.metadata_reads) == (0, [], [], [])
    monkeypatch.setattr(cli.bigquery, "Client", lambda project=None, location=None: bq)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(path), "--json"])
    assert exit_info.value.code == 0 and bq.metadata_reads == []
    captured = capsys.readouterr()
    assert json.loads(captured.out)["warnings"] == [] and captured.err == ""


@pytest.mark.parametrize("as_json", [True, False])
def test_the_cli_reports_the_warning_and_keeps_exit_code_0(tmp_path, monkeypatch, capsys, as_json):
    monkeypatch.setattr(cli.bigquery, "Client", lambda project=None, location=None: IsolationWarehouse(
        {VIEW: [HASH1]}, metadata_denied={HASH1}))
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["verify-isolation", "--config", str(_config(tmp_path)), *(["--json"] if as_json else [])])
    assert exit_info.value.code == 0
    captured = capsys.readouterr()
    line = f"Warning: {_table_warning(HASH1)}"
    if as_json:
        report = json.loads(captured.out)
        assert report["status"] == "pass" and report["warnings"] == [_table_warning(HASH1)]
        assert captured.err.splitlines() == [line]  # like `refdesk inspect`, also on stderr
    else:
        assert line in captured.out.splitlines() and captured.err == ""
    assert MARKER not in captured.out + captured.err and "Traceback" not in captured.err
