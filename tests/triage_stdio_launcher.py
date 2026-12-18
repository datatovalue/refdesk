"""Run `refdesk triage-mcp` over stdio with recording fakes, for tests/test_mcp_contract.py.

`google.cloud.bigquery.Client` becomes a fake that appends one JSON line per call to the file named by
REFDESK_TEST_SPY; every tool function also appends a line when it is dispatched, before any cache or backend. The
test puts a fake `gh` that writes to the same file first on PATH. Arguments after the script name go to
`refdesk triage-mcp`.
"""
import json
import os
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

from google.cloud import bigquery

SPY = os.environ["REFDESK_TEST_SPY"]
NOW = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
# One recurring-query demand cluster: enough for create_spec_issue to build a spec and preview its issue.
CLUSTER_ROW = {
    "cluster_key": "dc_9debc099bbbb0ce2", "demand_type": "query", "target": "0123456789abcdef",
    "sources": ["recurring_query"], "feedback_ids": [], "feedback_count_28d": 0, "denial_count_28d": 0, "runs_28d": 40,
    "distinct_actors_28d": 3, "shared_clients_28d": 0, "urgency_rank": 0, "max_urgency": None, "blocked_count_28d": 0,
    "est_usd_28d": 2.5, "first_seen": NOW, "last_seen": NOW, "kinds": [], "sample_feedback_id": None,
    "sample_summary": None, "sample_job_id": "job_abc", "referenced_tables": [], "demand_score": 72.5,
}


def record(entry: dict) -> None:
    with open(SPY, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


class RecordingClient:
    """Answers demand-cluster reads with CLUSTER_ROW and every other query with no rows."""

    def __init__(self, *args, **kwargs):
        pass  # constructing the client contacts nothing

    def query(self, sql, *, job_config=None, timeout=None):
        record({"backend": "bigquery", "op": "query"})
        rows = [CLUSTER_ROW] if "v_demand_clusters" in sql else []
        return SimpleNamespace(result=lambda **_: iter(rows))

    def __getattr__(self, name):
        def call(*args, **kwargs):
            record({"backend": "bigquery", "op": name})
            raise RuntimeError(f"fake BigQuery client has no {name}")

        return call


def main() -> int:
    bigquery.Client = RecordingClient
    from refdesk import triage_mcp
    from refdesk.cli import main as cli_main

    create = triage_mcp.create_triage_mcp_server

    def create_recording(*args, **kwargs):
        server = create(*args, **kwargs)
        for tool in server._tool_manager.list_tools():
            def dispatched(*a, _name=tool.name, _fn=tool.fn, **kw):
                record({"dispatch": _name})
                return _fn(*a, **kw)

            tool.fn = dispatched
        return server

    triage_mcp.create_triage_mcp_server = create_recording  # cmd_triage_mcp imports it at call time
    return cli_main(["triage-mcp", *sys.argv[1:]])


if __name__ == "__main__":
    sys.exit(main())
