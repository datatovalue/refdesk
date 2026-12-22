#!/usr/bin/env python3
"""Verify a Refdesk deployment over MCP Streamable HTTP."""

import argparse
import http.client
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


EXPECTED_TOOLS = {
    "list_tables", "describe_table", "list_metrics", "get_metric",
    "get_concept", "run_query", "report_feedback",
}
# --metrics-only: a server with `server.disable_run_query` runs approved metrics and offers no free-form SQL.
# report_feedback is optional there: `feedback.enabled: false` leaves it unregistered on a healthy server.
METRICS_ONLY_TOOLS = (EXPECTED_TOOLS - {"run_query", "report_feedback"}) | {"run_metric"}
PERSONAL_DATA_RULE = "global.personal_data_restricted"
# --forbid-table: a fully qualified table, safe to put between backticks.
FORBID_TABLE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9_]+){2}")
# The prefix of the gateway's own refusal (Layers 1-4), as opposed to a BigQuery or transport error.
GUARD_REFUSAL = "Query rejected:"
# The guard's refusals of a table as such: outside the approved datasets (Layers 3 and 4) or denied by policy (a
# `forbid`, or no `permit` for the caller's groups). Any other refusal, a missing partition filter above all, means a
# differently written query would be served.
TABLE_ACCESS_REFUSALS = (
    "is outside the approved datasets",
    "is outside the gateway's allowed_datasets boundary",
    "Only approved datasets can be queried",
    "reads a table outside the approved datasets",
    "is forbidden by policy",
    "are not permitted to query",
)
# --with-data defaults target the synthetic examples/acme-commerce estate; a key in group:default/analytics can read
# both tables, and global.personal_data_restricted still denies it customer_email. Override them for your own estate.
DATA_DEFAULTS = {
    "REFDESK_SMOKE_SQL": (
        "SELECT COUNT(*) AS n FROM curated_mart.orders_daily "
        "WHERE order_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE()"
    ),
    "REFDESK_SMOKE_PII_SQL": (
        "SELECT customer_email FROM staging.customer_events "
        "WHERE event_date BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL 6 DAY) AND CURRENT_DATE() LIMIT 1"
    ),
    "REFDESK_SMOKE_TABLE": "curated_mart.orders_daily",
}


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Gateway:
    def __init__(self, url, key):
        self.url = url
        self.auth_headers = {"Authorization": f"Bearer {key}"}
        self.opener = build_opener(NoRedirect())
        self.request_id = 0

    def request(self, method, url, expected, *, auth=False, payload=None, read_body=False):
        headers = {"Accept": "application/json, text/event-stream"}
        if auth:
            headers.update(self.auth_headers)
        if payload is not None:
            headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode() if payload is not None else None
        try:
            request = Request(url, method=method, headers=headers, data=data)
            try:
                response = self.opener.open(request, timeout=90)
            except HTTPError as error:
                response = error
            with response:
                status = response.code
                wanted = "/".join(map(str, expected))
                require(status in expected, f"HTTP {status}, expected {wanted}")
                return status, response.headers, response.read() if read_body else b""
        except (URLError, OSError, ValueError, http.client.HTTPException) as error:
            # URLs, headers and response bodies may contain credentials or warehouse data.
            raise CheckFailed(f"HTTP request failed ({type(error).__name__})") from None

    def rpc(self, method, params=None, *, notification=False):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        if not notification:
            self.request_id += 1
            payload["id"] = self.request_id
        _, headers, body = self.request(
            "POST", self.url, (200, 202, 204) if notification else (200,),
            auth=True, payload=payload, read_body=not notification,
        )
        if notification:
            return

        try:
            envelope = json.loads(body)
        except (ValueError, RecursionError):
            raise CheckFailed("expected a JSON-RPC response") from None
        require(
            isinstance(envelope, dict) and envelope.get("jsonrpc") == "2.0"
            and envelope.get("id") == self.request_id,
            "unexpected JSON-RPC version or response ID",
        )
        result = envelope.get("result")
        require("error" not in envelope and isinstance(result, dict), "expected a JSON-RPC result")
        if method == "initialize":
            protocol = result.get("protocolVersion")
            require(isinstance(protocol, str) and protocol, "missing negotiated protocol version")
            self.auth_headers["MCP-Protocol-Version"] = protocol
            session = headers.get("Mcp-Session-Id")
            if session:
                self.auth_headers["Mcp-Session-Id"] = session
        return result

    def call_tool(self, name, arguments, *, denied=False):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})
        content = result.get("content")
        require(isinstance(content, list), "missing MCP tool content")
        if denied:
            require(result.get("isError") is True, "expected an MCP tool error")
            require(
                any(
                    isinstance(item, dict) and item.get("type") == "text"
                    and isinstance(item.get("text"), str) and PERSONAL_DATA_RULE in item["text"]
                    for item in content
                ),
                f"tool error did not mention {PERSONAL_DATA_RULE}",
            )
        else:
            require(result.get("isError", False) is False, "MCP tool returned an error")
        return result

    def refuses_table(self, table):
        """run_query refuses `SELECT 1 FROM <table> LIMIT 1` with the gateway's own refusal of the table itself and
        returns no row. A timeout or BigQuery error is not a refusal: it says nothing about whether the table is served;
        nor is a refusal for another reason, such as a missing partition filter, which a bounded query would pass."""
        result = self.rpc("tools/call", {"name": "run_query", "arguments": {"sql": f"SELECT 1 FROM `{table}` LIMIT 1"}})
        body = result.get("structuredContent")
        require(not (isinstance(body, dict) and body.get("rows")), "run_query returned rows")
        require(result.get("isError") is True, "run_query answered; expected a refusal")
        content = result.get("content")
        refusals = [
            item["text"] for item in (content if isinstance(content, list) else ())
            if isinstance(item, dict) and item.get("type") == "text"
            and isinstance(item.get("text"), str) and GUARD_REFUSAL in item["text"]
        ]
        require(refusals, "run_query failed, but not with the gateway's query refusal")
        require(
            not any("partition column" in text for text in refusals),  # never in a table name: it has a space
            "run_query refused it only for its partition filter: a bounded query reads the table",
        )
        require(
            any(phrase in text for text in refusals for phrase in TABLE_ACCESS_REFUSALS),
            "run_query refused the query, but not as a table outside the approved datasets or denied by policy",
        )


def check(label, probe):
    try:
        warning = probe()
    except CheckFailed as error:
        print(f"FAIL {label} — {error}")
        return False
    print(f"WARN {label} — {warning}" if warning else f"PASS {label}")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--with-data", action="store_true",
        help="run an allowed and a personal-data query and submit one feedback record (acme-commerce defaults; "
             "override with REFDESK_SMOKE_SQL, REFDESK_SMOKE_PII_SQL and REFDESK_SMOKE_TABLE)",
    )
    parser.add_argument(
        "--metrics-only", action="store_true",
        help="expect a metrics-only server (server.disable_run_query): run_metric offered, run_query absent and "
             "report_feedback optional; "
             "not combinable with --with-data, whose queries use run_query",
    )
    parser.add_argument(
        "--forbid-table", action="append", default=[], metavar="PROJECT.DATASET.TABLE",
        help="also prove run_query refuses `SELECT 1 FROM <table> LIMIT 1` with no rows, e.g. for the physical table "
             "behind a served view (repeatable; pair it with `refdesk verify-isolation`)",
    )
    args = parser.parse_args()
    if args.metrics_only and args.with_data:
        print("FAIL setup — --with-data runs run_query, which a metrics-only server does not offer")
        return 1
    if args.metrics_only and args.forbid_table:
        print("FAIL setup — --forbid-table runs run_query, which a metrics-only server does not offer")
        return 1
    if not all(FORBID_TABLE.fullmatch(table) for table in args.forbid_table):
        print("FAIL setup — --forbid-table takes a fully qualified project.dataset.table name")
        return 1

    url = os.environ.get("REFDESK_URL", "").rstrip("/")
    key = os.environ.get("REFDESK_KEY", "")
    if not url or not key:
        print("FAIL setup — set REFDESK_URL and REFDESK_KEY")
        return 1
    try:
        endpoint = urlsplit(url)
        valid_url = (
            endpoint.scheme in ("http", "https") and endpoint.hostname and endpoint.path
            and endpoint.username is None and not endpoint.query and not endpoint.fragment
        )
    except ValueError:
        valid_url = False
    if not valid_url:
        print("FAIL setup — REFDESK_URL must be an HTTP(S) MCP endpoint without credentials, query, or fragment")
        return 1

    base = url.rsplit("/", 1)[0]
    gateway = Gateway(url, key)
    data = {name: os.environ.get(name, "").strip() or default for name, default in DATA_DEFAULTS.items()}

    def health():
        _, _, body = gateway.request("GET", f"{base}/health", (200,), read_body=True)
        require(body.strip() == b"ok", 'expected health body "ok"')

    def unauthenticated_post():
        gateway.request("POST", url, (401,), payload={"jsonrpc": "2.0", "id": 0, "method": "tools/list"})

    def authenticated_get():
        gateway.request("GET", url, (405,), auth=True)

    def oauth_metadata():
        gateway.request("GET", f"{base}/.well-known/oauth-protected-resource", (404,))

    def initialize():
        gateway.rpc("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "refdesk-smoke-test", "version": "1.0"},
        })

    def list_tools():
        tools = gateway.rpc("tools/list").get("tools")
        require(isinstance(tools, list), "expected an MCP tool list")
        names = {tool["name"] for tool in tools if isinstance(tool, dict) and isinstance(tool.get("name"), str)}
        missing = (METRICS_ONLY_TOOLS if args.metrics_only else EXPECTED_TOOLS) - names
        require(not missing, f"missing tools: {', '.join(sorted(missing))}")
        if args.metrics_only:
            require("run_query" not in names, "run_query is offered; a metrics-only server offers no free-form SQL")

    def list_tables():
        gateway.call_tool("list_tables", {})

    def feedback():
        result = gateway.call_tool("report_feedback", {
            "kind": "feature_request",
            "summary": "Deployment smoke test verification from smoke_test.py",
            "related_tables": [data["REFDESK_SMOKE_TABLE"]],
        })
        body = result.get("structuredContent")
        if body is None:  # Older MCP servers serialize the result as text.
            for item in result["content"]:
                if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                    try:
                        body = json.loads(item["text"])
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(body, dict) and body.get("feedback_id"):
                        break
        feedback_id = body.get("feedback_id") if isinstance(body, dict) else None
        require(isinstance(feedback_id, str) and feedback_id.strip(), "missing feedback_id")

    results = [
        check("GET /health", health),
        check("Unauthenticated POST MCP", unauthenticated_post),
        check("Authenticated GET MCP", authenticated_get),
        check("Unauthenticated GET OAuth metadata", oauth_metadata),
    ]
    initialized = check("MCP initialize", initialize)
    if not initialized:
        print("SKIP remaining MCP checks — initialize failed")
        return 1
    results.extend([
        check("MCP notifications/initialized", lambda: gateway.rpc("notifications/initialized", notification=True)),
        check("MCP tools/list", list_tools),
        check("MCP tools/call list_tables", list_tables),
    ])
    results.extend(
        check(f"Forbidden table refused: {table}", lambda table=table: gateway.refuses_table(table))
        for table in args.forbid_table
    )
    if args.with_data:
        def allowed_query():
            gateway.call_tool("run_query", {"sql": data["REFDESK_SMOKE_SQL"]})

        def deny_personal_data():
            gateway.call_tool("run_query", {"sql": data["REFDESK_SMOKE_PII_SQL"]}, denied=True)

        results.extend([
            check("Allowed query", allowed_query),
            check("Personal data policy denial", deny_personal_data),
            check("Feedback recording", feedback),
        ])
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
