# Changelog

## 0.1.0

The first public release.

- **Read-only MCP gateway.** `refdesk serve` exposes approved BigQuery
  tables over MCP Streamable HTTP with seven tools (`list_tables`,
  `describe_table`, `list_metrics`, `get_metric`, `get_concept`, `run_query`,
  `report_feedback`), byte-bounded results and signed cursors.
- **SQL guard.** Every query passes a GoogleSQL lexer, scope-aware column
  resolution, partition-filter and cost caps and a BigQuery dry-run before
  it runs. DDL, DML, scripts and metadata tables are refused.
- **Policies.** Cedar or YAML group rules for tables and columns, contract
  column allowlists and `personalData` restrictions.
- **Semantic layer.** Loads a Stringline v0.1 estate (ODCS contracts,
  Apache Ossie metrics, OKF context) or standalone YAML, and exports a Claude
  skill.
- **Authentication.** Group-bound Bearer keys, or OAuth 2.1 / OIDC JWTs with
  salted, hashed actor IDs; the Cloudflare Worker example is an OAuth 2.1
  front door.
- **Telemetry, feedback and demand.** Query telemetry and user-confirmed
  feedback reach BigQuery through Cloud Logging sinks with zero write IAM.
  `refdesk triage`, `synth-ticket`, `triage-mcp`, `demand`, `spec`,
  `spec-check`, `shipped-add` and `notify-shipped` turn repeated demand into
  tickets, spec issues and checked changes.
- **Terraform stack.** Cloud Run, least-privilege IAM, Secret Manager, daily
  Cloud Quotas, a Billing Budget, log sinks, views and alerts.
- **JSON Schemas.** `telemetry.v1`, `feedback.v1`, `ticket.v1`, `spec.v1`
  and `shipped.v1`, published under `https://refdesk.dev/schemas/`
  (reference at `https://refdesk.dev/docs/schemas/`).

Install it from PyPI:

```sh
uv tool install refdesk==0.1.0
# or
pip install refdesk==0.1.0
```
