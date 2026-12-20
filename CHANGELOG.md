# Changelog

## 0.2.0

Skills over MCP, OAuth Client ID Metadata Documents, connection diagnostics, and untrusted-text hardening.

- **Skills over MCP (SEP-2640).** Upgraded to `mcp[skills]>=2.4.0,<2.5`. The gateway now serves a deterministic, LRU-cached, group- and toolset-scoped warehouse skill (`skill://<slug>/SKILL.md` with `references/{metrics,tables,concepts}.md`) over MCP `2026-07-28`, with startup size/name checks, zero-grant discovery handling, unambiguous lookup keys, and fault-isolated `resources/list`.
- **Scoped skill export hardening.** `refdesk export-skill` now filters hidden tables/datasets/metrics/concepts, restricted columns, and disabled tools from table instructions/descriptions, metric display names/synonyms (including frontmatter), and concept text.
- **Connection diagnostics (`gateway_context`).** Added a read-only diagnostic tool (`title="Connection diagnostics"`) reporting server name, sanitized client, sign-in mode, access groups, visible toolsets, BigQuery location, dry-run and billed byte caps, row cap, partition span limit, and feedback status without leaking emails, actor IDs, or config digests.
- **Untrusted text sanitization.** Strips 7-bit/8-bit ANSI CSI and OSC escape sequences, C0/C1 controls, bidi overrides, and Unicode Tag characters from untrusted BigQuery metadata and triage text (preserving raw `run_query` cells and lookup keys), and annotates `RunQueryOutput.rows` as untrusted data.
- **Cloudflare OAuth Worker CIMD.** `examples/cloudflare-oauth-worker/` now supports OAuth Client ID Metadata Documents (`client_id_metadata_document_supported: true`) behind `global_fetch_strictly_public` with `fallback=false`, displays `clientDomain` on the consent page, handles rotated redirect URIs and `CimdFetchError` cleanly, and keeps `/register` (DCR) active as a fallback.
- **Client connection guide & `llms.txt`.** Added `/docs/connect/` (Claude.ai, Claude Team/Enterprise, Claude Code, Codex, Cursor, ChatGPT setup + Client Support matrix) and static `/llms.txt` on `refdesk.dev`.

Install it from PyPI:

```sh
uv tool install refdesk==0.2.0
# or
pip install refdesk==0.2.0
```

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
