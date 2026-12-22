# Changelog

## Unreleased

- **`run_metric`.** A metric marked `executable: true` with a `date_field` (a contracted `DATE` column of its one source table) runs through the new `run_metric(metric_id, start_date, end_date)` tool in the new `metric_query` toolset: Refdesk compiles the metric's own aggregate for the date range, with no SQL from the agent, and runs it through all four gates, the byte caps, the result cache and singleflight. Executable metrics are checked when the configuration loads (one contracted source table inside `allowed_datasets`, a `DATE` `date_field` that is the partition column where a partition filter is required, a strict aggregate-only grammar, a unique name) and fail the load otherwise. Lookups are exact; a metric the caller may not run, including one whose view Layer 4 refuses, gets the same answer as one that does not exist. A value too large to return is an error, never a null. Metrics stay discovery-only unless marked.
- **Metrics-only servers.** `server.disable_run_query: true` registers no `run_query`: it leaves tool lists, `tools/call`, instructions, skills, prompts and resources. `scripts/smoke_test.py --metrics-only` checks such a server: `run_metric` offered, `run_query` absent, `report_feedback` optional.
- **Per-instance throttle.** Optional `bigquery.limits.actor_requests_per_minute` caps `run_query` and `run_metric` calls per caller in any rolling 60 seconds on each instance (off by default). It is not a distributed or byte budget.
- **Selectors.** `?toolsets=` and `X-MCP-Toolsets` accept `metric_query`; the invalid-selector answer lists it, from the gateway and from the example OAuth Worker.
- **Specs.** An automated `add_canonical_metric` spec that adds an executable metric is refused (`new_metric_executable`).

## 0.2.1

Demand-cluster parity, privacy-first defaults, exact NUMERIC values, OAuth and Host hardening, and honest copy.

- **Bare-column demand.** A report naming a bare column (`missing_entity: discount_code`) with exactly one related table now clusters with that table's column (`column:curated_mart.orders_daily.discount_code`), joining its policy denials, in `v_demand_clusters` and in Refdesk alike. `v_feedback_requesters` projects `related_tables`, so `notify-shipped` keys requesters the same way. `report_feedback` now refuses a blank `related_tables` entry or a stray backtick instead of dropping or rewriting it, so a stored report keys like the one sent; its tool schema now accepts an entry in one pair of backticks or with surrounding whitespace, which is stored unquoted and trimmed.
- **Strict config Booleans.** `feedback.enabled`, `telemetry.*` switches, `tables[].require_partition_filter` and the new `auth.allow_static_keys_with_oauth` accept only YAML `true`/`false`; a quoted `"false"`, `0` or `null` fails the load. A present `feedback`, `telemetry` or `auth` section must be a mapping (`null` fails the load, as in 0.2.0); omitted or `{}` means the defaults. ODCS `requirePartitionFilter` accepts Booleans or `"true"`/`"false"`.
- **SQL-free failure telemetry.** `telemetry.log_refused_sql` is off by default, and parser, provider and internal failure reasons no longer quote SQL unless it is on. Gate 4 refusals no longer name upstream tables the caller cannot see.
- **Exact NUMERIC.** `run_query` returns `NUMERIC` and `BIGNUMERIC` cells as exact fixed-point strings, as BigQuery's REST API does.
- **OAuth only by default.** With `REFDESK_OAUTH_*` set, static keys are ignored unless `auth.allow_static_keys_with_oauth: true`. New optional `REFDESK_OAUTH_REQUIRED_SCOPES` enforces scopes (403 `insufficient_scope`); `REFDESK_OAUTH_SCOPES` stays discovery-only.
- **Host first.** With allowed hosts configured, a request without exactly one allowed `Host` gets `421` before discovery, `405`, challenges or token checks. Without a resource or allowed hosts, OAuth discovery returns `404` and challenges reflect no host. `refdesk serve` trusts forwarded headers from loopback unless `REFDESK_FORWARDED_ALLOW_IPS` is set.
- **Scoped skill export.** `export-skill` without `--groups` warns on stderr when policies exist; docs pass `--groups`.
- **Docs and site.** Alpha status, catalog-defined metric SQL, the supported Cedar subset, host-prompted feedback approval, where data goes, hard per-job versus approximate daily cost limits, what `data_as_of_utc` means, and a homepage `gateway.yaml` that loads and governs as shown.

### Upgrading from 0.2.0

1. **Re-apply the BigQuery views before upgrading the CLI.** The 0.2.1 CLI reads `related_tables` from `v_feedback_requesters`. Clusters for bare-column reports get a new `cluster_key`; records that stored the old `entity:` key keep it, and `notify-shipped` notifies nobody for an entry whose key no longer matches.
2. **Opt in to mixed authentication.** If static keys must keep working on an OAuth deployment, set `auth.allow_static_keys_with_oauth: true` before rolling out.
3. **Parse NUMERIC strings.** Clients that do arithmetic on `NUMERIC` or `BIGNUMERIC` cells must parse the strings.

Refused SQL text is no longer logged by default; set `telemetry.log_refused_sql: true` to keep it.

Install it from PyPI:

```sh
uv tool install refdesk==0.2.1
# or
pip install refdesk==0.2.1
```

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
