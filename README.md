# Refdesk

[refdesk.dev](https://refdesk.dev) · [Documentation](https://refdesk.dev/docs/) · [JSON Schemas](https://refdesk.dev/docs/schemas/) · MIT License · BigQuery + Cloud Run + Terraform

Refdesk is a self-hosted, read-only MCP gateway for BigQuery. People and AI agents query approved tables under column policies, cost caps and shared metric definitions. Failed queries and user feedback land in BigQuery inside your own GCP project, where Refdesk turns repeated demand into tickets, spec issues and checked changes.

```text
Agent (Claude / Cursor / MCP)
   │  POST /mcp (Bearer key or OAuth 2.1 JWT)
   ▼
Refdesk (Cloud Run, zero BigQuery write IAM) ──read-only──▶ BigQuery (approved datasets)
   │
   └──stdout JSON──▶ Cloud Logging ──sinks──▶ BigQuery (mcp_telemetry, mcp_feedback)
                                                 │
                                                 ▼
                                    refdesk triage / synth-ticket / triage-mcp
                                                 │
                                                 ▼
             v_demand_clusters → refdesk spec → issue → Draft PR → shipped.yaml → What's New + Slack
```

### Blocked before BigQuery runs

```json
$ refdesk check-query --config examples/acme-commerce/gateway.yaml --groups group:default/analytics \
    --sql "SELECT event_date, customer_email FROM staging.customer_events WHERE event_date = DATE '2026-12-01'"
{
  "status": "rejected",
  "error_class": "policy_denied",
  "policy_rule": "global.personal_data_restricted",
  "denied_resource": "dataset:staging/customer_events.customer_email",
  "reason": "Column `customer_events.customer_email` (personalData=direct) is restricted by policy `global.personal_data_restricted` for groups ['group:default/analytics']."
}
```

### Synthesized from live warehouse metadata (excerpt)

```markdown
$ refdesk synth-ticket --config gateway.yaml --latest --live-bq
# [P1] Expose `discount_code` from `staging.customer_events` into `curated_mart.orders_daily`
- **Root Cause:** `unexposed_existing_column`
- **Unique actors affected:** 4
- **Failed queries:** 5
- **Error classes:** `uncontracted_column`
| **staging** | `acme-analytics.staging.customer_events` | `discount_code` | `STRING` | `none` |
### `contracts/commerce/orders_daily.odcs.yaml` — Document `discount_code` in ODCS contract schema
```

## Capabilities

| Capability | What Refdesk does |
|---|---|
| **Table & column policies** | Checks Cedar or YAML group rules, contract column allowlists and `personalData` restrictions before BigQuery runs. |
| **Hard cost caps** | Dry-run bytes, `maximum_bytes_billed`, row and size caps, partition filters, optional `max_partition_span_days`, daily Cloud Quotas. |
| **Shared metrics** | Serves [Stringline](https://github.com/datatovalue/stringline) (ODCS, Apache Ossie, OKF) or standalone YAML as MCP tools, resources and an `export-skill --zip` Claude skill. |
| **Team or per-user auth** | Group-bound Bearer keys for shared connectors; OAuth 2.1 / OIDC JWTs with salted, hashed actor IDs. |
| **User-confirmed feedback** | `report_feedback` (`readOnlyHint=False`) shows an approval card, blocks PII and row dumps, and logs a CloudEvent to BigQuery. |
| **Triage** | `refdesk triage` lists feedback. `synth-ticket` (`--latest`, `--feedback-id`, `--live-bq`) and the maintainer MCP's `synthesize_ticket` draft feedback tickets. `draft_cluster_spec` drafts demand specs, with opt-in `preview_spec_issue` and `create_spec_issue` for GitHub. |
| **Demand to change** | `refdesk demand` ranks 28-day clusters, `spec` files `spec.v1` issues, `spec-check` checks the change, `shipped-add` records it, and `list_tables` (What's New) and `notify-shipped` announce it. |

## Install

Refdesk 0.1.0 is on PyPI. Install the CLI with [uv](https://docs.astral.sh/uv/) (or `pip install refdesk==0.1.0`):

```bash
uv tool install refdesk==0.1.0
refdesk --version
# or run it once without installing
uvx refdesk@0.1.0 --help
```

For a strict production lock, install from a fully hashed requirements file (`refdesk==0.1.0 --hash=sha256:<digest>` and every dependency, for example from `uv pip compile --generate-hashes`) with `pip install --require-hashes -r requirements.txt`. To install from source, use the Git tag: `uv tool install --from git+https://github.com/datatovalue/refdesk@v0.1.0 refdesk`.

## Quickstart

Clone the tag to run the bundled examples and tests:

```bash
git clone --branch v0.1.0 https://github.com/datatovalue/refdesk && cd refdesk
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -q

# Inspect the catalog and export an uploadable Claude skill zip
.venv/bin/refdesk inspect --config examples/standalone/gateway.yaml
.venv/bin/refdesk export-skill --config examples/standalone/gateway.yaml --zip refdesk-skill.zip

# Check SQL against the lexer, AST and column policies locally (add --dry-run for live BigQuery)
.venv/bin/refdesk check-query --config examples/standalone/gateway.yaml \
  --sql "SELECT order_date, SUM(orders) FROM curated.orders_daily WHERE order_date >= DATE '2026-12-01' GROUP BY 1"

# Start the gateway locally...
REFDESK_KEYS='{"local": "local-example-key"}' .venv/bin/refdesk serve --config examples/standalone/gateway.yaml
# ...then, in a second terminal, run the end-to-end MCP smoke test
REFDESK_URL='http://127.0.0.1:8765/mcp' REFDESK_KEY='local-example-key' scripts/smoke_test.py
```

### Demand loop

```bash
refdesk demand --config gateway.yaml --limit 20
refdesk spec --config gateway.yaml --cluster-key dc_434e31678e645ee0 --live-bq --create-issue --dry-run
refdesk spec-check --config gateway.yaml --spec spec.json --stage pre --live-bq
refdesk shipped-add --config gateway.yaml --spec spec.json --issue 42
refdesk spec-check --config gateway.yaml --spec spec.json --stage post --base <base-sha>
refdesk notify-shipped --config gateway.yaml --base HEAD~1 --head HEAD --dry-run
```

Only `tier_a_safe` specs may be implemented automatically, and only after a maintainer adds `refdesk:factory-ready`. See [Demand & Factory](https://refdesk.dev/docs/demand-and-factory/).

## Security Model

- **Zero BigQuery write IAM:** the Cloud Run service account holds `roles/bigquery.jobUser` on the billing project and `roles/bigquery.dataViewer` on approved datasets. Query and feedback logs reach BigQuery through Cloud Logging sinks.
- **Fail-closed SQL guard:** every query passes a GoogleSQL lexer, scope-aware `sqlglot` column resolution, Cedar or YAML policies and a BigQuery dry-run before it runs.
- **Data stays in your project:** query logs and feedback stay in your BigQuery datasets; optional alert emails carry only `kind`, `urgency` and the project ID.
- **Bounded responses:** every tool result is at most 64 KiB on the wire; `run_query` also stops at `max_rows` (default `1000`), and long listings page with a signed `next_cursor`.
- **Checked changes:** `spec-check --stage post` compares the estate at two commits from git trees. Only the spec's files, `shipped.yaml` and an empty lock file may change, and every group keeps the same access apart from the one change. The factory recipe keeps GitHub write credentials away from AI agents.

## Layout

Setup, authentication, deployment and schema guides: **[refdesk.dev/docs](https://refdesk.dev/docs/)**.

- `src/refdesk/` — MCP gateway, Stringline loader, policy engine, SQL guard, triage and demand CLI, `triage-mcp`
- `schemas/` — JSON Schema 2020-12 contracts (`telemetry.v1`, `feedback.v1`, `ticket.v1`, `spec.v1`, `shipped.v1`)
- `terraform/` — Cloud Run, least-privilege IAM, Cloud Quotas, Billing Budgets, log sinks and BigQuery views
- `examples/`
  - `standalone/` — YAML config without Stringline
  - `acme-commerce/` — Stringline estate with `demand:`, `whats_new:` and `shipped.yaml`
  - `cloudflare-oauth-worker/` — OAuth 2.1 front door
  - `archon-factory/` — Archon v0.19+ workflow from a `refdesk:factory-ready` issue to a Draft PR
  - `triage-dashboard/` — Claude artifact bound to five read-only tools from `triage-mcp`
  - `notify-shipped/` — GitHub Action that announces `shipped.yaml` entries

MIT — see [LICENSE](LICENSE).
