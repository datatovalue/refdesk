# Refdesk

**Read-only MCP server for BigQuery. Self-hosted, MIT.**

[refdesk.dev](https://refdesk.dev) · [Documentation](https://refdesk.dev/docs/) · [JSON Schemas](https://refdesk.dev/docs/schemas/) · BigQuery + Cloud Run + Terraform

Self-serve analytics that tells you what to build next.

Refdesk lets your teams query BigQuery from Claude, Cursor or any MCP client, on your metric SQL and inside the column, personal-data and cost limits you define. Every query passes four gates before it runs, and the gateway's service account holds zero BigQuery write roles. Refused queries and user-confirmed feedback land in BigQuery inside your own GCP project, where Refdesk ranks 28 days of demand, checks it against live column metadata and drafts the spec. A person reviews and merges.

```text
acme-analytics · one day · example data

✓ 142 queries answered          ≈ $0.19   61 metric lookups · 31 GiB billed
✕   3 refused before they ran     $0.00   customer_email (personalData) · 4.2 TiB scan · SELECT *
▸   1 spec drafted for review  4 actors   expose discount_code in orders_daily · spec-check pass
```

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://refdesk.dev/diagrams/before-after-dark.svg">
  <img alt="Without Refdesk versus With Refdesk: five direct-warehouse failures compared with Refdesk's governed read-only path and two-way demand loop" src="https://refdesk.dev/diagrams/before-after-light.svg" width="100%">
</picture>

1. **Control & Safety** — Read-only gateway with Cedar or YAML group and column policies, `personalData` PII blocks, OAuth 2.1 / Bearer auth, and zero BigQuery write IAM.
2. **Shared Definitions & Business Logic** — One source of truth for metrics, concepts, and contracts ([Stringline](https://github.com/datatovalue/stringline) ODCS / Apache Ossie / OKF or standalone YAML, served via Skills over MCP `io.modelcontextprotocol/skills` or `export-skill --zip`) so every chat calculates the same number.
3. **Cost Minimization** — Free BigQuery dry-run byte caps, `maximum_bytes_billed`, `max_partition_span_days` rules, row and 64 KiB response caps, and daily per-user or project Cloud Quotas before a query runs.
4. **Usage Telemetry** — Structured JSON logs routed via Cloud Logging sinks into your own BigQuery project (`mcp_telemetry`), showing who queries what, what fails, and what costs money.
5. **Frictionless Feedback** — One user-confirmed `report_feedback` card (`readOnlyHint=False`) right where someone gets stuck, blocking PII and pasted row dumps with zero external relay.
6. **Prioritized Triage & Unlock Loop** — Inspect the inbox with `refdesk triage`, synthesize tickets via `synth-ticket` (`--latest`, `--feedback-id`, `--live-bq`) or `triage-mcp`, rank 28-day demand (`refdesk demand`), turn top gaps into specs and tree-checked changes (`spec`, `spec-check`), and announce What's New to keep fueling data hunger safely.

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://refdesk.dev/diagrams/query-shield-dark.svg">
  <img alt="Refdesk 4-gate query shield: Gate 1 SQL Lexer, Gate 2 Scope AST, Gate 3 Policies and Partition Span, Gate 4 Free Dry-Run before BigQuery runs" src="https://refdesk.dev/diagrams/query-shield-light.svg" width="100%">
</picture>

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://refdesk.dev/diagrams/demand-flywheel-dark.svg">
  <img alt="Refdesk 5-step demand flywheel: user gets stuck, confirmed feedback card, 28-day demand clusters ranked, Tier A/B spec and tree check, shipped What's New and Slack" src="https://refdesk.dev/diagrams/demand-flywheel-light.svg" width="100%">
</picture>

## Install

Refdesk 0.2.0 is on PyPI. Install the CLI with [uv](https://docs.astral.sh/uv/) (or `pip install refdesk==0.2.0`):

```bash
uv tool install refdesk==0.2.0
refdesk --version
# or run it once without installing
uvx refdesk@0.2.0 --help
```

For a strict production lock, install from a fully hashed requirements file (`refdesk==0.2.0 --hash=sha256:<digest>` and every dependency, for example from `uv pip compile --generate-hashes`) with `pip install --require-hashes -r requirements.txt`. To install from source, use the Git tag: `uv tool install --from git+https://github.com/datatovalue/refdesk@v0.2.0 refdesk`.

## Quickstart

Clone the tag to run the bundled examples and tests:

```bash
git clone --branch v0.2.0 https://github.com/datatovalue/refdesk && cd refdesk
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

Setup, [client connection guides](https://refdesk.dev/docs/connect/) (including one-prompt `gateway_context` verification), authentication, deployment and schema guides: **[refdesk.dev/docs](https://refdesk.dev/docs/)**.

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
