# <img src="https://refdesk.dev/favicon.svg" width="28" height="28" align="top" alt="Refdesk" /> Refdesk

**Self-hosted, read-only MCP server for BigQuery — self-serve analytics that tells you what to build next.**

[![PyPI](https://img.shields.io/pypi/v/refdesk?style=flat&color=1d4ed8)](https://pypi.org/project/refdesk/)
[![CI](https://github.com/datatovalue/refdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/datatovalue/refdesk/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-52555c?style=flat)](https://github.com/datatovalue/refdesk/blob/main/LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-52555c?style=flat)](https://pypi.org/project/refdesk/)
[![Docs](https://img.shields.io/badge/docs-refdesk.dev-1d4ed8?style=flat)](https://refdesk.dev/docs/)

Teams query BigQuery from MCP clients such as Claude, Cursor, or Codex (see the [client support matrix](https://refdesk.dev/docs/connect/#client-support-matrix)) with catalog-defined metric SQL and inside the column, PII, and cost limits you define. Every query passes four fail-closed gates with zero BigQuery write IAM—and what people can't get comes back ranked inside your own GCP project as a checked draft spec you review.

> **Status: Alpha.** Interfaces and defaults can still change between minor releases. Pin a version and read the [changelog](https://github.com/datatovalue/refdesk/blob/main/CHANGELOG.md) before upgrading.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://refdesk.dev/diagrams/overview-dark.svg">
  <img alt="Refdesk two-lane architecture: read-only query path and zero-write demand loop" src="https://refdesk.dev/diagrams/overview-light.svg" width="100%">
</picture>

```text
acme-analytics · one day · example data
✓ 142 queries answered          ≈ $0.19   61 metric lookups · 31 GiB billed · passed 4 gates
✕   3 refused before they ran     $0.00   customer_email (personalData) · 4.2 TiB scan · SELECT *
▸   1 spec drafted for review  4 OAuth actors   expose discount_code in orders_daily · spec-check pass
```

| Capability | What it does |
| :--- | :--- |
| **Control & safety** | Enforces Cedar-subset or YAML policies (dataset permits and forbids, `personalData` column forbids) with zero BigQuery write IAM. |
| **Shared metric SQL** | Serves catalog-defined metric SQL from [Stringline](https://github.com/datatovalue/stringline) or `gateway.yaml` through `get_metric` and Skills over MCP; `run_query` does not enforce it. Metrics you mark `executable` run exactly as written through `run_metric`, and `server.disable_run_query` makes that the only query path. |
| **Hard cost caps** | Caps every job with BigQuery's `maximum_bytes_billed` after a free dry-run estimate, plus partition-span rules and row limits. |
| **Zero-write telemetry** | Streams structured stdout JSON through Cloud Logging sinks into `mcp_telemetry` in your GCP project. |
| **Confirmed feedback** | Captures data gaps through `report_feedback`, which MCP hosts can show as an approval card; pattern checks reject email addresses, secrets and pasted row dumps. |
| **Prioritized triage** | Ranks 28-day demand clusters into live-metadata tickets and tree-checked Tier A/B draft specs. |

## Install

Install from PyPI with [uv](https://docs.astral.sh/uv/) (or `pip install refdesk==0.3.3`):

```bash
uv tool install refdesk==0.3.3
refdesk --version
# or run once without installing:
uvx refdesk@0.3.3 --help
```

<details>
<summary>Production hash-lock &amp; source-tag install</summary>

For a strict production lock, install from a fully hashed requirements file (`refdesk==0.3.3 --hash=sha256:<digest>` and every dependency, e.g. from `uv pip compile --generate-hashes`):

```bash
pip install --require-hashes -r requirements.txt
```

To install directly from the signed Git tag:

```bash
uv tool install --from git+https://github.com/datatovalue/refdesk@v0.3.3 refdesk
```

</details>

## Try it in 5 minutes (no GCP account needed)

Run the real gateway against the seeded Acme Commerce warehouse, synthetic data in a local DuckDB. No GCP account, credentials or BigQuery:

```bash
git clone --branch v0.3.3 https://github.com/datatovalue/refdesk && cd refdesk
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -e ".[dev,eval]"
.venv/bin/python -m evals serve --groups group:default/marketing
```

It prints a loopback MCP URL (`http://127.0.0.1:8765/mcp`) and a generated bearer key: add both to your MCP client as an HTTP server with an `Authorization: Bearer` header. Ask which channel drove the most net revenue last week and it answers from `curated_mart.orders_daily` through all four gates; ask for customer emails and it refuses `staging.customer_events` before anything runs. Each request prints as a telemetry JSON line in the serving terminal.

## Quickstart

Clone the release tag to run the bundled examples, offline SQL policy checks, and smoke test:

```bash
git clone --branch v0.3.3 https://github.com/datatovalue/refdesk && cd refdesk
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev,eval]"
.venv/bin/pytest -q

# Inspect the catalog and export an uploadable Claude skill zip
.venv/bin/refdesk inspect --config examples/standalone/gateway.yaml
.venv/bin/refdesk export-skill --config examples/standalone/gateway.yaml --groups group:default/analytics --zip refdesk-skill.zip

# Check SQL against the lexer, AST and column policies locally (add --dry-run for live BigQuery)
.venv/bin/refdesk check-query --config examples/standalone/gateway.yaml \
  --sql "SELECT order_date, SUM(orders) FROM curated.orders_daily WHERE order_date >= DATE '2026-12-01' GROUP BY 1"

# Start the gateway locally...
REFDESK_KEYS='{"local": "local-example-key"}' .venv/bin/refdesk serve --config examples/standalone/gateway.yaml
# ...then, in a second terminal, run the end-to-end MCP smoke test
REFDESK_URL='http://127.0.0.1:8765/mcp' REFDESK_KEY='local-example-key' scripts/smoke_test.py
```

<details>
<summary><strong>Sample output:</strong> Blocked before BigQuery runs (<code>refdesk check-query</code>)</summary>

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

</details>

<details>
<summary><strong>Sample output:</strong> Synthesized ticket excerpt (<code>refdesk synth-ticket</code>)</summary>

```markdown
$ refdesk synth-ticket --config gateway.yaml --latest --live-bq
# [P1] Expose `discount_code` from `staging.customer_events` into `curated_mart.orders_daily`
- **Root Cause:** `unexposed_existing_column`
## 1. Demand & Friction Evidence (Last 30 Days)
- **Unique actors affected:** 4
- **Failed queries:** 5
- **Suggested grain:** One row per order date, channel, country and discount code
| **staging** | `acme-analytics.staging.customer_events` | `discount_code` | `STRING` | `none` |
### `contracts/commerce/orders_daily.odcs.yaml` — Document `discount_code` in ODCS contract schema
```

Excerpt of the bundled `examples/acme-commerce` feedback with a synthetic metadata match; its four actors are pseudonymous OAuth IDs (a static-key connector would count once, however many people share it). Without `--live-bq`, the same feedback yields root cause `unknown` because the metadata probe is skipped.

</details>

<details>
<summary><strong>CLI reference:</strong> Triage &amp; demand loop commands</summary>

```bash
refdesk triage --config gateway.yaml --days 30
refdesk synth-ticket --config gateway.yaml --feedback-id fb_cac4e9037251d8b6 --live-bq
refdesk demand --config gateway.yaml --limit 20
refdesk spec --config gateway.yaml --cluster-key dc_434e31678e645ee0 --live-bq --create-issue --dry-run
refdesk spec-check --config gateway.yaml --spec spec.json --stage pre --live-bq
refdesk shipped-add --config gateway.yaml --spec spec.json --issue 42
refdesk spec-check --config gateway.yaml --spec spec.json --stage post --base <base-sha>
refdesk notify-shipped --config gateway.yaml --base HEAD~1 --head HEAD --dry-run
refdesk notify-question-resolved --config gateway.yaml --base HEAD~1 --head HEAD --dry-run
refdesk question-draft --config gateway.yaml --from-json draft.json --write
```

Only `tier_a_safe` specs reach automation, and only after a maintainer adds `refdesk:factory-ready`. See [Demand & Factory](https://refdesk.dev/docs/demand-and-factory/).

</details>

## Security Model

- **Zero BigQuery write IAM** — Cloud Run holds `roles/bigquery.jobUser` and `roles/bigquery.dataViewer` only; telemetry and feedback flow via Cloud Logging sinks.
- **Fail-closed 4-gate SQL shield** — GoogleSQL lexer, scope-aware `sqlglot` AST resolution, Cedar-subset or YAML policies, and free BigQuery dry-run byte caps run before any scan.
- **Explicit personal-data labels** — every contracted column must declare `personalData` (ODCS) or `personal_data` (`gateway.yaml`); an unlabelled column is refused to every caller, whatever its groups (`policy.unlabelled_personal_data`). Label non-personal columns `none`.
- **Reviewed descriptions** — `list_tables` and `describe_table` describe declared tables only with their contract's reviewed text, never BigQuery's live table or column descriptions, which anyone who can alter a table could use to plant instructions.
- **Operator-owned policy tags** — Refdesk never creates or changes taxonomies; a column with `expected_policy_tag` is never served. The opt-in `bigquery.strict_flat_schema` deny-only profile serves only contracted flat scalar columns (no STRUCT, ARRAY or JSON) with every cache off; publish nested data as curated flat views. `refdesk verify-tags [--canary]` checks the tags read-only and, run as the reader, proves they deny it. `refdesk verify-isolation`, run as the reader, proves each served view is readable while the physical tables behind it (found from the view's own dry run and job, so a SQLMesh snapshot swap is followed) are refused by BigQuery IAM and by the gateway, for every combination of the groups that decide each table's access (`INDETERMINATE` past 12 such groups on sampled policy denials, never a pass; an `outside_dataset` refusal still passes unconditionally); `scripts/smoke_test.py --forbid-table` checks the live gateway refuses them too. Tier A demand needs a column the live probe found untagged on a physical table.
- **Per-user identity** — Static Bearer keys authenticate shared connectors; per-user `actor_id` attribution needs OAuth 2.1 / OIDC JWTs, from the Cloudflare Worker front door (15-minute access tokens, no refresh tokens by default) or directly from Microsoft Entra ID or Okta, which are pilot recipes not yet verified end to end with any client. See [Authentication](https://refdesk.dev/docs/authentication/).
- **Redacted BigQuery errors** — callers of the public gateway (`refdesk serve`) get a fixed sentence per error class and a request reference; telemetry gets the error type and reason code; BigQuery's own message, which can quote columns, tags or schemas, never leaves the gateway. The local maintainer server `refdesk triage-mcp` is not redacted.
- **Where data goes** — Authorized rows go to the MCP client that asked for them. If you deploy the optional Cloudflare OAuth Worker in front of Cloud Run, authorized MCP requests and responses pass through Cloudflare; direct OIDC keeps row data between your GCP project and the MCP client. Query telemetry and feedback stay in your GCP project by default, and refused SQL text is not logged unless you turn on `telemetry.log_refused_sql`. Optional outbound paths are off until you configure them: data-free alert emails, GitHub issue filing, the Slack shipped-change notifier and the identifier-only Slack DMs that tell respondents a question was resolved.
- **Cost limits** — `maximum_bytes_billed` is a hard per-job cap. Terraform's optional daily quotas are approximate and shared by the gateway's service account, and billing-budget alerts only send email; they do not stop jobs. The optional `limits.actor_requests_per_minute` throttle is per instance, not a distributed budget.
- **Bounded responses & checked diffs** — Every MCP result is capped at 64 KiB, its text and `structuredContent` copies together, and at `max_rows`: about 30 KiB of `run_query` row data as row objects, more with `format: "columns"` for wide tables; `spec-check --stage post` verifies git trees and keeps GitHub write tokens out of AI nodes.

## Docs & Layout

**[refdesk.dev](https://refdesk.dev)** · **[Getting Started](https://refdesk.dev/docs/getting-started/)** · **[Connect a Client](https://refdesk.dev/docs/connect/)** · **[Architecture](https://refdesk.dev/docs/architecture/)** · **[Deploy on GCP](https://refdesk.dev/docs/deploy-gcp/)** · **[Open Schemas](https://refdesk.dev/docs/schemas/)**

- `src/refdesk/` — MCP gateway, Stringline loader, policy engine, 4-gate SQL guard, triage & demand CLI, `triage-mcp`
- `schemas/` — JSON Schema 2020-12 contracts (`telemetry.v1`, `feedback.v1`, `ticket.v1`, `spec.v1`, `shipped.v1`)
- `terraform/` — Cloud Run, least-privilege IAM, Cloud Quotas, Billing Budgets, log sinks, and BigQuery views
- `examples/` — `standalone/`, `acme-commerce/`, `cloudflare-oauth-worker/`, `archon-factory/`, `triage-dashboard/`, `notify-shipped/`, `notify-question-resolved/`

MIT — see [LICENSE](https://github.com/datatovalue/refdesk/blob/main/LICENSE).
