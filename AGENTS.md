# AGENTS.md — Refdesk (`refdesk.dev`)

## Mission
`refdesk` is an MIT-licensed package that gives people and their AI agents a governed, two-way warehouse interface:
1. Read approved warehouse data safely: read-only, group and column policies, hard cost caps, shared metric definitions.
2. Record query telemetry and user-confirmed feedback with zero BigQuery write IAM, and turn repeated demand into tickets, spec issues and checked changes.

Runtime target: **GCP BigQuery + Cloud Run + Terraform**. The example estates are synthetic: `examples/standalone/` (YAML only) and `examples/acme-commerce/` (Stringline v0.1). Tests also load `tests/fixtures/acme-observatory/`. Keep the brand, schemas and core contracts free of BigQuery and Claude lock-in so other adapters stay possible.

## Guardrails
- **Clean room**: commit only synthetic examples and fixtures (Acme, `.example` domains); real organisation names, project IDs, schemas and details stay out. The CI step `Clean-room guard` (`.github/workflows/ci.yml`, also run by `pytest`) fails on such names in code, infrastructure, schemas, the site, examples, evals, scripts, tests, packaging and the root docs (see its `paths` list). Only the complete public repository and maintainer URLs pass.
- **Zero write IAM**: the gateway's Cloud Run service account holds read roles only, never `roles/bigquery.dataEditor` or another BigQuery write role. Telemetry and feedback flow as JSON on stdout → Cloud Logging sinks → BigQuery.
- **Zero egress by default**: warehouse rows, SQL literals and feedback text stay in the operator's GCP project. Alert emails carry only `kind`, `urgency` and the project ID.
- **Demand loop**: specs hold identifiers only. Tier A stays fail-closed: change `TIER_A_CHANGE_TYPES`, the column allowlist or the `spec-check` path rules only together with a test. Factory recipes keep GitHub write credentials out of every AI node and pin actions to full commit SHAs.
- **Deploys**: never apply Terraform or deploy to a live GCP project from an automated session without the project owner's explicit approval.
- **Branches**: work on feature branches (`feature/...`, `fix/...`) and run the checks below before pushing.

## Setup
```bash
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -e ".[dev,eval]"
```

## Verification Commands
```bash
# Python suite (schemas, recipes and the clean-room guard included) and lint
.venv/bin/pytest -q && .venv/bin/ruff check src tests evals scripts

# Behaviour evals without a model: 45 scenarios, then the 15 mutations (see evals/README.md)
.venv/bin/python -m evals verify --budget-s 20 && .venv/bin/python -m evals mutate

# Docs site (copies schemas/*.json to public/schemas)
npm --prefix site ci && npm --prefix site run build

# Cloudflare OAuth 2.1 front-door example
npm --prefix examples/cloudflare-oauth-worker ci && npm --prefix examples/cloudflare-oauth-worker run typecheck && npm --prefix examples/cloudflare-oauth-worker test

# Terraform formatting, validation, and mock-provider placement/read-only tests
(cd terraform && terraform fmt -check -recursive && terraform init -backend=false -lockfile=readonly && terraform validate && terraform test)

# Stringline v0.1.0 validation of the example and fixture estates
uvx --from git+https://github.com/datatovalue/stringline@v0.1.0 stringline --root examples/acme-commerce check
uvx --from git+https://github.com/datatovalue/stringline@v0.1.0 stringline --root tests/fixtures/acme-observatory check
.venv/bin/refdesk inspect --config examples/acme-commerce/gateway.yaml
```
