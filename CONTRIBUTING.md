# Contributing

Refdesk is MIT licensed, and so is what you contribute.

## Set up

You need Git, [uv](https://docs.astral.sh/uv/), Node.js 22 and Terraform 1.10
or later.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev,eval]"
```

## Run the checks

Run what CI runs:

```sh
.venv/bin/pytest -q
.venv/bin/ruff check src tests evals
.venv/bin/python -m evals verify --budget-s 20
.venv/bin/python -m evals mutate
(cd terraform && terraform fmt -check -recursive && terraform init -backend=false -lockfile=readonly && terraform validate && terraform test)
npm --prefix site ci && npm --prefix site run build
npm --prefix examples/cloudflare-oauth-worker ci && npm --prefix examples/cloudflare-oauth-worker run typecheck && npm --prefix examples/cloudflare-oauth-worker test
```

`pytest` includes the clean-room guard. `evals verify` replays the behaviour
scenarios without a model, and `evals mutate` checks that each seeded bug is
caught (see [evals/README.md](evals/README.md)).

## Pull requests

- One change per pull request, with a test for each behaviour you add or
  change.
- Tier A stays fail-closed: change `TIER_A_CHANGE_TYPES`, the column
  allowlist or the `spec-check` path rules only together with a test.
- The gateway's service account keeps read-only BigQuery roles; telemetry
  and feedback reach BigQuery through Cloud Logging sinks.
- Pin GitHub Actions to full commit SHAs with the version as a comment.

## Clean room

Examples, fixtures and tests use synthetic names only: the Acme estates,
`.example` domains and made-up project IDs. Never commit a real organisation,
project ID, dataset name, person or credential. The `Clean-room guard` step in
`.github/workflows/ci.yml` enforces part of this, and `pytest` runs it too.
