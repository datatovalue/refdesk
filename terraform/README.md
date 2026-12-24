# Refdesk Terraform stack

`terraform/` is a **clone-and-apply root stack** for Refdesk v0.3.3, not a reusable child module: it declares its own
`provider` blocks and commits `.terraform.lock.hcl`. Run it from a clone of the release tag. It provisions the
gateway's read-only service account and IAM, Secret Manager secrets, Artifact Registry, Cloud Run, daily BigQuery
Cloud Quotas, an optional Billing Budget, Cloud Logging sinks, the telemetry and feedback views, email alerts, and
optionally the answers storage for data-team questions.

The full rollout, including the image build and Claude setup, is in
[Deploy on GCP](https://refdesk.dev/docs/deploy-gcp/).

## Configure

```bash
cp terraform.tfvars.example terraform.tfvars   # gitignored; replace every placeholder
terraform init
terraform plan -var-file=terraform.tfvars
```

Use a dedicated `billing_project_id` (for example `acme-analytics-mcp`) separate from `data_project_id`: the gateway
runs BigQuery jobs there, and a precondition refuses daily query quotas when the two are the same project.

## Remote state in GCS

State holds resource IDs and outputs, so keep it in a bucket in your own project rather than on a laptop. Create a
versioned bucket with uniform bucket-level access, then add a `backend_override.tf` (gitignored) next to these files:

```hcl
terraform {
  backend "gcs" {
    bucket = "acme-analytics-mcp-tfstate"
    prefix = "refdesk"
  }
}
```

Run `terraform init -migrate-state` once after adding it. Never commit the override, `*.tfvars` or `*.tfstate`.

## Who can reach Cloud Run (`allow_unauthenticated`)

Refdesk authenticates every MCP request itself, with group-bound Bearer keys or OAuth 2.1 JWTs, so the default
`allow_unauthenticated = true` grants `roles/run.invoker` to `allUsers` and MCP clients can connect directly. Policy
scanners flag that grant; it is intentional here and the application layer stays authoritative.

Set `allow_unauthenticated = false` to require Google authentication in front of the gateway as well: Cloud Run IAM
(grant `roles/run.invoker` to specific callers, who then send an identity token in `X-Serverless-Authorization`) or
an external HTTPS load balancer with IAP. Ingress stays `INGRESS_TRAFFIC_ALL`; restrict it yourself when only a load
balancer should reach the service.

## Secret versions

`REFDESK_KEYS` (and `REFDESK_ACTOR_HASH_SALT` in OAuth mode) reach Cloud Run as environment variables with
`version = "latest"`. Cloud Run resolves an environment secret when an instance starts, so after you add a secret
version, instances that are already running keep the old value while new ones read the new one. Deploy a new
revision after each rotation, or pin a numeric version in the two `secret_key_ref` blocks in `main.tf` (for example
`version = "3"`) and bump it in the same change that adds the version, so every instance of a revision reads the
same keys.

## Secret replication (`secret_replica_locations`)

Both Secret Manager secrets (`REFDESK_KEYS` and, in OAuth mode, the actor hash salt) use automatic replication by
default. When an organization policy on `constraints/gcp.resourceLocations` rejects that, list the allowed locations:

```hcl
secret_replica_locations = ["europe-west4"]
```

Each location gets one user-managed replica. Changing replication on an existing secret replaces the secret
(`ForceNew`) and destroys all its versions, and new Cloud Run instances cannot start until the versions they read
are back. Before `terraform apply`:

1. List every serving revision from `status.traffic[].revisionName` (`gcloud run services describe`) and inspect each
   with `gcloud run revisions describe <revision> --format=yaml` to record every secret and `version` (`latest`, or a
   pinned number, see [Secret versions](#secret-versions)). With `latest`, instances started before the last
   `gcloud secrets versions add` may still hold the version before it.
2. Export each distinct version in use to its own file:
   `gcloud secrets versions access <latest-or-number> --secret=<secret> --out-file=<file>`.
3. After the apply, add the exported bytes back with `gcloud secrets versions add`, the one `latest` should resolve
   to last. The salt must come back unchanged: a new salt changes every pseudonymous `actor_id`.
4. The recreated secret numbers its versions from `1` again, and existing Cloud Run revisions are immutable: point
   each pinned `version` at the restored version's new number, apply, and route traffic to replacement revisions
   using the corrected pins.

See [Upgrading to 0.3.3](https://refdesk.dev/docs/deploy-gcp/#upgrading-to-033).

## One estate, several environments (`project_map`)

A Stringline estate usually names the production project in its contracts and Ossie sources. To serve the same
estate from another environment, map each declared project to the one this deployment reads:

```hcl
data_project_id = "acme-dev"
project_map     = { "acme-prod" = "acme-dev" }
```

The map reaches Cloud Run as `REFDESK_PROJECT_MAP` (JSON) only when non-empty, and then overrides
`bigquery.project_map` in `gateway.yaml`. Like the gateway, the plan refuses invalid project IDs, two sources that
map to one target, and chained or swapped entries. HCL itself keeps the last of two identical keys without an
error, unlike `REFDESK_PROJECT_MAP` JSON and `gateway.yaml`, so list each source once. `refdesk inspect` warns about
every served table that stays outside the data project. See
[One estate in several environments](https://refdesk.dev/docs/semantic-layer/#one-estate-in-several-environments).

## Data-team questions (`enable_questions`, `create_question_views`)

`answer_question` writes each answer as one stdout line (`event: "question_answer"`). `questions.tf` routes those
lines into a private dataset and gives the gateway one read-only view of them, with no BigQuery write role:

- `mcp_questions` (private): the sink's partitioned table and the views `v_question_answers`,
  `v_question_answers_latest` and `v_question_respondents`. Its grants are the sink writer, `triage_viewers`
  (`user:`, `serviceAccount:` or `group:` members only) and the authorized view below, all as
  `google_bigquery_dataset_access` entries: a `google_bigquery_dataset_iam_member` on it would drop the
  authorized view on a later apply.
- `mcp_questions_read`: `v_question_answers_public`, authorized on `mcp_questions`, which never selects
  `requester_email`, `actor_id` or `actor_groups` and nulls non-OAuth explanations. The gateway's service account
  holds `roles/bigquery.dataViewer` here only: no role on `mcp_questions`, no write role anywhere. Keep both
  datasets out of `bigquery.allowed_datasets`; the gateway refuses to load a config that names them.
- The plan refuses inputs that would undo this: `mcp_questions` or `mcp_questions_read` in `approved_datasets` or
  in the keys or values of `authorized_dataset_grants` when `data_project_id` equals `billing_project_id`, and the
  gateway's service account (`<service_name>-reader@<billing_project_id>.iam.gserviceaccount.com`) in
  `triage_viewers`.

Roll out in two applies:

1. `enable_questions = true`: both datasets, the sink, the grants and the gateway's read on `mcp_questions_read`.
2. Deploy the gateway with `questions.yaml`. Its startup `__schema_init__` record (every column filled) makes the
   sink create the whole table.
3. `create_question_views = true` (with `enable_questions`): the four views and the authorized-view grant. Before
   this, answers are recorded but `get_question` reads them back as `answers_unavailable`.

Then run `refdesk verify-isolation --require-question-views` as the gateway's service account: it checks the public
view exists and is readable and the sink table and the three private views are not. Without Terraform, `refdesk views --include-questions` prints the four views
and the grants to add by hand. Neither apply sets an expiration: answers stay until you delete them (retention and
erasure: [Questions from the data team](https://refdesk.dev/docs/feedback-and-triage/#retention-and-erasure)).
`delete_contents_on_destroy` is `false` on both datasets.

## Tests

```bash
terraform fmt -check -recursive
terraform init -backend=false -lockfile=readonly
terraform validate
terraform test   # mock providers: project placement, zero write IAM, invoker, quotas, views and questions
```
