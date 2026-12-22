# Refdesk Terraform stack

`terraform/` is a **clone-and-apply root stack** for Refdesk v0.3.3, not a reusable child module: it declares its own
`provider` blocks and commits `.terraform.lock.hcl`. Run it from a clone of the release tag. It provisions the
gateway's read-only service account and IAM, Secret Manager secrets, Artifact Registry, Cloud Run, daily BigQuery
Cloud Quotas, an optional Billing Budget, Cloud Logging sinks, the telemetry and feedback views, and email alerts.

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

## Tests

```bash
terraform fmt -check -recursive
terraform init -backend=false -lockfile=readonly
terraform validate
terraform test   # mock providers: project placement, zero write IAM, invoker, quotas and views
```
