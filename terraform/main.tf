# Core GCP infrastructure for refdesk (100% client-owned, read-only SA invariant).
#
# Invariant: `mcp_reader` holds ONLY:
#   - roles/bigquery.jobUser on billing_project_id (jobs run & bill here; quotas bind here)
#   - roles/bigquery.dataViewer on each dataset in var.approved_datasets (NEVER on raw datasets)
#   - optional roles/bigquery.metadataViewer on authorized-view upstream datasets
#   - roles/secretmanager.secretAccessor on the gateway keys secret
#   - optional roles/secretmanager.secretAccessor on the OAuth actor hash salt secret
#   - with enable_questions, roles/bigquery.dataViewer on mcp_questions_read (never any access on mcp_questions)
# It NEVER holds bigquery.dataEditor anywhere, and Vertex AI API stays OFF.

locals {
  gateway_host = "${var.service_name}-${data.google_project.billing.number}.${var.region}.run.app"
  # The RFC 9728 resource: oauth_resource, else an https:// audience (the Worker's MCP URL). A non-URL audience, such as
  # an Entra application ID, is never copied: Refdesk then derives the resource from the allowed Cloud Run host.
  oauth_resource = var.oauth_resource != "" ? var.oauth_resource : (startswith(var.oauth_audience, "https://") ? var.oauth_audience : "")
  # An explicit oauth_resource on its own (custom) domain reaches Cloud Run with that Host: the Host check admits it.
  # The authority ends at the first /, ? or #, and keeps any port and IPv6 brackets, as the Host header carries them.
  oauth_resource_host = var.oauth_issuer != "" ? try(regex("^https://([^/?#]+)", var.oauth_resource)[0], "") : ""
  allowed_hosts       = distinct(compact([local.gateway_host, local.oauth_resource_host]))
}

data "google_project" "billing" {
  project_id = var.billing_project_id
}

resource "google_project_service" "billing_apis" {
  for_each = toset([
    "bigquery.googleapis.com",
    "billingbudgets.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "run.googleapis.com",
    "artifactregistry.googleapis.com",
    "secretmanager.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudquotas.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "iam.googleapis.com",
    "serviceusage.googleapis.com",
  ])
  project            = var.billing_project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "mcp_reader" {
  project      = var.billing_project_id
  account_id   = "${var.service_name}-reader"
  display_name = "Governed BigQuery MCP Reader"
  description  = "Read-only SA for refdesk. dataViewer on approved datasets only; jobUser on billing project; zero write IAM."
  depends_on   = [google_project_service.billing_apis]
}

resource "google_bigquery_dataset_iam_member" "approved_dataset_viewer" {
  for_each   = var.approved_datasets
  project    = var.data_project_id
  dataset_id = each.value
  role       = "roles/bigquery.dataViewer"
  member     = "serviceAccount:${google_service_account.mcp_reader.email}"
}

resource "google_project_iam_member" "reader_job_user" {
  project = var.billing_project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${google_service_account.mcp_reader.email}"
}

resource "google_secret_manager_secret" "gateway_keys" {
  project   = var.billing_project_id
  secret_id = "${var.service_name}-keys"
  replication {
    dynamic "auto" {
      for_each = length(var.secret_replica_locations) == 0 ? [1] : []
      content {}
    }
    dynamic "user_managed" {
      for_each = length(var.secret_replica_locations) > 0 ? [1] : []
      content {
        dynamic "replicas" {
          for_each = var.secret_replica_locations
          content {
            location = replicas.value
          }
        }
      }
    }
  }
  depends_on = [google_project_service.billing_apis]
}

resource "google_secret_manager_secret_iam_member" "reader_keys_access" {
  project   = var.billing_project_id
  secret_id = google_secret_manager_secret.gateway_keys.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.mcp_reader.email}"
}

resource "google_secret_manager_secret" "actor_hash_salt" {
  count     = var.oauth_issuer != "" ? 1 : 0
  project   = var.billing_project_id
  secret_id = var.actor_hash_salt_secret_id
  replication {
    dynamic "auto" {
      for_each = length(var.secret_replica_locations) == 0 ? [1] : []
      content {}
    }
    dynamic "user_managed" {
      for_each = length(var.secret_replica_locations) > 0 ? [1] : []
      content {
        dynamic "replicas" {
          for_each = var.secret_replica_locations
          content {
            location = replicas.value
          }
        }
      }
    }
  }
  depends_on = [google_project_service.billing_apis]
}

resource "google_secret_manager_secret_iam_member" "reader_salt_access" {
  count     = var.oauth_issuer != "" ? 1 : 0
  project   = var.billing_project_id
  secret_id = google_secret_manager_secret.actor_hash_salt[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.mcp_reader.email}"
}

resource "google_artifact_registry_repository" "gateway" {
  project       = var.billing_project_id
  location      = var.region
  repository_id = var.service_name
  format        = "DOCKER"
  description   = "Container images for refdesk."
  depends_on    = [google_project_service.billing_apis]
}

resource "google_cloud_run_v2_service" "gateway" {
  count               = var.gateway_image_uri == "" ? 0 : 1
  project             = var.billing_project_id
  name                = var.service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = true

  template {
    service_account                  = google_service_account.mcp_reader.email
    timeout                          = "120s"
    max_instance_request_concurrency = 10

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    containers {
      image = var.gateway_image_uri

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle          = true
        startup_cpu_boost = true
      }

      env {
        name  = "REFDESK_CONFIG"
        value = var.gateway_config_path
      }
      env {
        name  = "REFDESK_BILLING_PROJECT"
        value = var.billing_project_id
      }
      env {
        name  = "REFDESK_DATA_PROJECT"
        value = var.data_project_id
      }
      env {
        name  = "REFDESK_LOCATION"
        value = var.bq_location
      }
      env {
        name  = "REFDESK_DEFAULT_DATASET"
        value = var.default_dataset
      }
      env {
        name  = "REFDESK_ALLOWED_HOSTS"
        value = join(",", local.allowed_hosts)
      }
      env {
        name = "REFDESK_KEYS"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.gateway_keys.secret_id
            version = "latest"
          }
        }
      }

      # Optional settings are set only when configured, so an unset one keeps the gateway's own default.
      dynamic "env" {
        for_each = var.oauth_issuer != "" ? merge(
          {
            REFDESK_OAUTH_ISSUER     = var.oauth_issuer
            REFDESK_OAUTH_JWKS_URI   = var.oauth_jwks_uri
            REFDESK_OAUTH_AUDIENCE   = var.oauth_audience
            REFDESK_OAUTH_ALGORITHMS = var.oauth_algorithms
            # The gateway parses these environment variables as comma-separated lists.
            REFDESK_OAUTH_SCOPES = join(",", regexall("\\S+", var.oauth_scopes))
          },
          local.oauth_resource != "" ? { REFDESK_OAUTH_RESOURCE = local.oauth_resource } : {},
          var.oauth_group_map != "" ? { REFDESK_OAUTH_GROUP_MAP = var.oauth_group_map } : {},
          length(var.oauth_authorization_servers) > 0 ? { REFDESK_OAUTH_AUTH_SERVERS = join(",", var.oauth_authorization_servers) } : {},
          var.oauth_groups_claim != "" ? { REFDESK_OAUTH_GROUPS_CLAIM = var.oauth_groups_claim } : {},
          length(var.oauth_required_scopes) > 0 ? { REFDESK_OAUTH_REQUIRED_SCOPES = join(",", var.oauth_required_scopes) } : {},
          var.oauth_subject_claim != "" ? { REFDESK_OAUTH_SUBJECT_CLAIM = var.oauth_subject_claim } : {},
          var.oauth_tenant_id != "" ? { REFDESK_OAUTH_TENANT_ID = var.oauth_tenant_id } : {},
          var.oauth_require_group_map ? { REFDESK_OAUTH_REQUIRE_GROUP_MAP = "true" } : {},
        ) : {}
        content {
          name  = env.key
          value = env.value
        }
      }

      # A shared estate's project IDs rewritten for this environment (bigquery.project_map); unset keeps gateway.yaml's.
      dynamic "env" {
        for_each = length(var.project_map) > 0 ? { REFDESK_PROJECT_MAP = jsonencode(var.project_map) } : {}
        content {
          name  = env.key
          value = env.value
        }
      }

      dynamic "env" {
        for_each = google_secret_manager_secret.actor_hash_salt
        content {
          name = "REFDESK_ACTOR_HASH_SALT"
          value_source {
            secret_key_ref {
              secret  = env.value.secret_id
              version = "latest"
            }
          }
        }
      }

      startup_probe {
        http_get {
          path = "/health"
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.max_instances >= var.min_instances
      error_message = "max_instances must be at least min_instances."
    }
    precondition {
      condition     = var.oauth_issuer == "" || (var.oauth_jwks_uri != "" && var.oauth_audience != "")
      error_message = "oauth_jwks_uri and oauth_audience must be set when oauth_issuer is set."
    }
    precondition {
      # keys() fails on anything but a JSON object, so an array, invalid JSON or "{}" all fail here, as at gateway startup.
      condition     = var.oauth_issuer == "" || !var.oauth_require_group_map || try(length(keys(jsondecode(var.oauth_group_map))) > 0, false)
      error_message = "oauth_require_group_map needs oauth_group_map to be a non-empty JSON object."
    }
    precondition {
      condition     = var.oauth_issuer == "" || var.oauth_subject_claim != "oid" || length(var.oauth_required_scopes) > 0
      error_message = "oauth_subject_claim = \"oid\" needs oauth_required_scopes: Entra issues oid to service principals too, so only the delegated scope proves a user's grant."
    }
  }

  depends_on = [
    google_project_service.billing_apis,
    google_secret_manager_secret_iam_member.reader_keys_access,
    google_secret_manager_secret_iam_member.reader_salt_access,
    google_project_iam_member.reader_job_user,
  ]
}

# Refdesk authenticates every MCP request itself (Bearer keys or OAuth 2.1 JWTs), so the quickstart lets anyone reach
# the service. Set allow_unauthenticated = false to require Cloud Run IAM (or IAP behind a load balancer) as well.
resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count    = var.gateway_image_uri != "" && var.allow_unauthenticated ? 1 : 0
  project  = var.billing_project_id
  location = var.region
  name     = google_cloud_run_v2_service.gateway[0].name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

# Read-only monitoring & triage identities (can inspect telemetry, feedback, and JOBS — zero write)
resource "google_project_iam_member" "triage_resource_viewer" {
  for_each = var.triage_viewers
  project  = var.billing_project_id
  role     = "roles/bigquery.resourceViewer"
  member   = each.value
}

resource "google_project_iam_member" "triage_job_user" {
  for_each = var.triage_viewers
  project  = var.billing_project_id
  role     = "roles/bigquery.jobUser"
  member   = each.value
}

resource "google_project_iam_member" "triage_metadata_viewer" {
  for_each = var.grant_triage_metadata_viewer ? var.triage_viewers : toset([])
  project  = var.data_project_id
  role     = "roles/bigquery.metadataViewer"
  member   = each.value
}
