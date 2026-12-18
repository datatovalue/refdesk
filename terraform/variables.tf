variable "billing_project_id" {
  description = "Client-owned GCP project hosting the Cloud Run gateway, billing BigQuery jobs, and holding telemetry/feedback logs."
  type        = string
}

variable "data_project_id" {
  description = "Client-owned GCP project holding the approved BigQuery dataset(s)."
  type        = string
}

variable "region" {
  description = "Cloud Run and Artifact Registry region (e.g. europe-west4 or us-central1)."
  type        = string
  default     = "europe-west4"
}

variable "bq_location" {
  description = "BigQuery dataset location (e.g. EU or us-central1)."
  type        = string
  default     = "EU"
}

variable "service_name" {
  description = "Cloud Run service name."
  type        = string
  default     = "refdesk"
}

variable "approved_datasets" {
  description = "Approved BigQuery dataset IDs in data_project_id granted roles/bigquery.dataViewer to the gateway reader SA."
  type        = set(string)
}

variable "authorized_dataset_grants" {
  description = "Map of upstream dataset ID to view dataset ID in data_project_id. Grants all views in the view dataset access to the upstream dataset. Manage upstream dataset access separately from BigQuery dataset IAM resources."
  type        = map(string)
  default     = {}
}

variable "grant_upstream_metadata_viewer" {
  description = "Optional read-only metadata grant (roles/bigquery.metadataViewer, no row-read permission) on authorized_dataset_grants upstream datasets so run_query can report data_as_of_utc for authorized views."
  type        = bool
  default     = false
}

variable "default_dataset" {
  description = "Default BigQuery dataset for unqualified table references."
  type        = string
}

variable "gateway_image_uri" {
  description = "Full container image URI in Artifact Registry. Leave empty during Stage 1 bootstrap before first build."
  type        = string
  default     = ""
}

variable "allow_unauthenticated" {
  description = "Grant roles/run.invoker to allUsers so MCP clients reach the gateway, which authenticates each request with Bearer keys or OAuth 2.1 JWTs. Set false to also require Cloud Run IAM or IAP; then grant roles/run.invoker to the callers yourself."
  type        = bool
  default     = true
}

variable "min_instances" {
  description = "Minimum warm Cloud Run instances (set to 1 for shared Claude Data Artifact dashboards to avoid cold starts)."
  type        = number
  default     = 0

  validation {
    condition     = var.min_instances >= 0 && var.min_instances <= 10 && floor(var.min_instances) == var.min_instances
    error_message = "min_instances must be a whole number between 0 and 10."
  }
}

variable "max_instances" {
  description = "Maximum Cloud Run instances."
  type        = number
  default     = 3

  validation {
    condition     = var.max_instances >= 1 && var.max_instances <= 50 && floor(var.max_instances) == var.max_instances
    error_message = "max_instances must be a whole number between 1 and 50."
  }
}

variable "gateway_config_path" {
  description = "Path to gateway.yaml inside the container image."
  type        = string
  default     = "/app/config/gateway.yaml"
}

variable "oauth_issuer" {
  description = "Optional OAuth 2.1 / OIDC issuer URL (e.g. https://mcp.acme.example). Leave empty to use static REFDESK_KEYS only."
  type        = string
  default     = ""
}

variable "oauth_jwks_uri" {
  description = "JWKS URI for OAuth JWT verification (required when oauth_issuer is set)."
  type        = string
  default     = ""
}

variable "oauth_audience" {
  description = "Expected JWT aud claim (typically https://mcp.acme.example/mcp; required when oauth_issuer is set)."
  type        = string
  default     = ""
}

variable "oauth_resource" {
  description = "Canonical RFC 9728 protected resource URL (defaults to oauth_audience when omitted)."
  type        = string
  default     = ""
}

variable "oauth_algorithms" {
  description = "Comma-separated allowed asymmetric JWT algorithms for OAuth."
  type        = string
  default     = "ES256"
}

variable "oauth_scopes" {
  description = "Space-separated OAuth scopes advertised in RFC 9728 metadata."
  type        = string
  default     = "mcp"
}

variable "oauth_group_map" {
  description = "Optional JSON object mapping IdP group IDs (e.g. Entra GUIDs) to Refdesk groups."
  type        = string
  default     = ""
}

variable "actor_hash_salt_secret_id" {
  description = "Secret Manager secret ID holding REFDESK_ACTOR_HASH_SALT when oauth_issuer is set."
  type        = string
  default     = "refdesk-actor-hash-salt"
}

variable "enable_query_quotas" {
  description = "Set daily BigQuery query quotas on a dedicated billing project."
  type        = bool
  default     = true
}

variable "query_quota_gib_per_user_per_day" {
  description = "Hard daily BigQuery query-bytes cap per user/SA in GiB."
  type        = number
  default     = 100
}

variable "query_quota_gib_per_project_per_day" {
  description = "Hard daily BigQuery query-bytes cap for the entire billing project in GiB."
  type        = number
  default     = 200
}

variable "billing_account_id" {
  description = "Optional GCP billing account ID for monthly budget alert (empty disables budget resource)."
  type        = string
  default     = ""
}

variable "monthly_budget_usd" {
  description = "Monthly budget alert threshold in budget_currency_code."
  type        = number
  default     = 30
}

variable "budget_currency_code" {
  description = "ISO-4217 currency code matching the GCP billing account (e.g. USD or EUR)."
  type        = string
  default     = "USD"
}

variable "alert_emails" {
  description = "Emails receiving budget, feedback pointer, and log sink export error alerts."
  type        = list(string)
  default     = []
}

variable "triage_viewers" {
  description = "IAM members (e.g. user:analyst@example.com) granted read-only monitoring on mcp_telemetry, mcp_feedback, and JOBS."
  type        = set(string)
  default     = []
}

variable "grant_triage_metadata_viewer" {
  description = "Grant triage viewers access to BigQuery metadata in data_project_id for INFORMATION_SCHEMA.COLUMNS queries."
  type        = bool
  default     = false
}

variable "create_ri_views" {
  description = "Create the telemetry and feedback BigQuery views after the first smoke-test log event creates run_googleapis_com_stdout in each sink dataset."
  type        = bool
  default     = false
}
