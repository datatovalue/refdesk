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
  description = "Expected JWT aud claim (required when oauth_issuer is set): the Worker's https://mcp.acme.example/mcp, or a direct IdP's API identifier such as an Entra application (client) ID."
  type        = string
  default     = ""
}

variable "oauth_resource" {
  description = "Canonical RFC 9728 protected resource URL, such as https://mcp.acme.example/mcp. Defaults to oauth_audience only when that is an https:// URL; otherwise Refdesk derives it from the Cloud Run host. Its host is admitted by the gateway's Host check."
  type        = string
  default     = ""

  # The gateway's own URL rule (auth.py _require_https_url): a DNS name or bracketed IPv6 authority, a port from 1 to
  # 65535, printable ASCII without backslashes, and no fragment beyond an empty trailing "#". The CIDR parser checks
  # that a bracketed literal is a real IPv6 address, so https://[:::]/mcp fails here instead of at gateway startup.
  # It accepts a leading zero in an embedded IPv4 octet (::ffff:01.2.3.4), which the gateway rejects, so the last
  # regex refuses a multi-digit octet starting with 0 in a dotted tail.
  validation {
    condition = var.oauth_resource == "" || (
      can(regex("^https://(?:[A-Za-z0-9.-]+|\\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*\\])(?::[0-9]+)?(?:[/?][!-\"$-\\[\\]-~]*)?#?$", var.oauth_resource)) &&
      try(
        tonumber(regex("^https://(?:[A-Za-z0-9.-]+|\\[[^\\]]*\\]):([0-9]+)", var.oauth_resource)[0]) >= 1 &&
        tonumber(regex("^https://(?:[A-Za-z0-9.-]+|\\[[^\\]]*\\]):([0-9]+)", var.oauth_resource)[0]) <= 65535,
        true # no explicit port
      ) &&
      (!startswith(var.oauth_resource, "https://[") || (
        can(cidrhost(format("%s/128", regex("^https://\\[([^\\]]*)\\]", var.oauth_resource)[0]), 0)) &&
        !can(regex("(?:^|[:.])0[0-9]+\\.|\\.0[0-9]+$", regex("^https://\\[([^\\]]*)\\]", var.oauth_resource)[0]))
      ))
    )
    error_message = "oauth_resource must be an https:// URL with a host name or bracketed IPv6 address, a port from 1 to 65535 and no #fragment, such as https://mcp.acme.example/mcp."
  }
}

variable "oauth_algorithms" {
  description = "Comma-separated allowed asymmetric JWT algorithms for OAuth: ES256 for the Cloudflare Worker, RS256 for Entra ID and Okta."
  type        = string
  default     = "ES256"
}

variable "oauth_scopes" {
  description = "Space-separated OAuth scopes advertised in RFC 9728 metadata and named in insufficient_scope challenges (never offline_access: a protected resource should not advertise it)."
  type        = string
  default     = "mcp"

  validation {
    condition     = !contains(regexall("\\S+", var.oauth_scopes), "offline_access")
    error_message = "oauth_scopes must not list offline_access: protected resources should not advertise it (MCP 2026-07-28). A client that wants refresh tokens asks its authorization server for it."
  }

  # The gateway splits REFDESK_OAUTH_SCOPES on commas, so a comma here would hide a scope (such as
  # mcp,offline_access) from the check above.
  validation {
    condition     = !strcontains(var.oauth_scopes, ",")
    error_message = "oauth_scopes is space-separated and must not contain commas."
  }
}

variable "oauth_group_map" {
  description = "Optional JSON object mapping IdP group IDs (e.g. Entra GUIDs) to Refdesk groups."
  type        = string
  default     = ""
}

variable "oauth_authorization_servers" {
  description = "Optional authorization server issuer URLs advertised in RFC 9728 metadata (defaults to oauth_issuer), such as Entra's https://login.microsoftonline.com/<tenant>/oauth21/2026-08."
  type        = list(string)
  default     = []

  # The same URL rule as oauth_resource; a comma would split one entry in two (REFDESK_OAUTH_AUTH_SERVERS).
  validation {
    condition = alltrue([
      for server in var.oauth_authorization_servers : (
        can(regex("^https://(?:[A-Za-z0-9.-]+|\\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*\\])(?::[0-9]+)?(?:[/?][!-\"$-\\[\\]-~]*)?#?$", server)) &&
        try(
          tonumber(regex("^https://(?:[A-Za-z0-9.-]+|\\[[^\\]]*\\]):([0-9]+)", server)[0]) >= 1 &&
          tonumber(regex("^https://(?:[A-Za-z0-9.-]+|\\[[^\\]]*\\]):([0-9]+)", server)[0]) <= 65535,
          true # no explicit port
        ) &&
        (!startswith(server, "https://[") || (
          can(cidrhost(format("%s/128", regex("^https://\\[([^\\]]*)\\]", server)[0]), 0)) &&
          !can(regex("(?:^|[:.])0[0-9]+\\.|\\.0[0-9]+$", regex("^https://\\[([^\\]]*)\\]", server)[0]))
        )) &&
        !strcontains(server, ",")
      )
    ])
    error_message = "oauth_authorization_servers must contain only https:// URLs with a host name or bracketed IPv6 address, a port from 1 to 65535, no #fragment and no commas."
  }
}

variable "oauth_groups_claim" {
  description = "Optional JWT claim holding the caller's groups (Refdesk defaults to groups), such as roles for Entra app roles."
  type        = string
  default     = ""

  validation {
    condition     = var.oauth_groups_claim == "" || trimspace(var.oauth_groups_claim) != ""
    error_message = "oauth_groups_claim must be empty or a claim name."
  }
}

variable "oauth_required_scopes" {
  description = "Optional scope values every token must carry in its scope or scp claim, such as [\"mcp.access\"] for Entra. Leave empty behind the Cloudflare Worker, whose JWTs carry no scope."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for scope in var.oauth_required_scopes : scope != "" && !can(regex("[^!-~]", scope)) && !strcontains(scope, "\"") && !strcontains(scope, "\\") && !strcontains(scope, ",")
    ])
    error_message = "oauth_required_scopes must contain only scope tokens: printable ASCII without spaces, quotes, backslashes or commas."
  }
}

variable "oauth_subject_claim" {
  description = "Optional claim that identifies the user: sub (Refdesk's default) or oid for Entra ID, which then needs oauth_required_scopes."
  type        = string
  default     = ""

  validation {
    condition     = contains(["", "sub", "oid"], var.oauth_subject_claim)
    error_message = "oauth_subject_claim must be empty, sub or oid."
  }
}

variable "oauth_tenant_id" {
  description = "Optional Entra tenant ID that every token's tid claim must equal exactly."
  type        = string
  default     = ""

  validation {
    condition     = var.oauth_tenant_id == "" || can(regex("^[!-~]{1,128}$", var.oauth_tenant_id))
    error_message = "oauth_tenant_id must be empty or 1-128 printable ASCII characters without spaces."
  }
}

variable "oauth_require_group_map" {
  description = "Require a non-empty oauth_group_map whose values are all Refdesk groups (group:<ns>/<name>), so raw IdP claim values never pass through. Set true for direct Entra ID or Okta."
  type        = bool
  default     = false
}

variable "actor_hash_salt_secret_id" {
  description = "Secret Manager secret ID holding REFDESK_ACTOR_HASH_SALT when oauth_issuer is set."
  type        = string
  default     = "refdesk-actor-hash-salt"
}

variable "secret_replica_locations" {
  description = "Secret Manager replica locations for the gateway keys secret and, with oauth_issuer set, the actor hash salt secret. Empty (the default) uses automatic replication. Non-empty uses user-managed replication with one replica per GCP location (for example [\"europe-west4\"]), for organizations whose constraints/gcp.resourceLocations policy rejects automatic replication. Changing replication on an existing secret replaces the secret (ForceNew) and destroys all its versions: export each version the service reads (latest, or a pinned number) before applying, then add the same bytes again, the actor hash salt identical (a new salt changes every pseudonymous actor_id), and repoint any pinned version. New Cloud Run instances cannot start until those versions are back."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for location in var.secret_replica_locations : can(regex("^[a-z][a-z0-9-]{1,62}$", location))])
    error_message = "secret_replica_locations must contain only GCP location IDs such as europe-west4: lowercase letters, digits and hyphens, starting with a letter."
  }

  validation {
    condition     = length(distinct(var.secret_replica_locations)) == length(var.secret_replica_locations)
    error_message = "secret_replica_locations must not list a location twice."
  }
}

variable "project_map" {
  description = "Optional map rewriting the BigQuery project IDs a shared estate declares (for example { \"acme-prod\" = \"acme-dev\" }) when deploying it to another environment. Passed to Cloud Run as REFDESK_PROJECT_MAP (JSON) only when non-empty; it then overrides bigquery.project_map in gateway.yaml."
  type        = map(string)
  default     = {}
  nullable    = false

  # The gateway's own rules (config.normalize_project_map), so a map it would refuse at startup fails the plan instead.
  validation {
    condition = alltrue(flatten([
      for source, target in var.project_map : [
        can(regex("^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$", source)),
        can(regex("^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$", target)),
      ]
    ]))
    error_message = "project_map keys and values must be BigQuery project IDs: 1-128 ASCII letters, digits, hyphens or underscores, starting with a letter or digit."
  }

  validation {
    condition     = length(distinct([for source in keys(var.project_map) : lower(source)])) == length(keys(var.project_map))
    error_message = "project_map must not list the same source project twice in different letter case."
  }

  validation {
    condition     = length(distinct([for target in values(var.project_map) : lower(target)])) == length(values(var.project_map))
    error_message = "project_map must not map two source projects to the same target project (letter case aside)."
  }

  # A non-identity entry's target must not be another entry's source, and its source must not be another entry's
  # target: chained ({ a = b, b = c }) and swapped ({ a = b, b = a }) maps fail. An identity entry (a = a) is a no-op.
  validation {
    condition = alltrue([
      for source, target in var.project_map : lower(source) == lower(target) || (
        !contains([for other in keys(var.project_map) : lower(other) if other != source], lower(target)) &&
        !contains([for other, other_target in var.project_map : lower(other_target) if other != source], lower(source))
      )
    ])
    error_message = "project_map must not chain or swap mappings: a mapped target project cannot also be a source project, and a mapped source project cannot also be a target."
  }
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
  description = "IAM members (e.g. user:analyst@example.com) granted read-only monitoring on mcp_telemetry, mcp_feedback, and JOBS, and with enable_questions read on mcp_questions (user:, serviceAccount: or group: members only)."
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

variable "enable_questions" {
  description = "Stage 1 of data-team questions: create mcp_questions (private answers) and mcp_questions_read, the log sink routing event question_answer into mcp_questions, its grants (sink writer, triage_viewers read), and the gateway's read on mcp_questions_read only."
  type        = bool
  default     = false
}

variable "create_question_views" {
  description = "Stage 2 of data-team questions, after the gateway with questions.yaml has started once (its __schema_init__ record creates the sink table): create the four answers views and authorize v_question_answers_public on mcp_questions. Takes effect only with enable_questions."
  type        = bool
  default     = false
}
