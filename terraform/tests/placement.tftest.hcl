# Mock-provider Terraform safety test: asserts zero write grants for mcp_reader and exact project placement.
mock_provider "google" {
  mock_data "google_project" {
    defaults = {
      number = "123456789012"
    }
  }
}

mock_provider "google-beta" {}

variables {
  billing_project_id = "example-billing"
  data_project_id    = "example-data"
  region             = "europe-west4"
  bq_location        = "EU"
  approved_datasets  = ["curated"]
  default_dataset    = "curated"
  gateway_image_uri  = "europe-west4-docker.pkg.dev/example-billing/refdesk/gateway:test"
  alert_emails       = ["analyst@example.com"]
  triage_viewers     = ["user:analyst@example.com"]
}

run "placement_and_readonly_invariants" {
  command = plan

  assert {
    condition     = google_service_account.mcp_reader.project == "example-billing"
    error_message = "Reader SA must live in billing_project_id."
  }

  assert {
    condition     = google_bigquery_dataset_iam_member.approved_dataset_viewer["curated"].project == "example-data"
    error_message = "Dataset viewer grant must target data_project_id."
  }

  assert {
    condition     = google_bigquery_dataset_iam_member.approved_dataset_viewer["curated"].role == "roles/bigquery.dataViewer"
    error_message = "Reader SA must hold ONLY bigquery.dataViewer on approved datasets."
  }

  assert {
    condition = (
      google_project_iam_member.reader_job_user.project == var.billing_project_id &&
      google_project_iam_member.reader_job_user.role == "roles/bigquery.jobUser"
    )
    error_message = "Reader SA must have read-only BigQuery job access on the billing project."
  }

  assert {
    condition     = google_bigquery_dataset.mcp_telemetry.project == "example-billing"
    error_message = "Telemetry dataset must live in billing_project_id."
  }

  assert {
    condition     = google_bigquery_dataset.mcp_feedback.project == "example-billing"
    error_message = "Feedback dataset must live in billing_project_id."
  }

  assert {
    condition     = google_cloud_run_v2_service.gateway[0].deletion_protection == true
    error_message = "Cloud Run service must keep deletion_protection enabled."
  }

  assert {
    condition = (
      one(one(google_cloud_run_v2_service.gateway[0].template).scaling).min_instance_count == 0 &&
      one(one(google_cloud_run_v2_service.gateway[0].template).scaling).max_instance_count == 3 &&
      one(one(one(google_cloud_run_v2_service.gateway[0].template).containers).resources).startup_cpu_boost
    )
    error_message = "Cloud Run must scale from zero to three instances by default with startup CPU boost."
  }

  assert {
    condition     = one(google_monitoring_alert_policy.feedback_pointer_alert[0].alert_strategy).auto_close == "1800s"
    error_message = "Feedback incidents must have a 30-minute autoclose duration."
  }

  assert {
    condition = (
      one(google_monitoring_alert_policy.sink_export_errors[0].alert_strategy).auto_close == "1800s" &&
      strcontains(one(one(google_monitoring_alert_policy.sink_export_errors[0].conditions).condition_threshold).filter, "logging.googleapis.com/exports/error_count")
    )
    error_message = "Sink export errors must trigger a metric alert with a 30-minute autoclose duration."
  }

  assert {
    condition = (
      google_project_iam_member.triage_job_user["user:analyst@example.com"].project == var.billing_project_id &&
      google_project_iam_member.triage_job_user["user:analyst@example.com"].role == "roles/bigquery.jobUser" &&
      length(google_project_iam_member.triage_metadata_viewer) == 0
    )
    error_message = "Triage viewers must be able to run jobs while upstream metadata access stays opt-in."
  }

  assert {
    condition = (
      length(google_cloud_quotas_quota_preference.query_usage_per_day) == 1 &&
      length(google_cloud_quotas_quota_preference.query_usage_per_user_per_day) == 1
    )
    error_message = "Both daily query quotas must be enabled by default on a dedicated billing project."
  }

  assert {
    condition = alltrue([
      length(google_bigquery_table.v_events) == 0,
      length(google_bigquery_table.v_feedback) == 0,
      length(google_bigquery_table.v_adoption_daily) == 0,
      length(google_bigquery_table.v_metric_and_table_gaps) == 0,
      length(google_bigquery_table.v_friction_sessions) == 0,
      length(google_bigquery_table.v_feedback_inbox) == 0,
      length(google_bigquery_table.v_recurring_queries) == 0,
      length(google_bigquery_table.v_feedback_requesters) == 0,
      length(google_bigquery_table.v_demand_clusters) == 0,
    ])
    error_message = "Bootstrap must leave all managed views disabled until both sinks have exported an event."
  }
}

run "configure_gateway_scaling" {
  command = plan

  variables {
    min_instances = 1
    max_instances = 5
  }

  assert {
    condition = (
      one(one(google_cloud_run_v2_service.gateway[0].template).scaling).min_instance_count == 1 &&
      one(one(google_cloud_run_v2_service.gateway[0].template).scaling).max_instance_count == 5
    )
    error_message = "Cloud Run must use the configured minimum and maximum instance counts."
  }
}

run "public_invoker_by_default" {
  command = plan

  assert {
    condition = (
      length(google_cloud_run_v2_service_iam_member.public_invoker) == 1 &&
      google_cloud_run_v2_service_iam_member.public_invoker[0].member == "allUsers" &&
      google_cloud_run_v2_service_iam_member.public_invoker[0].role == "roles/run.invoker"
    )
    error_message = "The quickstart default must let MCP clients reach the gateway, which authenticates each request."
  }
}

run "require_cloud_run_iam" {
  command = plan

  variables {
    allow_unauthenticated = false
  }

  assert {
    condition     = length(google_cloud_run_v2_service_iam_member.public_invoker) == 0
    error_message = "allow_unauthenticated = false must not grant roles/run.invoker to allUsers."
  }
}

run "legacy_bearer_gateway" {
  command = plan

  assert {
    condition = (
      length(google_secret_manager_secret.actor_hash_salt) == 0 &&
      length(google_secret_manager_secret_iam_member.reader_salt_access) == 0
    )
    error_message = "The default configuration must not create an OAuth salt secret or grant."
  }

  assert {
    condition = toset([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.name
      ]) == toset([
      "REFDESK_CONFIG",
      "REFDESK_BILLING_PROJECT",
      "REFDESK_DATA_PROJECT",
      "REFDESK_LOCATION",
      "REFDESK_DEFAULT_DATASET",
      "REFDESK_ALLOWED_HOSTS",
      "REFDESK_KEYS",
    ])
    error_message = "Leaving OAuth disabled must preserve the static Bearer gateway environment."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_ALLOWED_HOSTS"
    ]) == "refdesk-123456789012.europe-west4.run.app"
    error_message = "The gateway must admit only its Cloud Run host by default."
  }
}

run "enable_gateway_oauth" {
  command = plan

  variables {
    oauth_issuer    = "https://mcp.acme.example"
    oauth_jwks_uri  = "https://mcp.acme.example/.well-known/jwks.json"
    oauth_audience  = "https://mcp.acme.example/mcp"
    oauth_group_map = "{\"warehouse-readers\":\"group:default/analytics\"}"
  }

  assert {
    condition = (
      length(google_secret_manager_secret.actor_hash_salt) == 1 &&
      length(google_secret_manager_secret_iam_member.reader_salt_access) == 1 &&
      one(google_secret_manager_secret.actor_hash_salt).project == var.billing_project_id &&
      one(google_secret_manager_secret.actor_hash_salt).secret_id == "refdesk-actor-hash-salt" &&
      one(google_secret_manager_secret_iam_member.reader_salt_access).project == var.billing_project_id &&
      one(google_secret_manager_secret_iam_member.reader_salt_access).secret_id == "refdesk-actor-hash-salt" &&
      one(google_secret_manager_secret_iam_member.reader_salt_access).role == "roles/secretmanager.secretAccessor"
    )
    error_message = "OAuth must create the billing-project salt secret and grant the gateway reader access to that secret only."
  }

  assert {
    condition = tomap({
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env :
      env.name => env.value if startswith(env.name, "REFDESK_OAUTH_")
      }) == tomap({
      REFDESK_OAUTH_ISSUER     = var.oauth_issuer
      REFDESK_OAUTH_JWKS_URI   = var.oauth_jwks_uri
      REFDESK_OAUTH_AUDIENCE   = var.oauth_audience
      REFDESK_OAUTH_RESOURCE   = var.oauth_audience
      REFDESK_OAUTH_ALGORITHMS = "ES256"
      REFDESK_OAUTH_SCOPES     = "mcp"
      REFDESK_OAUTH_GROUP_MAP  = var.oauth_group_map
    })
    error_message = "The gateway must receive the OAuth settings and use the audience as the default resource URL."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_ALLOWED_HOSTS"
    ]) == "refdesk-123456789012.europe-west4.run.app"
    error_message = "A resource copied from the Worker audience must not widen the gateway's Host allowlist."
  }

  assert {
    condition = tomap({
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env :
      env.name => {
        secret  = one(one(env.value_source).secret_key_ref).secret
        version = one(one(env.value_source).secret_key_ref).version
      } if contains(["REFDESK_ACTOR_HASH_SALT", "REFDESK_KEYS"], env.name)
      }) == tomap({
      REFDESK_ACTOR_HASH_SALT = { secret = "refdesk-actor-hash-salt", version = "latest" }
      REFDESK_KEYS            = { secret = "refdesk-keys", version = "latest" }
    })
    error_message = "The gateway must use Secret Manager references for both the actor hash salt and the static keys."
  }

  assert {
    condition = (
      google_project_iam_member.reader_job_user.role == "roles/bigquery.jobUser" &&
      google_bigquery_dataset_iam_member.approved_dataset_viewer["curated"].role == "roles/bigquery.dataViewer"
    )
    error_message = "OAuth must preserve the gateway reader's read-only BigQuery roles."
  }
}

run "enable_oauth_with_custom_resource" {
  command = plan

  variables {
    oauth_issuer     = "https://mcp.acme.example"
    oauth_jwks_uri   = "https://mcp.acme.example/.well-known/jwks.json"
    oauth_audience   = "https://mcp.acme.example/mcp"
    oauth_resource   = "https://gateway.acme.example/mcp"
    oauth_algorithms = "ES256,RS256"
    oauth_scopes     = "mcp refdesk:read"
  }

  assert {
    condition = tomap({
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env :
      env.name => env.value if startswith(env.name, "REFDESK_OAUTH_")
      }) == tomap({
      REFDESK_OAUTH_ISSUER     = var.oauth_issuer
      REFDESK_OAUTH_JWKS_URI   = var.oauth_jwks_uri
      REFDESK_OAUTH_AUDIENCE   = var.oauth_audience
      REFDESK_OAUTH_RESOURCE   = var.oauth_resource
      REFDESK_OAUTH_ALGORITHMS = var.oauth_algorithms
      REFDESK_OAUTH_SCOPES     = "mcp,refdesk:read"
    })
    error_message = "Explicit OAuth settings must be used and an omitted group map must stay absent."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_ALLOWED_HOSTS"
    ]) == "refdesk-123456789012.europe-west4.run.app,gateway.acme.example"
    error_message = "The gateway must admit the explicit resource's host beside its Cloud Run host."
  }
}

run "enable_entra_direct_oauth" {
  command = plan

  variables {
    oauth_issuer                = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/v2.0"
    oauth_jwks_uri              = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/discovery/v2.0/keys"
    oauth_audience              = "11111111-2222-4333-8444-555555555555"
    oauth_resource              = "https://mcp.acme.example/mcp"
    oauth_authorization_servers = ["https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/oauth21/2026-08"]
    oauth_algorithms            = "RS256"
    oauth_scopes                = "https://mcp.acme.example/mcp/mcp.access"
    oauth_required_scopes       = ["mcp.access"]
    oauth_groups_claim          = "roles"
    oauth_group_map             = "{\"Refdesk.Analytics\":\"group:default/analytics\"}"
    oauth_subject_claim         = "oid"
    oauth_tenant_id             = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    oauth_require_group_map     = true
  }

  assert {
    condition = tomap({
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env :
      env.name => env.value if startswith(env.name, "REFDESK_OAUTH_")
      }) == tomap({
      REFDESK_OAUTH_ISSUER            = var.oauth_issuer
      REFDESK_OAUTH_JWKS_URI          = var.oauth_jwks_uri
      REFDESK_OAUTH_AUDIENCE          = "11111111-2222-4333-8444-555555555555"
      REFDESK_OAUTH_RESOURCE          = "https://mcp.acme.example/mcp"
      REFDESK_OAUTH_AUTH_SERVERS      = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/oauth21/2026-08"
      REFDESK_OAUTH_ALGORITHMS        = "RS256"
      REFDESK_OAUTH_SCOPES            = "https://mcp.acme.example/mcp/mcp.access"
      REFDESK_OAUTH_REQUIRED_SCOPES   = "mcp.access"
      REFDESK_OAUTH_GROUPS_CLAIM      = "roles"
      REFDESK_OAUTH_GROUP_MAP         = var.oauth_group_map
      REFDESK_OAUTH_SUBJECT_CLAIM     = "oid"
      REFDESK_OAUTH_TENANT_ID         = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
      REFDESK_OAUTH_REQUIRE_GROUP_MAP = "true"
    })
    error_message = "An Entra profile must pass every direct-IdP setting, the application ID as audience and the explicit HTTPS resource."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_ALLOWED_HOSTS"
    ]) == "refdesk-123456789012.europe-west4.run.app,mcp.acme.example"
    error_message = "The Entra resource's custom domain must pass the gateway's Host check."
  }

  assert {
    condition = (
      google_project_iam_member.reader_job_user.role == "roles/bigquery.jobUser" &&
      toset(keys(google_bigquery_dataset_iam_member.approved_dataset_viewer)) == toset(["curated"]) &&
      length(google_secret_manager_secret_iam_member.reader_salt_access) == 1
    )
    error_message = "A direct IdP must not change the gateway reader's IAM."
  }
}

run "enable_okta_direct_oauth" {
  command = plan

  variables {
    oauth_issuer            = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9"
    oauth_jwks_uri          = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9/v1/keys"
    oauth_audience          = "https://mcp.acme.example/mcp"
    oauth_resource          = "https://mcp.acme.example/mcp"
    oauth_algorithms        = "RS256"
    oauth_scopes            = "mcp:read"
    oauth_required_scopes   = ["mcp:read"]
    oauth_group_map         = "{\"refdesk-analysts\":\"group:default/analytics\"}"
    oauth_require_group_map = true
  }

  assert {
    condition = tomap({
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env :
      env.name => env.value if startswith(env.name, "REFDESK_OAUTH_")
      }) == tomap({
      REFDESK_OAUTH_ISSUER            = var.oauth_issuer
      REFDESK_OAUTH_JWKS_URI          = var.oauth_jwks_uri
      REFDESK_OAUTH_AUDIENCE          = var.oauth_audience
      REFDESK_OAUTH_RESOURCE          = "https://mcp.acme.example/mcp"
      REFDESK_OAUTH_ALGORITHMS        = "RS256"
      REFDESK_OAUTH_SCOPES            = "mcp:read"
      REFDESK_OAUTH_REQUIRED_SCOPES   = "mcp:read"
      REFDESK_OAUTH_GROUP_MAP         = var.oauth_group_map
      REFDESK_OAUTH_REQUIRE_GROUP_MAP = "true"
    })
    error_message = "An Okta profile must advertise its public HTTPS URL as the resource and leave unset settings at the gateway's defaults."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_ALLOWED_HOSTS"
    ]) == "refdesk-123456789012.europe-west4.run.app,mcp.acme.example"
    error_message = "The Okta resource's public host must pass the gateway's Host check, or its requests get 421."
  }
}

run "never_copy_a_non_url_audience_into_the_resource" {
  command = plan

  variables {
    oauth_issuer   = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/v2.0"
    oauth_jwks_uri = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/discovery/v2.0/keys"
    oauth_audience = "11111111-2222-4333-8444-555555555555"
  }

  assert {
    condition = (
      !contains([for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.name], "REFDESK_OAUTH_RESOURCE") &&
      one([
        for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
        if env.name == "REFDESK_ALLOWED_HOSTS"
      ]) == "refdesk-123456789012.europe-west4.run.app"
    )
    error_message = "An application ID audience must not become the resource URL; Refdesk then derives it from the allowed Cloud Run host."
  }
}

run "reject_non_https_oauth_resource" {
  command = plan

  variables {
    oauth_issuer   = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/v2.0"
    oauth_jwks_uri = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/discovery/v2.0/keys"
    oauth_audience = "11111111-2222-4333-8444-555555555555"
    oauth_resource = "api://11111111-2222-4333-8444-555555555555"
  }

  expect_failures = [var.oauth_resource]
}

run "reject_plain_http_oauth_resource" {
  command = plan

  variables {
    oauth_resource = "http://mcp.acme.example/mcp"
  }

  expect_failures = [var.oauth_resource]
}

run "reject_advertised_offline_access" {
  command = plan

  variables {
    oauth_scopes = "mcp offline_access"
  }

  expect_failures = [var.oauth_scopes]
}

run "reject_comma_joined_scopes" {
  command = plan

  variables {
    # The gateway would split this into mcp and offline_access.
    oauth_scopes = "mcp,offline_access"
  }

  expect_failures = [var.oauth_scopes]
}

run "reject_oauth_url_ports_out_of_range" {
  command = plan

  variables {
    oauth_resource              = "https://mcp.acme.example:65536/mcp"
    oauth_authorization_servers = ["https://login.example.com:65536/tenant"]
  }

  expect_failures = [var.oauth_resource, var.oauth_authorization_servers]
}

run "reject_oauth_url_fragments" {
  command = plan

  variables {
    oauth_resource              = "https://mcp.acme.example/mcp#frag"
    oauth_authorization_servers = ["https://login.example.com/tenant#frag"]
  }

  expect_failures = [var.oauth_resource, var.oauth_authorization_servers]
}

# Brackets holding only hex digits and colons are not enough: the gateway parses the literal as an IPv6 address.
run "reject_malformed_bracketed_ipv6_urls" {
  command = plan

  variables {
    oauth_resource              = "https://[:::]/mcp"
    oauth_authorization_servers = ["https://login.example.com/tenant", "https://[1::2::3]/tenant"]
  }

  expect_failures = [var.oauth_resource, var.oauth_authorization_servers]
}

# Terraform's CIDR parser accepts a leading zero in an embedded IPv4 octet; the gateway does not.
run "reject_leading_zero_ipv4_octets_in_bracketed_ipv6_urls" {
  command = plan

  variables {
    oauth_resource              = "https://[::ffff:01.2.3.4]/mcp"
    oauth_authorization_servers = ["https://[::ffff:192.0.2.1]/tenant", "https://[64:ff9b::192.0.2.010]/tenant"]
  }

  expect_failures = [var.oauth_resource, var.oauth_authorization_servers]
}

run "accept_embedded_ipv4_in_bracketed_ipv6_urls" {
  command = plan

  variables {
    oauth_issuer                = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9"
    oauth_jwks_uri              = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9/v1/keys"
    oauth_audience              = "https://[::ffff:192.0.2.1]/mcp"
    oauth_resource              = "https://[::ffff:192.0.2.1]/mcp"
    oauth_authorization_servers = ["https://[::ffff:192.0.2.10]/tenant", "https://[64:ff9b::198.51.100.0]:8443/tenant"]
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_OAUTH_RESOURCE"
    ]) == "https://[::ffff:192.0.2.1]/mcp"
    error_message = "A resource with an embedded IPv4 address the gateway accepts must reach it unchanged."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_OAUTH_AUTH_SERVERS"
    ]) == "https://[::ffff:192.0.2.10]/tenant,https://[64:ff9b::198.51.100.0]:8443/tenant"
    error_message = "Authorization servers with embedded IPv4 addresses the gateway accepts must reach it unchanged."
  }
}

run "accept_bracketed_ipv6_and_boundary_port_urls" {
  command = plan

  variables {
    oauth_issuer                = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9"
    oauth_jwks_uri              = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9/v1/keys"
    oauth_audience              = "https://[2001:db8::1]:8443/mcp"
    oauth_resource              = "https://[2001:db8::1]:8443/mcp"
    oauth_authorization_servers = ["https://[2001:db8::2]/tenant", "https://[::1]/tenant", "https://login.example.com:65535/tenant"]
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_OAUTH_RESOURCE"
    ]) == "https://[2001:db8::1]:8443/mcp"
    error_message = "A bracketed IPv6 resource the gateway accepts must reach it unchanged."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_OAUTH_AUTH_SERVERS"
    ]) == "https://[2001:db8::2]/tenant,https://[::1]/tenant,https://login.example.com:65535/tenant"
    error_message = "Authorization servers with an IPv6 host or the highest port must reach the gateway unchanged."
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_ALLOWED_HOSTS"
    ]) == "refdesk-123456789012.europe-west4.run.app,[2001:db8::1]:8443"
    error_message = "The Host check must admit the IPv6 resource authority with its brackets and port, as the Host header carries them."
  }
}

run "reject_malformed_direct_idp_settings" {
  command = plan

  variables {
    oauth_authorization_servers = ["http://login.example.com/tenant"]
    oauth_required_scopes       = ["mcp.access,other"]
    oauth_subject_claim         = "email"
    oauth_tenant_id             = "tenant with spaces"
    oauth_groups_claim          = " "
  }

  expect_failures = [
    var.oauth_authorization_servers,
    var.oauth_required_scopes,
    var.oauth_subject_claim,
    var.oauth_tenant_id,
    var.oauth_groups_claim,
  ]
}

run "reject_required_group_map_without_a_map" {
  command = plan

  variables {
    oauth_issuer            = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9"
    oauth_jwks_uri          = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9/v1/keys"
    oauth_audience          = "https://mcp.acme.example/mcp"
    oauth_require_group_map = true
  }

  expect_failures = [google_cloud_run_v2_service.gateway]
}

run "reject_required_group_map_with_an_empty_map" {
  command = plan

  variables {
    oauth_issuer            = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9"
    oauth_jwks_uri          = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9/v1/keys"
    oauth_audience          = "https://mcp.acme.example/mcp"
    oauth_group_map         = "{}"
    oauth_require_group_map = true
  }

  expect_failures = [google_cloud_run_v2_service.gateway]
}

run "reject_entra_object_id_without_a_delegated_scope" {
  command = plan

  variables {
    oauth_issuer        = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/v2.0"
    oauth_jwks_uri      = "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/discovery/v2.0/keys"
    oauth_audience      = "11111111-2222-4333-8444-555555555555"
    oauth_resource      = "https://mcp.acme.example/mcp"
    oauth_subject_claim = "oid"
  }

  expect_failures = [google_cloud_run_v2_service.gateway]
}

run "reject_oauth_without_jwks_uri" {
  command = plan

  variables {
    oauth_issuer   = "https://mcp.acme.example"
    oauth_audience = "https://mcp.acme.example/mcp"
  }

  expect_failures = [google_cloud_run_v2_service.gateway]
}

run "reject_oauth_without_audience" {
  command = plan

  variables {
    oauth_issuer   = "https://mcp.acme.example"
    oauth_jwks_uri = "https://mcp.acme.example/.well-known/jwks.json"
  }

  expect_failures = [google_cloud_run_v2_service.gateway]
}

run "reject_inverted_gateway_scaling" {
  command = plan

  variables {
    min_instances = 4
    max_instances = 3
  }

  expect_failures = [google_cloud_run_v2_service.gateway]
}

run "skip_query_quotas_on_shared_project" {
  command = plan

  variables {
    billing_project_id  = var.data_project_id
    enable_query_quotas = false
  }

  assert {
    condition = (
      length(google_cloud_quotas_quota_preference.query_usage_per_day) == 0 &&
      length(google_cloud_quotas_quota_preference.query_usage_per_user_per_day) == 0
    )
    error_message = "Disabling query quotas must omit both preferences and allow a shared project."
  }
}

run "reject_query_quotas_on_shared_project" {
  command = plan

  variables {
    billing_project_id  = var.data_project_id
    enable_query_quotas = true
  }

  expect_failures = [
    google_cloud_quotas_quota_preference.query_usage_per_day,
    google_cloud_quotas_quota_preference.query_usage_per_user_per_day,
  ]
}

run "create_reverse_intelligence_views" {
  command = plan

  variables {
    create_ri_views = true
  }

  assert {
    condition = alltrue([
      for view in [
        one(google_bigquery_table.v_events),
        one(google_bigquery_table.v_feedback),
        one(google_bigquery_table.v_adoption_daily),
        one(google_bigquery_table.v_metric_and_table_gaps),
        one(google_bigquery_table.v_friction_sessions),
        one(google_bigquery_table.v_feedback_inbox),
        one(google_bigquery_table.v_recurring_queries),
        one(google_bigquery_table.v_feedback_requesters),
        one(google_bigquery_table.v_demand_clusters),
        ] : (
        view.project == var.billing_project_id &&
        !view.deletion_protection &&
        !one(view.view).use_legacy_sql &&
        one(view.view).query == output.reverse_intelligence_views_sql[view.table_id] &&
        !strcontains(one(view.view).query, "jsonPayload.")
      )
    ]) && length(output.reverse_intelligence_views_sql) == 9
    error_message = "All nine views must use the exported Standard SQL in the billing project without addressing optional payload columns directly."
  }

  assert {
    condition = (
      strcontains(one(one(google_bigquery_table.v_events).view).query, "QUALIFY ROW_NUMBER()") &&
      strcontains(one(one(google_bigquery_table.v_feedback).view).query, "QUALIFY ROW_NUMBER()")
    )
    error_message = "Base sink views must deduplicate at-least-once Cloud Logging deliveries by insertId."
  }

  assert {
    condition = alltrue([
      for field in ["cache_hit", "served_from", "slot_ms", "dry_run_bytes", "total_rows", "question_category"] :
      strcontains(one(one(google_bigquery_table.v_events).view).query, "JSON_VALUE(j, '$.${field}')")
    ])
    error_message = "v_events must extract the cache, query cost, row count, and question category fields."
  }

  assert {
    condition = (
      one(google_bigquery_table.v_recurring_queries).dataset_id == "mcp_telemetry" &&
      one(google_bigquery_table.v_recurring_queries).table_id == "v_recurring_queries" &&
      strcontains(one(one(google_bigquery_table.v_recurring_queries).view).query, "${var.billing_project_id}.mcp_telemetry.v_events")
    )
    error_message = "The recurring query view must read from v_events in the billing project's telemetry dataset."
  }

  assert {
    condition     = strcontains(output.reverse_intelligence_views_sql.v_recurring_queries, "COUNT(DISTINCT IF(NULLIF(actor_id, '') IS NULL, client, NULL)) AS shared_clients_28d")
    error_message = "Recurring queries must count distinct shared clients for events with a missing or empty actor ID."
  }

  assert {
    condition = (
      google_project_iam_member.reader_job_user.role == "roles/bigquery.jobUser" &&
      toset(keys(google_bigquery_dataset_iam_member.approved_dataset_viewer)) == toset(["curated"]) &&
      google_bigquery_dataset_iam_member.approved_dataset_viewer["curated"].role == "roles/bigquery.dataViewer" &&
      google_secret_manager_secret_iam_member.reader_keys_access.role == "roles/secretmanager.secretAccessor" &&
      length(google_secret_manager_secret_iam_member.reader_salt_access) == 0 &&
      length(google_bigquery_dataset_access.upstream_metadata_viewer) == 0
    )
    error_message = "Enabling managed views must preserve the gateway reader's existing BigQuery and Secret Manager access."
  }

  assert {
    condition     = strcontains(output.reverse_intelligence_views_sql.v_feedback, "NULLIF(JSON_VALUE(j, '$.requester_email'), '') AS requester_email")
    error_message = "v_feedback must extract requester_email and treat an empty address as NULL."
  }

  assert {
    condition = (
      one(google_bigquery_table.v_feedback_requesters).dataset_id == "mcp_feedback" &&
      one(google_bigquery_table.v_feedback_requesters).table_id == "v_feedback_requesters" &&
      startswith(
        replace(trimspace(output.reverse_intelligence_views_sql.v_feedback_requesters), "/\\s+/", " "),
        "SELECT feedback_id, requester_email, LOWER(TRIM(IFNULL(missing_entity, ''))) AS missing_entity, LOWER(TRIM(IFNULL(stuck_metric, ''))) AS stuck_metric, related_tables, follows_up, timestamp FROM "
      ) &&
      strcontains(output.reverse_intelligence_views_sql.v_feedback_requesters, "${var.billing_project_id}.mcp_feedback.v_feedback") &&
      strcontains(output.reverse_intelligence_views_sql.v_feedback_requesters, "WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY)") &&
      strcontains(
        replace(output.reverse_intelligence_views_sql.v_feedback_requesters, "/\\s+/", " "),
        "AND ( requester_email IS NOT NULL "
      ) &&
      strcontains(
        replace(output.reverse_intelligence_views_sql.v_feedback_requesters, "/\\s+/", " "),
        "OR feedback_id IN ( SELECT follows_up FROM `${var.billing_project_id}.mcp_feedback.v_feedback` WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY) AND follows_up IS NOT NULL ) )"
      )
    )
    error_message = "The requester view must expose only lookup fields for recent feedback with an email address, or that a later report follows up."
  }

  assert {
    condition = (
      one(google_bigquery_table.v_demand_clusters).dataset_id == "mcp_telemetry" &&
      one(google_bigquery_table.v_demand_clusters).table_id == "v_demand_clusters" &&
      !strcontains(lower(output.reverse_intelligence_views_sql.v_demand_clusters), "requester_email") &&
      !strcontains(lower(output.reverse_intelligence_views_sql.v_feedback_inbox), "requester_email")
    )
    error_message = "The demand clusters and feedback inbox must omit requester email addresses."
  }

  assert {
    condition = (
      strcontains(
        replace(output.reverse_intelligence_views_sql.v_demand_clusters, "/\\s+/", " "),
        "actors_28d AS distinct_actors_28d, shared_clients_28d,"
      ) &&
      !strcontains(output.reverse_intelligence_views_sql.v_demand_clusters, "IF(actors_28d = 0, 1, 0)")
    )
    error_message = "Query demand clusters must use the shared client count from recurring queries."
  }
}

run "authorize_view_dataset" {
  command = plan

  variables {
    authorized_dataset_grants = { upstream_ds = "curated" }
  }

  assert {
    condition = (
      length(google_bigquery_dataset_access.authorized_views_dataset) == 1 &&
      google_bigquery_dataset_access.authorized_views_dataset["upstream_ds"].project == var.data_project_id &&
      google_bigquery_dataset_access.authorized_views_dataset["upstream_ds"].dataset_id == "upstream_ds" &&
      one(one(google_bigquery_dataset_access.authorized_views_dataset["upstream_ds"].dataset).dataset).project_id == var.data_project_id &&
      one(one(google_bigquery_dataset_access.authorized_views_dataset["upstream_ds"].dataset).dataset).dataset_id == "curated" &&
      toset(one(google_bigquery_dataset_access.authorized_views_dataset["upstream_ds"].dataset).target_types) == toset(["VIEWS"])
    )
    error_message = "Only views in the target dataset must receive the upstream access grant in the data project."
  }

  assert {
    condition     = toset(keys(google_bigquery_dataset_iam_member.approved_dataset_viewer)) == toset(["curated"])
    error_message = "The reader SA must receive no direct upstream dataset grant."
  }

  assert {
    condition     = length(google_bigquery_dataset_access.upstream_metadata_viewer) == 0
    error_message = "Upstream metadata access must be disabled by default even when authorized views are configured."
  }
}

run "grant_upstream_metadata_access" {
  command = plan

  variables {
    authorized_dataset_grants      = { upstream_ds = "curated", upstream_other = "curated" }
    grant_upstream_metadata_viewer = true
  }

  assert {
    condition = (
      toset(keys(google_bigquery_dataset_access.upstream_metadata_viewer)) == toset(keys(var.authorized_dataset_grants)) &&
      alltrue([
        for dataset_id, grant in google_bigquery_dataset_access.upstream_metadata_viewer :
        grant.project == var.data_project_id && grant.dataset_id == dataset_id && grant.role == "roles/bigquery.metadataViewer"
      ]) &&
      toset(keys(google_bigquery_dataset_access.authorized_views_dataset)) == toset(keys(var.authorized_dataset_grants)) &&
      toset(keys(google_bigquery_dataset_iam_member.approved_dataset_viewer)) == toset(["curated"])
    )
    error_message = "The opt-in must grant only metadata access on the exact upstream datasets and keep their authorized view grants."
  }
}

run "grant_triage_metadata_access" {
  command = plan

  variables {
    grant_triage_metadata_viewer = true
  }

  assert {
    condition = (
      google_project_iam_member.triage_metadata_viewer["user:analyst@example.com"].project == var.data_project_id &&
      google_project_iam_member.triage_metadata_viewer["user:analyst@example.com"].role == "roles/bigquery.metadataViewer" &&
      google_project_iam_member.triage_metadata_viewer["user:analyst@example.com"].member == "user:analyst@example.com"
    )
    error_message = "Opted-in triage viewers must gain metadata access in the data project."
  }
}

run "automatic_secret_replication_by_default" {
  command = plan

  variables {
    oauth_issuer   = "https://mcp.acme.example"
    oauth_jwks_uri = "https://mcp.acme.example/.well-known/jwks.json"
    oauth_audience = "https://mcp.acme.example/mcp"
  }

  assert {
    condition = alltrue([
      for secret in [google_secret_manager_secret.gateway_keys, google_secret_manager_secret.actor_hash_salt[0]] : (
        length(one(secret.replication).auto) == 1 && length(one(secret.replication).user_managed) == 0
      )
    ])
    error_message = "With secret_replica_locations empty, both secrets must keep automatic replication."
  }
}

run "user_managed_secret_replication" {
  command = plan

  variables {
    oauth_issuer             = "https://mcp.acme.example"
    oauth_jwks_uri           = "https://mcp.acme.example/.well-known/jwks.json"
    oauth_audience           = "https://mcp.acme.example/mcp"
    secret_replica_locations = ["europe-west4", "europe-west1"]
  }

  assert {
    condition = alltrue([
      for secret in [google_secret_manager_secret.gateway_keys, google_secret_manager_secret.actor_hash_salt[0]] : (
        length(one(secret.replication).auto) == 0 &&
        [for replica in one(one(secret.replication).user_managed).replicas : replica.location] == ["europe-west4", "europe-west1"]
      )
    ])
    error_message = "Both secrets must use user-managed replication with exactly the configured replica locations."
  }
}

run "reject_duplicate_secret_replica_locations" {
  command = plan

  variables {
    secret_replica_locations = ["europe-west4", "europe-west4"]
  }

  expect_failures = [var.secret_replica_locations]
}

run "reject_empty_secret_replica_location" {
  command = plan

  variables {
    secret_replica_locations = [""]
  }

  expect_failures = [var.secret_replica_locations]
}

run "reject_multi_region_secret_replica_location" {
  command = plan

  variables {
    secret_replica_locations = ["EU"]
  }

  expect_failures = [var.secret_replica_locations]
}

run "reject_spaced_secret_replica_location" {
  command = plan

  variables {
    secret_replica_locations = ["europe west4"]
  }

  expect_failures = [var.secret_replica_locations]
}

run "pass_project_map_to_gateway" {
  command = plan

  variables {
    project_map = { "acme-prod" = "acme-dev", "acme-shared" = "acme-shared" }
  }

  assert {
    condition = one([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.value
      if env.name == "REFDESK_PROJECT_MAP"
    ]) == "{\"acme-prod\":\"acme-dev\",\"acme-shared\":\"acme-shared\"}"
    error_message = "A non-empty project_map must reach the gateway as REFDESK_PROJECT_MAP JSON."
  }
}

run "omit_empty_project_map" {
  command = plan

  assert {
    condition = !contains([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.name
    ], "REFDESK_PROJECT_MAP")
    error_message = "An empty project_map must not set REFDESK_PROJECT_MAP, so gateway.yaml's bigquery.project_map applies."
  }
}

run "reject_project_map_duplicate_targets" {
  command = plan

  variables {
    project_map = { "acme-prod" = "acme-dev", "acme-other" = "acme-dev" }
  }

  expect_failures = [var.project_map]
}

run "reject_project_map_case_only_duplicate_targets" {
  command = plan

  variables {
    project_map = { "acme-prod" = "acme-dev", "acme-other" = "ACME-DEV" }
  }

  expect_failures = [var.project_map]
}

run "reject_project_map_case_only_duplicate_sources" {
  command = plan

  variables {
    project_map = { "acme-prod" = "acme-dev", "ACME-PROD" = "acme-test" }
  }

  expect_failures = [var.project_map]
}

run "reject_chained_project_map" {
  command = plan

  variables {
    project_map = { "acme-prod" = "acme-dev", "acme-dev" = "acme-test" }
  }

  expect_failures = [var.project_map]
}

run "reject_swapped_project_map" {
  command = plan

  variables {
    project_map = { "acme-prod" = "acme-dev", "acme-dev" = "acme-prod" }
  }

  expect_failures = [var.project_map]
}

run "reject_identity_and_mapped_project_map" {
  command = plan

  variables {
    project_map = { "acme-prod" = "acme-prod", "acme-other" = "acme-prod" }
  }

  expect_failures = [var.project_map]
}

run "reject_invalid_project_map_ids" {
  command = plan

  variables {
    project_map = { "acme.prod" = "acme-dev", "acme-test" = "acme dev" }
  }

  expect_failures = [var.project_map]
}

run "null_secret_replica_locations_means_automatic_replication" {
  command = plan

  variables {
    oauth_issuer             = "https://mcp.acme.example"
    oauth_jwks_uri           = "https://mcp.acme.example/.well-known/jwks.json"
    oauth_audience           = "https://mcp.acme.example/mcp"
    secret_replica_locations = null
  }

  assert {
    condition = alltrue([
      for secret in [google_secret_manager_secret.gateway_keys, google_secret_manager_secret.actor_hash_salt[0]] : (
        length(one(secret.replication).auto) == 1 && length(one(secret.replication).user_managed) == 0
      )
    ])
    error_message = "secret_replica_locations = null must fall back to the default (automatic replication), not fail on iterating null."
  }
}

run "null_project_map_sets_no_environment_map" {
  command = plan

  variables {
    project_map = null
  }

  assert {
    condition = !contains([
      for env in one(one(google_cloud_run_v2_service.gateway[0].template).containers).env : env.name
    ], "REFDESK_PROJECT_MAP")
    error_message = "project_map = null must fall back to the default (no REFDESK_PROJECT_MAP), not fail on iterating null."
  }
}
