# Hard daily BigQuery query-bytes ceilings via Cloud Quotas API.
# Cloud Quotas API takes MiB (GiB * 1024).

resource "google_cloud_quotas_quota_preference" "query_usage_per_user_per_day" {
  count                = var.enable_query_quotas ? 1 : 0
  provider             = google-beta
  parent               = "projects/${var.billing_project_id}"
  name                 = "refdesk-query-usage-per-user-per-day"
  service              = "bigquery.googleapis.com"
  quota_id             = "QueryUsagePerUserPerDay"
  ignore_safety_checks = "QUOTA_DECREASE_PERCENTAGE_TOO_HIGH"
  justification        = "Hard daily BigQuery query-bytes ceiling per user/SA for refdesk."

  quota_config {
    preferred_value = tostring(var.query_quota_gib_per_user_per_day * 1024)
  }

  lifecycle {
    precondition {
      condition     = var.billing_project_id != var.data_project_id
      error_message = "Refusing to set project-wide BigQuery query quotas when billing_project_id == data_project_id (would throttle production workloads). Use a dedicated billing project or set enable_query_quotas = false."
    }
  }

  depends_on = [google_project_service.billing_apis]
}

resource "google_cloud_quotas_quota_preference" "query_usage_per_day" {
  count                = var.enable_query_quotas ? 1 : 0
  provider             = google-beta
  parent               = "projects/${var.billing_project_id}"
  name                 = "refdesk-query-usage-per-day"
  service              = "bigquery.googleapis.com"
  quota_id             = "QueryUsagePerDay"
  ignore_safety_checks = "QUOTA_DECREASE_PERCENTAGE_TOO_HIGH"
  justification        = "Hard daily BigQuery query-bytes ceiling for the refdesk billing project."

  quota_config {
    preferred_value = tostring(var.query_quota_gib_per_project_per_day * 1024)
  }

  lifecycle {
    precondition {
      condition     = var.billing_project_id != var.data_project_id
      error_message = "Refusing to set project-wide BigQuery query quotas when billing_project_id == data_project_id (would throttle production workloads). Use a dedicated billing project or set enable_query_quotas = false."
    }
  }

  depends_on = [google_project_service.billing_apis]
}
