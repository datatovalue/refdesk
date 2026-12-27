# Zero-write-IAM Telemetry & Feedback storage in client-owned BigQuery.
# The gateway only writes structured JSON lines to stdout; these two Cloud Logging sinks
# route events into partitioned BigQuery datasets using their own unique writer identities.

resource "google_bigquery_dataset" "mcp_telemetry" {
  project                    = var.billing_project_id
  dataset_id                 = "mcp_telemetry"
  location                   = var.bq_location
  storage_billing_model      = "PHYSICAL"
  description                = "refdesk telemetry logs (requests, queries, errors, table/metric misses, policy denials)."
  delete_contents_on_destroy = false
}

resource "google_bigquery_dataset" "mcp_feedback" {
  project                    = var.billing_project_id
  dataset_id                 = "mcp_feedback"
  location                   = var.bq_location
  storage_billing_model      = "PHYSICAL"
  description                = "refdesk structured user+agent feedback CloudEvents (dev.refdesk.feedback.v1). 100% client-resident."
  delete_contents_on_destroy = false
}

resource "google_logging_project_sink" "telemetry_events" {
  project     = var.billing_project_id
  name        = "${var.service_name}-telemetry-sink"
  destination = "bigquery.googleapis.com/projects/${var.billing_project_id}/datasets/${google_bigquery_dataset.mcp_telemetry.dataset_id}"
  filter = join(" AND ", [
    "resource.type=\"cloud_run_revision\"",
    "resource.labels.service_name=\"${var.service_name}\"",
    "jsonPayload.logger=\"refdesk\"",
    "jsonPayload.event=(\"request_received\" OR \"request\" OR \"table_inspect\" OR \"metric_lookup\" OR \"concept_lookup\" OR \"policy_denied\" OR \"query\" OR \"query_rejected\" OR \"query_error\" OR \"source_status_check\")",
  ])
  unique_writer_identity = true

  bigquery_options {
    use_partitioned_tables = true
  }
}

resource "google_logging_project_sink" "feedback_events" {
  project     = var.billing_project_id
  name        = "${var.service_name}-feedback-sink"
  destination = "bigquery.googleapis.com/projects/${var.billing_project_id}/datasets/${google_bigquery_dataset.mcp_feedback.dataset_id}"
  filter = join(" AND ", [
    "resource.type=\"cloud_run_revision\"",
    "resource.labels.service_name=\"${var.service_name}\"",
    "jsonPayload.logger=\"refdesk\"",
    "jsonPayload.event=\"feedback\"",
  ])
  unique_writer_identity = true

  bigquery_options {
    use_partitioned_tables = true
  }
}

resource "google_bigquery_dataset_iam_member" "telemetry_sink_writer" {
  project    = var.billing_project_id
  dataset_id = google_bigquery_dataset.mcp_telemetry.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = google_logging_project_sink.telemetry_events.writer_identity
}

resource "google_bigquery_dataset_iam_member" "feedback_sink_writer" {
  project    = var.billing_project_id
  dataset_id = google_bigquery_dataset.mcp_feedback.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = google_logging_project_sink.feedback_events.writer_identity
}

resource "google_bigquery_dataset_iam_member" "telemetry_triage_viewers" {
  for_each   = var.triage_viewers
  project    = var.billing_project_id
  dataset_id = google_bigquery_dataset.mcp_telemetry.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = each.value
}

resource "google_bigquery_dataset_iam_member" "feedback_triage_viewers" {
  for_each   = var.triage_viewers
  project    = var.billing_project_id
  dataset_id = google_bigquery_dataset.mcp_feedback.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = each.value
}
