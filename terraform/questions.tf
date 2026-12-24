# Data-team questions: answers stored in client-owned BigQuery with zero BigQuery write IAM for the gateway.
#
# answer_question writes one JSON line to stdout (event "question_answer"); this log sink routes it into the private
# mcp_questions dataset. The gateway reads answers back only through mcp_questions_read.v_question_answers_public, a
# view authorized on mcp_questions, and holds roles/bigquery.dataViewer on mcp_questions_read alone: no role on
# mcp_questions and no write role anywhere. Keep both datasets out of the gateway's bigquery.allowed_datasets.
#
# Rollout: Stage 1 enable_questions = true (datasets, sink, grants), then deploy the gateway with questions.yaml (its
# startup __schema_init__ record makes the sink create the whole table), then Stage 2 create_question_views = true
# (the four views in views.tf and the authorized-view grant below).
#
# Every grant on mcp_questions is a google_bigquery_dataset_access entry. A google_bigquery_dataset_iam_member on it
# would drop the authorized view from the dataset's access list on a later apply.

locals {
  question_views_enabled = var.enable_questions && var.create_question_views
}

resource "google_bigquery_dataset" "mcp_questions" {
  count                      = var.enable_questions ? 1 : 0
  project                    = var.billing_project_id
  dataset_id                 = "mcp_questions"
  location                   = var.bq_location
  storage_billing_model      = "PHYSICAL"
  description                = "refdesk answers to data-team questions (dev.refdesk.question_answer.v1), private: maintainers only. The gateway reads them through mcp_questions_read.v_question_answers_public."
  delete_contents_on_destroy = false

  lifecycle {
    precondition {
      condition     = alltrue([for member in var.triage_viewers : can(regex("^(user|serviceAccount|group):[^:]+$", member))])
      error_message = "With enable_questions, every triage_viewers entry must start with user:, serviceAccount: or group: (BigQuery dataset access has no other member type for mcp_questions)."
    }
  }
}

resource "google_bigquery_dataset" "mcp_questions_read" {
  count                      = var.enable_questions ? 1 : 0
  project                    = var.billing_project_id
  dataset_id                 = "mcp_questions_read"
  location                   = var.bq_location
  storage_billing_model      = "PHYSICAL"
  description                = "refdesk v_question_answers_public, the one answers view the gateway reads (authorized on mcp_questions)."
  delete_contents_on_destroy = false
}

resource "google_logging_project_sink" "question_answers" {
  count       = var.enable_questions ? 1 : 0
  project     = var.billing_project_id
  name        = "${var.service_name}-questions-sink"
  destination = "bigquery.googleapis.com/projects/${var.billing_project_id}/datasets/${google_bigquery_dataset.mcp_questions[0].dataset_id}"
  filter = join(" AND ", [
    "resource.type=\"cloud_run_revision\"",
    "resource.labels.service_name=\"${var.service_name}\"",
    "jsonPayload.logger=\"refdesk\"",
    "jsonPayload.event=\"question_answer\"",
  ])
  unique_writer_identity = true

  bigquery_options {
    use_partitioned_tables = true
  }
}

resource "google_bigquery_dataset_access" "questions_sink_writer" {
  count         = var.enable_questions ? 1 : 0
  project       = var.billing_project_id
  dataset_id    = google_bigquery_dataset.mcp_questions[0].dataset_id
  role          = "WRITER"
  user_by_email = trimprefix(google_logging_project_sink.question_answers[0].writer_identity, "serviceAccount:")
}

resource "google_bigquery_dataset_access" "questions_triage_viewers" {
  for_each       = var.enable_questions ? var.triage_viewers : toset([])
  project        = var.billing_project_id
  dataset_id     = google_bigquery_dataset.mcp_questions[0].dataset_id
  role           = "READER"
  user_by_email  = startswith(each.value, "group:") ? null : trimprefix(trimprefix(each.value, "user:"), "serviceAccount:")
  group_by_email = startswith(each.value, "group:") ? trimprefix(each.value, "group:") : null
}

resource "google_bigquery_dataset_access" "questions_public_view" {
  count      = local.question_views_enabled ? 1 : 0
  project    = var.billing_project_id
  dataset_id = google_bigquery_dataset.mcp_questions[0].dataset_id

  view {
    project_id = var.billing_project_id
    dataset_id = google_bigquery_dataset.mcp_questions_read[0].dataset_id
    table_id   = google_bigquery_table.v_question_answers_public[0].table_id
  }
}

# The gateway's only questions grant: read on the dataset holding v_question_answers_public. Granted in Stage 1, so a
# missing view reads as "not found" (Stage 2 pending) rather than "access denied" in refdesk verify-isolation.
resource "google_bigquery_dataset_iam_member" "questions_read_gateway_viewer" {
  count      = var.enable_questions ? 1 : 0
  project    = var.billing_project_id
  dataset_id = google_bigquery_dataset.mcp_questions_read[0].dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = "serviceAccount:${google_service_account.mcp_reader.email}"
}
