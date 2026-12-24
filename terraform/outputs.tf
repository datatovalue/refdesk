output "mcp_endpoint_url" {
  value       = "https://${local.gateway_host}/mcp"
  description = "Remote MCP Streamable HTTP URL for Claude / MCP clients."
}

output "reader_service_account_email" {
  value       = google_service_account.mcp_reader.email
  description = "Read-only service account email running the gateway."
}

output "telemetry_dataset" {
  value = "${var.billing_project_id}.${google_bigquery_dataset.mcp_telemetry.dataset_id}"
}

output "feedback_dataset" {
  value = "${var.billing_project_id}.${google_bigquery_dataset.mcp_feedback.dataset_id}"
}

output "questions_dataset" {
  value       = var.enable_questions ? "${var.billing_project_id}.${google_bigquery_dataset.mcp_questions[0].dataset_id}" : null
  description = "Private answers dataset (maintainers only); null without enable_questions."
}

output "questions_read_dataset" {
  value       = var.enable_questions ? "${var.billing_project_id}.${google_bigquery_dataset.mcp_questions_read[0].dataset_id}" : null
  description = "Dataset of v_question_answers_public, the one answers view the gateway reads; null without enable_questions."
}

output "question_views_sql" {
  value       = local.question_views_sql
  description = "Answers view queries. For manual creation, create them in order, authorize v_question_answers_public on mcp_questions and grant the gateway roles/bigquery.dataViewer on mcp_questions_read only."
}

output "reverse_intelligence_views_sql" {
  value       = local.ri_views_sql
  description = "Telemetry, feedback and demand view queries. For manual creation, create v_events and v_feedback first, after both sink tables exist."
}
