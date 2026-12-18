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

output "reverse_intelligence_views_sql" {
  value       = local.ri_views_sql
  description = "Telemetry, feedback and demand view queries. For manual creation, create v_events and v_feedback first, after both sink tables exist."
}
