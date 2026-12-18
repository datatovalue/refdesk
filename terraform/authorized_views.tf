resource "google_bigquery_dataset_access" "authorized_views_dataset" {
  for_each   = var.authorized_dataset_grants
  project    = var.data_project_id
  dataset_id = each.key

  dataset {
    dataset {
      project_id = var.data_project_id
      dataset_id = each.value
    }
    target_types = ["VIEWS"]
  }
}

# Use dataset access for both entries so updating the metadata grant preserves authorized views.
resource "google_bigquery_dataset_access" "upstream_metadata_viewer" {
  for_each      = var.grant_upstream_metadata_viewer ? var.authorized_dataset_grants : {}
  project       = var.data_project_id
  dataset_id    = each.key
  role          = "roles/bigquery.metadataViewer"
  user_by_email = google_service_account.mcp_reader.email
}
