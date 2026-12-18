# Tier 0 Zero-Egress Feedback Pointer Alert:
# Fires whenever a user approves `report_feedback`, carrying ONLY non-sensitive routing labels
# (feedback kind, urgency, project) — NEVER summary text, SQL, or warehouse data.

resource "google_logging_metric" "feedback_submitted" {
  project     = var.billing_project_id
  name        = "${replace(var.service_name, "-", "_")}_feedback_submitted"
  description = "Counts structured feedback submissions from refdesk without exporting payload text."
  filter = join(" AND ", [
    "resource.type=\"cloud_run_revision\"",
    "resource.labels.service_name=\"${var.service_name}\"",
    "jsonPayload.logger=\"refdesk\"",
    "jsonPayload.event=\"feedback\"",
  ])

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    labels {
      key        = "kind"
      value_type = "STRING"
    }
    labels {
      key        = "urgency"
      value_type = "STRING"
    }
  }

  label_extractors = {
    kind    = "EXTRACT(jsonPayload.kind)"
    urgency = "EXTRACT(jsonPayload.urgency)"
  }

  depends_on = [google_project_service.billing_apis]
}

resource "google_monitoring_alert_policy" "feedback_pointer_alert" {
  count        = length(var.alert_emails) == 0 ? 0 : 1
  project      = var.billing_project_id
  display_name = "refdesk: New user+agent feedback (${var.billing_project_id})"
  combiner     = "OR"

  conditions {
    display_name = "Structured feedback logged in client GCP"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.feedback_submitted.name}\" AND resource.type=\"cloud_run_revision\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_DELTA"
      }
    }
  }

  documentation {
    mime_type = "text/markdown"
    content   = "New MCP feedback recorded inside `${var.billing_project_id}.mcp_feedback`. Zero client text was exported in this alert. Inspect in-place or run `refdesk synth-ticket --config gateway.yaml --latest --live-bq`."
  }

  alert_strategy {
    auto_close = "1800s"
  }

  notification_channels = sort([
    for ch in google_monitoring_notification_channel.alert_email : ch.id
  ])

  depends_on = [google_logging_metric.feedback_submitted]
}

resource "google_monitoring_alert_policy" "sink_export_errors" {
  count        = length(var.alert_emails) == 0 ? 0 : 1
  project      = var.billing_project_id
  display_name = "refdesk: Log sink export failures (${var.billing_project_id})"
  combiner     = "OR"

  conditions {
    display_name = "Refdesk BigQuery sink failed to export log entries"
    condition_threshold {
      filter = join(" AND ", [
        "metric.type=\"logging.googleapis.com/exports/error_count\"",
        "resource.type=\"logging_sink\"",
        "resource.labels.project_id=\"${var.billing_project_id}\"",
        "(resource.labels.name=\"${google_logging_project_sink.telemetry_events.name}\" OR resource.labels.name=\"${google_logging_project_sink.feedback_events.name}\")",
      ])
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_DELTA"
      }
    }
  }

  alert_strategy {
    auto_close = "1800s"
  }

  notification_channels = sort([
    for ch in google_monitoring_notification_channel.alert_email : ch.id
  ])
}
