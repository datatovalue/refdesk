# Monthly budget alerts & email notification channels (used by both budget + Tier 0 feedback alerts).

resource "google_monitoring_notification_channel" "alert_email" {
  for_each     = toset(var.alert_emails)
  project      = var.billing_project_id
  display_name = "refdesk alert: ${each.value}"
  type         = "email"

  labels = {
    email_address = each.value
  }

  depends_on = [google_project_service.billing_apis]
}

resource "google_billing_budget" "mcp_monthly" {
  count           = var.billing_account_id == "" ? 0 : 1
  billing_account = var.billing_account_id
  display_name    = "${var.service_name} monthly budget (${var.billing_project_id})"

  budget_filter {
    projects = ["projects/${data.google_project.billing.number}"]
  }

  amount {
    specified_amount {
      currency_code = var.budget_currency_code
      units         = tostring(var.monthly_budget_usd)
    }
  }

  threshold_rules {
    threshold_percent = 0.8
  }

  threshold_rules {
    threshold_percent = 1.0
  }

  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "FORECASTED_SPEND"
  }

  all_updates_rule {
    monitoring_notification_channels = sort([
      for ch in google_monitoring_notification_channel.alert_email : ch.id
    ])
    disable_default_iam_recipients = true
  }
}
