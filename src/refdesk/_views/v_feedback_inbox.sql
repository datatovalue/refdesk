SELECT
  timestamp,
  feedback_id,
  client,
  actor_id,
  kind,
  urgency,
  summary,
  missing_entity,
  stuck_metric,
  related_job_id,
  follows_up
FROM `{billing_project}.{feedback_dataset}.v_feedback`
ORDER BY timestamp DESC
