SELECT
  feedback_id,
  requester_email,
  LOWER(TRIM(IFNULL(missing_entity, ''))) AS missing_entity,
  LOWER(TRIM(IFNULL(stuck_metric, ''))) AS stuck_metric,
  related_tables,
  timestamp
FROM `{billing_project}.{feedback_dataset}.v_feedback`
WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY)
  AND requester_email IS NOT NULL
