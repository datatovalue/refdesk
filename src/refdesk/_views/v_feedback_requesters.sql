SELECT
  feedback_id,
  requester_email,
  LOWER(TRIM(IFNULL(missing_entity, ''))) AS missing_entity,
  LOWER(TRIM(IFNULL(stuck_metric, ''))) AS stuck_metric,
  related_tables,
  follows_up,
  timestamp
FROM `{billing_project}.{feedback_dataset}.v_feedback`
WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY)
  AND (
    requester_email IS NOT NULL
    -- A report that a later report follows up, with or without an address: the notifier walks follow-up
    -- chains to their root report, as v_demand_clusters does.
    OR feedback_id IN (
      SELECT follows_up
      FROM `{billing_project}.{feedback_dataset}.v_feedback`
      WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY)
        AND follows_up IS NOT NULL
    )
  )
