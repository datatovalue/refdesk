SELECT
  DATE(timestamp) AS day,
  event,
  COALESCE(metric_query, table_name, denied_resource) AS requested_target,
  error_class,
  COUNT(*) AS attempts,
  COUNT(DISTINCT actor_id) AS unique_actors
FROM `{billing_project}.{telemetry_dataset}.v_events`
WHERE ((event IN ('table_inspect', 'metric_lookup') AND found = FALSE)
    OR event IN ('policy_denied', 'query_rejected', 'query_error'))
  AND question_id IS NULL  -- get_question evidence is not demand
GROUP BY 1, 2, 3, 4
