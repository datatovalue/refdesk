SELECT
  DATE(timestamp) AS day,
  client,
  actor_id,
  sql_fingerprint,
  error_class,
  COUNT(*) AS failure_count,
  ANY_VALUE(reason) AS sample_reason
FROM `{billing_project}.{telemetry_dataset}.v_events`
WHERE event IN ('query_error', 'query_rejected', 'policy_denied')
  AND question_id IS NULL  -- get_question evidence is not demand
GROUP BY 1, 2, 3, 4, 5
HAVING failure_count >= 2
