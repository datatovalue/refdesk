SELECT
  DATE(timestamp) AS day,
  client,
  COUNT(DISTINCT actor_id) AS unique_actors,
  COUNTIF(event = 'query') AS queries_ok,
  COUNTIF(event IN ('query_rejected', 'query_error')) AS queries_failed,
  COUNTIF(event = 'policy_denied') AS policy_denials,
  ROUND(SUM(IF(event = 'query', bytes_billed, 0)) / POW(1024, 4) * 6.25, 4) AS est_usd,
  ROUND(AVG(IF(event = 'query', query_duration_ms, NULL))) AS avg_query_ms
FROM `{billing_project}.{telemetry_dataset}.v_events`
GROUP BY 1, 2
