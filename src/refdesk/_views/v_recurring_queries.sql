SELECT
  client,
  sql_fingerprint,
  COUNT(*) AS runs_28d,
  COUNT(DISTINCT NULLIF(actor_id, '')) AS actors_28d,
  COUNT(DISTINCT IF(NULLIF(actor_id, '') IS NULL, client, NULL)) AS shared_clients_28d,
  COUNT(DISTINCT DATE(timestamp)) AS active_days_28d,
  MIN(timestamp) AS first_seen,
  MAX(timestamp) AS last_seen,
  ARRAY_AGG(job_id IGNORE NULLS ORDER BY timestamp DESC LIMIT 1)[SAFE_OFFSET(0)] AS sample_job_id,
  ANY_VALUE(referenced_tables) AS referenced_tables,
  ROUND(SUM(COALESCE(bytes_billed, 0)) / POW(1024, 4) * 6.25, 4) AS est_usd_28d,
  APPROX_QUANTILES(query_duration_ms, 100)[OFFSET(95)] AS p95_ms,
  ROUND(AVG(IF(cache_hit, 1, 0)), 3) AS cache_hit_rate,
  ROUND(AVG(IF(truncated, 1, 0)), 3) AS truncation_rate,
  ROUND(AVG(IF(empty_result, 1, 0)), 3) AS empty_rate
FROM `{billing_project}.{telemetry_dataset}.v_events`
WHERE event = 'query'
  AND question_id IS NULL  -- get_question evidence is not demand
  AND NULLIF(sql_fingerprint, '') IS NOT NULL
  AND timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 28 DAY)
GROUP BY client, sql_fingerprint
HAVING active_days_28d >= 3 OR actors_28d >= 2
