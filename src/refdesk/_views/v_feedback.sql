SELECT
  timestamp,
  JSON_VALUE(j, '$.feedback_id') AS feedback_id,
  JSON_VALUE(j, '$.kind') AS kind,
  JSON_VALUE(j, '$.urgency') AS urgency,
  NULLIF(JSON_VALUE(j, '$.impact'), '') AS impact,
  NULLIF(JSON_VALUE(j, '$.goal'), '') AS goal,
  JSON_VALUE(j, '$.summary') AS summary,
  NULLIF(JSON_VALUE(j, '$.missing_entity'), '') AS missing_entity,
  NULLIF(JSON_VALUE(j, '$.stuck_metric'), '') AS stuck_metric,
  NULLIF(JSON_VALUE(j, '$.requester_email'), '') AS requester_email,
  NULLIF(JSON_VALUE(j, '$.expected_vs_actual'), '') AS expected_vs_actual,
  JSON_VALUE_ARRAY(j, '$.related_tables') AS related_tables,
  NULLIF(JSON_VALUE(j, '$.related_job_id'), '') AS related_job_id,
  NULLIF(JSON_VALUE(j, '$.suggested_grain'), '') AS suggested_grain,
  JSON_VALUE(j, '$.client') AS client,
  NULLIF(JSON_VALUE(j, '$.actor_id'), '') AS actor_id,
  JSON_VALUE_ARRAY(j, '$.actor_groups') AS actor_groups,
  NULLIF(JSON_VALUE(j, '$.rid'), '') AS rid,
  NULLIF(JSON_VALUE(j, '$.trace_id'), '') AS trace_id,
  NULLIF(JSON_VALUE(j, '$.follows_up'), '') AS follows_up
FROM (
  SELECT timestamp, TO_JSON_STRING(jsonPayload) AS j
  FROM `{billing_project}.{feedback_dataset}.run_googleapis_com_stdout`
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY COALESCE(insertId, TO_JSON_STRING(STRUCT(timestamp, jsonPayload)))
    ORDER BY receiveTimestamp DESC
  ) = 1
)
WHERE JSON_VALUE(j, '$.event') = 'feedback'
