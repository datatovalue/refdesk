SELECT
  timestamp,
  JSON_VALUE(j, '$.event') AS event,
  JSON_VALUE(j, '$.client') AS client,
  JSON_VALUE(j, '$.actor_id') AS actor_id,
  JSON_VALUE(j, '$.tool') AS tool,
  JSON_VALUE(j, '$.rid') AS rid,
  JSON_VALUE(j, '$.trace_id') AS trace_id,
  JSON_VALUE(j, '$.sql_fingerprint') AS sql_fingerprint,
  JSON_VALUE(j, '$.error_class') AS error_class,
  JSON_VALUE(j, '$.policy_rule') AS policy_rule,
  JSON_VALUE(j, '$.denied_resource') AS denied_resource,
  JSON_VALUE(j, '$.metric_query') AS metric_query,
  JSON_VALUE(j, '$.table') AS table_name,
  SAFE_CAST(JSON_VALUE(j, '$.found') AS BOOL) AS found,
  JSON_VALUE(j, '$.job_id') AS job_id,
  SAFE_CAST(JSON_VALUE(j, '$.bytes_billed') AS FLOAT64) AS bytes_billed,
  SAFE_CAST(JSON_VALUE(j, '$.query_duration_ms') AS FLOAT64) AS query_duration_ms,
  SAFE_CAST(JSON_VALUE(j, '$.rows_returned') AS INT64) AS rows_returned,
  SAFE_CAST(JSON_VALUE(j, '$.truncated') AS BOOL) AS truncated,
  JSON_VALUE(j, '$.truncated_reason') AS truncated_reason,
  SAFE_CAST(JSON_VALUE(j, '$.empty_result') AS BOOL) AS empty_result,
  JSON_VALUE_ARRAY(j, '$.referenced_tables') AS referenced_tables,
  JSON_VALUE(j, '$.reason') AS reason,
  JSON_VALUE(j, '$.sql') AS refused_sql,
  SAFE_CAST(JSON_VALUE(j, '$.cache_hit') AS BOOL) AS cache_hit,
  JSON_VALUE(j, '$.served_from') AS served_from,
  SAFE_CAST(JSON_VALUE(j, '$.slot_ms') AS INT64) AS slot_ms,
  SAFE_CAST(JSON_VALUE(j, '$.dry_run_bytes') AS INT64) AS dry_run_bytes,
  SAFE_CAST(JSON_VALUE(j, '$.total_rows') AS INT64) AS total_rows,
  JSON_VALUE(j, '$.question_category') AS question_category,
  NULLIF(JSON_VALUE(j, '$.question_id'), '') AS question_id
FROM (
  SELECT timestamp, TO_JSON_STRING(jsonPayload) AS j
  FROM `{billing_project}.{telemetry_dataset}.run_googleapis_com_stdout`
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY COALESCE(insertId, TO_JSON_STRING(STRUCT(timestamp, jsonPayload)))
    ORDER BY receiveTimestamp DESC
  ) = 1
)
