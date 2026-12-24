-- Every accepted answer the log sink exported, in every partition (answers to an open question never age out).
-- Export duplicates stay; v_question_answers_latest removes them. The startup __schema_init__ record is left out.
SELECT
  timestamp,
  JSON_VALUE(j, '$.answer_id') AS answer_id,
  JSON_VALUE(j, '$.question_id') AS question_id,
  JSON_VALUE(j, '$.question_revision') AS question_revision,
  JSON_VALUE(j, '$.question_digest_at_submit') AS question_digest_at_submit,
  JSON_VALUE(j, '$.choice_id') AS choice_id,
  JSON_VALUE(j, '$.choice_label_snapshot') AS choice_label_snapshot,
  JSON_VALUE(j, '$.explanation') AS explanation,
  NULLIF(JSON_VALUE(j, '$.self_reported_name'), '') AS self_reported_name,
  JSON_VALUE(j, '$.identity_basis') AS identity_basis,
  NULLIF(JSON_VALUE(j, '$.owner_token'), '') AS owner_token,
  NULLIF(JSON_VALUE(j, '$.requester_email'), '') AS requester_email,
  JSON_VALUE(j, '$.client') AS client,
  NULLIF(JSON_VALUE(j, '$.actor_id'), '') AS actor_id,
  JSON_VALUE_ARRAY(j, '$.actor_groups') AS actor_groups,
  NULLIF(JSON_VALUE(j, '$.rid'), '') AS rid,
  NULLIF(JSON_VALUE(j, '$.trace_id'), '') AS trace_id
FROM (
  SELECT timestamp, TO_JSON_STRING(jsonPayload) AS j
  FROM `{billing_project}.{questions_dataset}.run_googleapis_com_stdout`
)
WHERE JSON_VALUE(j, '$.event') = 'question_answer'
  AND JSON_VALUE(j, '$.answer_id') != '__schema_init__'
