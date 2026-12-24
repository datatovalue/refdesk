-- The one view the gateway reads, authorized on the private answers dataset. It reads the raw sink table directly
-- (one authorization hop), leaves out __schema_init__, keeps one row per answer_id and an OAuth caller's newest
-- answer per question (keyed by its per-question owner_token), and keeps every shared-key and anonymous answer. It
-- projects no email, actor or group column, and only OAuth answers keep their explanation: the
-- gateway returns that to its author alone.
SELECT
  timestamp,
  answer_id,
  question_id,
  question_revision,
  question_digest_at_submit,
  choice_id,
  choice_label_snapshot,
  self_reported_name,
  identity_basis,
  owner_token,
  IF(identity_basis = 'oauth', explanation, NULL) AS explanation
FROM (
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
    NULLIF(JSON_VALUE(j, '$.owner_token'), '') AS owner_token
  FROM (
    SELECT timestamp, TO_JSON_STRING(jsonPayload) AS j
    FROM `{billing_project}.{questions_dataset}.run_googleapis_com_stdout`
  )
  WHERE JSON_VALUE(j, '$.event') = 'question_answer'
    AND JSON_VALUE(j, '$.answer_id') != '__schema_init__'
  QUALIFY ROW_NUMBER() OVER (PARTITION BY JSON_VALUE(j, '$.answer_id') ORDER BY timestamp DESC) = 1
)
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY question_id, IF(identity_basis = 'oauth' AND owner_token IS NOT NULL, owner_token, answer_id)
  ORDER BY timestamp DESC, answer_id DESC
) = 1
