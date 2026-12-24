-- The answers that count: one row per answer_id (export duplicates removed), then an OAuth caller's newest answer
-- per question replaces its earlier ones (latest timestamp, then answer_id). Shared-key and anonymous answers are
-- append-only: every one stays, so nobody on a shared key can replace a colleague's answer.
SELECT *
FROM (
  SELECT *
  FROM `{billing_project}.{questions_dataset}.v_question_answers`
  QUALIFY ROW_NUMBER() OVER (PARTITION BY answer_id ORDER BY timestamp DESC) = 1
)
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY question_id, IF(identity_basis = 'oauth' AND actor_id IS NOT NULL, actor_id, answer_id)
  ORDER BY timestamp DESC, answer_id DESC
) = 1
