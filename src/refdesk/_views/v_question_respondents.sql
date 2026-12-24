-- Maintainers only: the verified email of each respondent who has one (questions.requester_identity: email), with
-- their latest answer per question, for telling them how the question was resolved.
SELECT
  timestamp,
  question_id,
  requester_email,
  answer_id,
  question_revision,
  choice_id,
  identity_basis
FROM `{billing_project}.{questions_dataset}.v_question_answers_latest`
WHERE requester_email IS NOT NULL AND requester_email != ''
QUALIFY ROW_NUMBER() OVER (PARTITION BY question_id, requester_email ORDER BY timestamp DESC, answer_id DESC) = 1
