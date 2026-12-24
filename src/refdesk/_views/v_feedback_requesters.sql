-- Reports of the last 180 days that carry a requester email, each with the cluster_key v_demand_clusters gives
-- it. A follow-up is keyed by its root report as there (same CTEs and rules; tests/test_spec.py checks they
-- match), so the notifier needs no other report: reports without an email are never returned.
WITH fb_all AS (
  SELECT
    timestamp, feedback_id, requester_email, stuck_metric, related_tables,
    IF(REGEXP_CONTAINS(IFNULL(follows_up, ''), r'^fb_[0-9a-f]{12,32}$'), follows_up, NULL) AS follows_up,
    LOWER(TRIM(IFNULL(missing_entity, ''))) AS entity,
    TRIM(REGEXP_REPLACE(LOWER(IFNULL(stuck_metric, '')), r'[^a-z0-9]+', '_'), '_') AS metric_slug,
    IF(ARRAY_LENGTH(related_tables) = 1, COALESCE(
      REGEXP_EXTRACT(LOWER(TRIM(related_tables[SAFE_OFFSET(0)])), r'^(?:[a-z0-9-]+\.)?([a-z0-9_]+\.[a-z0-9_]+)$'),
      REGEXP_EXTRACT(LOWER(TRIM(related_tables[SAFE_OFFSET(0)])), r'^`(?:[a-z0-9-]+\.)?([a-z0-9_]+\.[a-z0-9_]+)`$')
    ), NULL) AS rel_table
  FROM `{billing_project}.{feedback_dataset}.v_feedback`
  WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY)
),
fb_keyed AS (
  SELECT *,
    COALESCE(
      REGEXP_EXTRACT(entity, r'^(?:[a-z0-9-]+\.)?([a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+)$'),
      IF(rel_table IS NOT NULL AND REGEXP_CONTAINS(entity, r'^[a-z_][a-z0-9_]*$'), CONCAT(rel_table, '.', entity), NULL)
    ) AS col_ref,
    TRIM(REGEXP_REPLACE(entity, r'[^a-z0-9]+', '_'), '_') AS entity_slug
  FROM fb_all
),
fb_own AS (
  SELECT *,
    CASE
      WHEN col_ref IS NOT NULL THEN CONCAT('column:', col_ref)
      WHEN metric_slug != ''   THEN CONCAT('metric:', metric_slug)
      WHEN entity_slug != ''   THEN CONCAT('entity:', entity_slug)
      ELSE CONCAT('feedback:', feedback_id)
    END AS own_key
  FROM fb_keyed
),
fb_parent AS (
  SELECT feedback_id, follows_up, own_key
  FROM fb_own
  WHERE feedback_id IS NOT NULL
  QUALIFY ROW_NUMBER() OVER (PARTITION BY feedback_id ORDER BY timestamp DESC, own_key) = 1
),
fb_linked AS (
  SELECT r.*,
    p1.feedback_id AS p1_id, p1.follows_up AS p1_up, p1.own_key AS p1_key,
    p2.feedback_id AS p2_id, p2.follows_up AS p2_up, p2.own_key AS p2_key,
    p3.feedback_id AS p3_id, p3.own_key AS p3_key,
    COALESCE(
      r.follows_up = r.feedback_id
      OR p1.follows_up IN (r.feedback_id, r.follows_up)
      OR p2.follows_up IN (r.feedback_id, r.follows_up, p1.follows_up)
      OR p3.follows_up IN (r.feedback_id, r.follows_up, p1.follows_up, p2.follows_up),
      FALSE
    ) AS cyclic
  FROM fb_own AS r
  LEFT JOIN fb_parent AS p1 ON p1.feedback_id = r.follows_up
  LEFT JOIN fb_parent AS p2 ON p2.feedback_id = p1.follows_up
  LEFT JOIN fb_parent AS p3 ON p3.feedback_id = p2.follows_up
  WHERE r.requester_email IS NOT NULL
),
fb_rooted AS (
  SELECT *,
    CASE
      WHEN follows_up IS NULL OR cyclic THEN CAST(NULL AS STRING)
      WHEN p1_id IS NULL OR p1_up IS NULL THEN follows_up
      WHEN p2_id IS NULL OR p2_up IS NULL THEN p1_up
      ELSE p2_up
    END AS root_feedback_id
  FROM fb_linked
),
fb AS (
  SELECT *,
    CASE
      WHEN root_feedback_id IS NULL THEN own_key
      WHEN root_feedback_id = p1_id THEN p1_key
      WHEN root_feedback_id = p2_id THEN p2_key
      WHEN root_feedback_id = p3_id THEN p3_key
      WHEN own_key LIKE 'feedback:%' THEN CONCAT('feedback:', root_feedback_id)
      ELSE own_key
    END AS natural_key
  FROM fb_rooted
)
SELECT
  feedback_id,
  requester_email,
  entity AS missing_entity,
  LOWER(TRIM(IFNULL(stuck_metric, ''))) AS stuck_metric,
  related_tables,
  follows_up,
  timestamp,
  CONCAT('dc_', SUBSTR(TO_HEX(SHA256(natural_key)), 1, 16)) AS cluster_key
FROM fb
