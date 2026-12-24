-- Reports of the last 180 days, keyed: a follow-up's root report is looked up this far back.
WITH fb_all AS (
  SELECT
    timestamp, feedback_id, client, NULLIF(actor_id, '') AS actor_id, kind, urgency, impact, summary,
    IF(REGEXP_CONTAINS(IFNULL(follows_up, ''), r'^fb_[0-9a-f]{12,32}$'), follows_up, NULL) AS follows_up,
    LOWER(TRIM(IFNULL(missing_entity, ''))) AS entity,
    TRIM(REGEXP_REPLACE(LOWER(IFNULL(stuck_metric, '')), r'[^a-z0-9]+', '_'), '_') AS metric_slug,
    -- `dataset.table` of a report's only related table (plain or in one enclosing backtick pair). Duplicate and
    -- invalid entries count toward the length, so two or more tables never pick one.
    IF(ARRAY_LENGTH(related_tables) = 1, COALESCE(
      REGEXP_EXTRACT(LOWER(TRIM(related_tables[SAFE_OFFSET(0)])), r'^(?:[a-z0-9-]+\.)?([a-z0-9_]+\.[a-z0-9_]+)$'),
      REGEXP_EXTRACT(LOWER(TRIM(related_tables[SAFE_OFFSET(0)])), r'^`(?:[a-z0-9-]+\.)?([a-z0-9_]+\.[a-z0-9_]+)`$')
    ), NULL) AS rel_table
  FROM `{billing_project}.{feedback_dataset}.v_feedback`
  WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 180 DAY)
),
fb_keyed AS (
  SELECT *,
    -- An explicit `dataset.table.column` wins; a bare column name is qualified by the only related table.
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
-- A follow-up joins its root report's cluster: up to 3 hops along `follows_up`; a chain that revisits a report
-- is a loop, and its reports count as unlinked.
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
  WHERE r.timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 28 DAY)
),
fb_rooted AS (
  SELECT *,
    -- The root report's id: the last report the chain reaches, or the first id it cannot find.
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
    -- A follow-up takes its root report key. When the root is not in the last 180 days, it keeps its own key,
    -- or gets `feedback:<root id>` when it has none.
    CASE
      WHEN root_feedback_id IS NULL THEN own_key
      WHEN root_feedback_id = p1_id THEN p1_key
      WHEN root_feedback_id = p2_id THEN p2_key
      WHEN root_feedback_id = p3_id THEN p3_key
      WHEN own_key LIKE 'feedback:%' THEN CONCAT('feedback:', root_feedback_id)
      ELSE own_key
    END AS natural_key,
    -- The reports found along the chain up to its root, root included.
    IF(root_feedback_id IS NOT NULL, p1_id, NULL) AS anc1_id,
    IF(root_feedback_id IS NOT NULL AND root_feedback_id != follows_up, p2_id, NULL) AS anc2_id,
    IF(root_feedback_id IS NOT NULL AND root_feedback_id NOT IN (follows_up, p1_up), p3_id, NULL) AS anc3_id
  FROM fb_rooted
),
signals AS (
  SELECT
    natural_key, 'feedback' AS source, timestamp, client, actor_id, feedback_id,
    -- One request per root report: a root and its follow-ups count once.
    COALESCE(root_feedback_id, feedback_id) AS request_id,
    kind, urgency, impact, summary
  FROM fb
  UNION ALL
  SELECT
    CONCAT('column:', LOWER(denied_resource)),
    'denial', timestamp, client, NULLIF(actor_id, ''),
    CAST(NULL AS STRING), CAST(NULL AS STRING),
    CAST(NULL AS STRING), CAST(NULL AS STRING), CAST(NULL AS STRING), CAST(NULL AS STRING)
  FROM `{billing_project}.{telemetry_dataset}.v_events`
  WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 28 DAY)
    AND event = 'policy_denied'
    AND policy_rule = 'contract.uncontracted_column'
    AND question_id IS NULL
    AND REGEXP_CONTAINS(LOWER(denied_resource), r'^[a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+$')   -- drops "dataset.*"
),
-- Every report of a cluster, and every report a follow-up reached on its chain, even when older than 28 days.
linked_ids AS (
  SELECT natural_key, ARRAY_AGG(DISTINCT id ORDER BY id LIMIT 50) AS feedback_ids
  FROM (
    SELECT natural_key, feedback_id AS id FROM fb
    UNION ALL
    SELECT natural_key, anc1_id FROM fb
    UNION ALL
    SELECT natural_key, anc2_id FROM fb
    UNION ALL
    SELECT natural_key, anc3_id FROM fb
  )
  WHERE id IS NOT NULL
  GROUP BY natural_key
),
gap_clusters AS (
  SELECT
    natural_key,
    SPLIT(natural_key, ':')[OFFSET(0)] AS demand_type,
    SUBSTR(natural_key, STRPOS(natural_key, ':') + 1) AS target,
    ARRAY_AGG(DISTINCT source ORDER BY source) AS sources,
    IFNULL(ANY_VALUE(linked_ids.feedback_ids), ARRAY<STRING>[]) AS feedback_ids,
    COUNT(DISTINCT IF(source = 'feedback', request_id, NULL)) AS feedback_count_28d,
    COUNTIF(source = 'denial') AS denial_count_28d,
    0 AS runs_28d,
    COUNT(DISTINCT actor_id) AS distinct_actors_28d,
    COUNT(DISTINCT IF(actor_id IS NULL, client, NULL)) AS shared_clients_28d,
    MAX(CASE urgency WHEN 'high' THEN 3 WHEN 'normal' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AS urgency_rank,
    COUNT(DISTINCT IF(impact = 'blocked', request_id, NULL)) AS blocked_count_28d,
    0.0 AS est_usd_28d,
    MIN(timestamp) AS first_seen,
    MAX(timestamp) AS last_seen,
    ARRAY_AGG(DISTINCT kind IGNORE NULLS ORDER BY kind) AS kinds,
    ARRAY_AGG(
      IF(source = 'feedback', STRUCT(feedback_id, summary), NULL) IGNORE NULLS
      ORDER BY timestamp DESC, feedback_id DESC LIMIT 1
    )[SAFE_OFFSET(0)] AS latest_fb,
    CAST(NULL AS STRING) AS sample_job_id,
    ARRAY<STRING>[] AS referenced_tables
  FROM signals
  LEFT JOIN linked_ids USING (natural_key)
  GROUP BY natural_key
  HAVING COUNTIF(source = 'feedback') > 0 OR COUNTIF(source = 'denial') >= 3 OR COUNT(DISTINCT actor_id) >= 2
),
query_clusters AS (
  SELECT
    CONCAT('query:', sql_fingerprint, ':', IFNULL(client, '')) AS natural_key,
    'query' AS demand_type,
    sql_fingerprint AS target,
    ['recurring_query'] AS sources,
    ARRAY<STRING>[] AS feedback_ids,
    0 AS feedback_count_28d, 0 AS denial_count_28d,
    runs_28d,
    actors_28d AS distinct_actors_28d,
    shared_clients_28d,
    0 AS urgency_rank, 0 AS blocked_count_28d,
    est_usd_28d, first_seen, last_seen,
    ARRAY<STRING>[] AS kinds,
    CAST(NULL AS STRUCT<feedback_id STRING, summary STRING>) AS latest_fb,
    sample_job_id,
    IFNULL(referenced_tables, ARRAY<STRING>[]) AS referenced_tables
  FROM `{billing_project}.{telemetry_dataset}.v_recurring_queries`
)
SELECT
  CONCAT('dc_', SUBSTR(TO_HEX(SHA256(natural_key)), 1, 16)) AS cluster_key,
  demand_type, target, sources, feedback_ids,
  feedback_count_28d, denial_count_28d, runs_28d,
  distinct_actors_28d, shared_clients_28d,
  urgency_rank,
  CASE urgency_rank WHEN 3 THEN 'high' WHEN 2 THEN 'normal' WHEN 1 THEN 'low' ELSE '' END AS max_urgency,
  blocked_count_28d, est_usd_28d, first_seen, last_seen, kinds,
  latest_fb.feedback_id AS sample_feedback_id, latest_fb.summary AS sample_summary,
  sample_job_id, referenced_tables,
  (distinct_actors_28d + shared_clients_28d) * 10
    + LEAST(feedback_count_28d + denial_count_28d + runs_28d, 50)
    + urgency_rank * 5
    + LEAST(blocked_count_28d, 3) * 5
    + LEAST(est_usd_28d, 50) AS demand_score
FROM (SELECT * FROM gap_clusters UNION ALL SELECT * FROM query_clusters)
