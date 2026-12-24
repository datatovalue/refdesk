# Enable managed views after both sinks have exported their first event.
# Extract optional fields from the serialized payload so new sink columns require no view changes.
# `refdesk views --print` serves the same SQL from src/refdesk/_views/*.sql; tests/test_views.py keeps them identical.

locals {
  ri_views_sql = {
    v_events = <<-SQL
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
        FROM `${var.billing_project_id}.mcp_telemetry.run_googleapis_com_stdout`
        QUALIFY ROW_NUMBER() OVER (
          PARTITION BY COALESCE(insertId, TO_JSON_STRING(STRUCT(timestamp, jsonPayload)))
          ORDER BY receiveTimestamp DESC
        ) = 1
      )
    SQL

    v_feedback = <<-SQL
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
        FROM `${var.billing_project_id}.mcp_feedback.run_googleapis_com_stdout`
        QUALIFY ROW_NUMBER() OVER (
          PARTITION BY COALESCE(insertId, TO_JSON_STRING(STRUCT(timestamp, jsonPayload)))
          ORDER BY receiveTimestamp DESC
        ) = 1
      )
      WHERE JSON_VALUE(j, '$.event') = 'feedback'
    SQL

    v_adoption_daily = <<-SQL
      SELECT
        DATE(timestamp) AS day,
        client,
        COUNT(DISTINCT actor_id) AS unique_actors,
        COUNTIF(event = 'query') AS queries_ok,
        COUNTIF(event IN ('query_rejected', 'query_error')) AS queries_failed,
        COUNTIF(event = 'policy_denied') AS policy_denials,
        ROUND(SUM(IF(event = 'query', bytes_billed, 0)) / POW(1024, 4) * 6.25, 4) AS est_usd,
        ROUND(AVG(IF(event = 'query', query_duration_ms, NULL))) AS avg_query_ms
      FROM `${var.billing_project_id}.mcp_telemetry.v_events`
      GROUP BY 1, 2
    SQL

    v_recurring_queries = <<-SQL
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
      FROM `${var.billing_project_id}.mcp_telemetry.v_events`
      WHERE event = 'query'
        AND question_id IS NULL  -- get_question evidence is not demand
        AND NULLIF(sql_fingerprint, '') IS NOT NULL
        AND timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 28 DAY)
      GROUP BY client, sql_fingerprint
      HAVING active_days_28d >= 3 OR actors_28d >= 2
    SQL

    v_metric_and_table_gaps = <<-SQL
      SELECT
        DATE(timestamp) AS day,
        event,
        COALESCE(metric_query, table_name, denied_resource) AS requested_target,
        error_class,
        COUNT(*) AS attempts,
        COUNT(DISTINCT actor_id) AS unique_actors
      FROM `${var.billing_project_id}.mcp_telemetry.v_events`
      WHERE ((event IN ('table_inspect', 'metric_lookup') AND found = FALSE)
          OR event IN ('policy_denied', 'query_rejected', 'query_error'))
        AND question_id IS NULL  -- get_question evidence is not demand
      GROUP BY 1, 2, 3, 4
    SQL

    v_friction_sessions = <<-SQL
      SELECT
        DATE(timestamp) AS day,
        client,
        actor_id,
        sql_fingerprint,
        error_class,
        COUNT(*) AS failure_count,
        ANY_VALUE(reason) AS sample_reason
      FROM `${var.billing_project_id}.mcp_telemetry.v_events`
      WHERE event IN ('query_error', 'query_rejected', 'policy_denied')
        AND question_id IS NULL  -- get_question evidence is not demand
      GROUP BY 1, 2, 3, 4, 5
      HAVING failure_count >= 2
    SQL

    v_feedback_inbox = <<-SQL
      SELECT
        timestamp,
        feedback_id,
        client,
        actor_id,
        kind,
        urgency,
        summary,
        missing_entity,
        stuck_metric,
        related_job_id,
        follows_up
      FROM `${var.billing_project_id}.mcp_feedback.v_feedback`
      ORDER BY timestamp DESC
    SQL

    v_feedback_requesters = <<-SQL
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
        FROM `${var.billing_project_id}.mcp_feedback.v_feedback`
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
    SQL

    v_demand_clusters = <<-SQL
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
        FROM `${var.billing_project_id}.mcp_feedback.v_feedback`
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
        FROM `${var.billing_project_id}.mcp_telemetry.v_events`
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
        FROM `${var.billing_project_id}.mcp_telemetry.v_recurring_queries`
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
    SQL
  }
}

resource "google_bigquery_table" "v_events" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_telemetry.dataset_id
  table_id            = "v_events"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_events
    use_legacy_sql = false
  }
}

resource "google_bigquery_table" "v_feedback" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_feedback.dataset_id
  table_id            = "v_feedback"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_feedback
    use_legacy_sql = false
  }
}

resource "google_bigquery_table" "v_adoption_daily" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_telemetry.dataset_id
  table_id            = "v_adoption_daily"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_adoption_daily
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_events]
}

resource "google_bigquery_table" "v_recurring_queries" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_telemetry.dataset_id
  table_id            = "v_recurring_queries"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_recurring_queries
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_events]
}

resource "google_bigquery_table" "v_metric_and_table_gaps" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_telemetry.dataset_id
  table_id            = "v_metric_and_table_gaps"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_metric_and_table_gaps
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_events]
}

resource "google_bigquery_table" "v_friction_sessions" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_telemetry.dataset_id
  table_id            = "v_friction_sessions"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_friction_sessions
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_events]
}

resource "google_bigquery_table" "v_feedback_inbox" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_feedback.dataset_id
  table_id            = "v_feedback_inbox"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_feedback_inbox
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_feedback]
}

resource "google_bigquery_table" "v_feedback_requesters" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_feedback.dataset_id
  table_id            = "v_feedback_requesters"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_feedback_requesters
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_feedback]
}

resource "google_bigquery_table" "v_demand_clusters" {
  count               = var.create_ri_views ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_telemetry.dataset_id
  table_id            = "v_demand_clusters"
  deletion_protection = false

  view {
    query          = local.ri_views_sql.v_demand_clusters
    use_legacy_sql = false
  }

  depends_on = [
    google_bigquery_table.v_events,
    google_bigquery_table.v_feedback,
    google_bigquery_table.v_recurring_queries,
  ]
}

# Data-team question answers (enable_questions && create_question_views): `refdesk views --print
# --include-questions` serves the same SQL. Only v_question_answers_public, in mcp_questions_read, is authorized
# on mcp_questions and readable by the gateway (questions.tf).

locals {
  question_views_sql = {
    v_question_answers = <<-SQL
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
        FROM `${var.billing_project_id}.mcp_questions.run_googleapis_com_stdout`
      )
      WHERE JSON_VALUE(j, '$.event') = 'question_answer'
        AND JSON_VALUE(j, '$.answer_id') != '__schema_init__'
    SQL

    v_question_answers_latest = <<-SQL
      -- The answers that count: one row per answer_id (export duplicates removed), then an OAuth caller's newest answer
      -- per question replaces its earlier ones (latest timestamp, then answer_id). Shared-key and anonymous answers are
      -- append-only: every one stays, so nobody on a shared key can replace a colleague's answer.
      SELECT *
      FROM (
        SELECT *
        FROM `${var.billing_project_id}.mcp_questions.v_question_answers`
        QUALIFY ROW_NUMBER() OVER (PARTITION BY answer_id ORDER BY timestamp DESC) = 1
      )
      QUALIFY ROW_NUMBER() OVER (
        PARTITION BY question_id, IF(identity_basis = 'oauth' AND actor_id IS NOT NULL, actor_id, answer_id)
        ORDER BY timestamp DESC, answer_id DESC
      ) = 1
    SQL

    v_question_respondents = <<-SQL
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
      FROM `${var.billing_project_id}.mcp_questions.v_question_answers_latest`
      WHERE requester_email IS NOT NULL AND requester_email != ''
      QUALIFY ROW_NUMBER() OVER (PARTITION BY question_id, requester_email ORDER BY timestamp DESC, answer_id DESC) = 1
    SQL

    v_question_answers_public = <<-SQL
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
          FROM `${var.billing_project_id}.mcp_questions.run_googleapis_com_stdout`
        )
        WHERE JSON_VALUE(j, '$.event') = 'question_answer'
          AND JSON_VALUE(j, '$.answer_id') != '__schema_init__'
        QUALIFY ROW_NUMBER() OVER (PARTITION BY JSON_VALUE(j, '$.answer_id') ORDER BY timestamp DESC) = 1
      )
      QUALIFY ROW_NUMBER() OVER (
        PARTITION BY question_id, IF(identity_basis = 'oauth' AND owner_token IS NOT NULL, owner_token, answer_id)
        ORDER BY timestamp DESC, answer_id DESC
      ) = 1
    SQL
  }
}

resource "google_bigquery_table" "v_question_answers" {
  count               = local.question_views_enabled ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_questions[0].dataset_id
  table_id            = "v_question_answers"
  deletion_protection = false

  view {
    query          = local.question_views_sql.v_question_answers
    use_legacy_sql = false
  }
}

resource "google_bigquery_table" "v_question_answers_latest" {
  count               = local.question_views_enabled ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_questions[0].dataset_id
  table_id            = "v_question_answers_latest"
  deletion_protection = false

  view {
    query          = local.question_views_sql.v_question_answers_latest
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_question_answers]
}

resource "google_bigquery_table" "v_question_respondents" {
  count               = local.question_views_enabled ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_questions[0].dataset_id
  table_id            = "v_question_respondents"
  deletion_protection = false

  view {
    query          = local.question_views_sql.v_question_respondents
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.v_question_answers_latest]
}

resource "google_bigquery_table" "v_question_answers_public" {
  count               = local.question_views_enabled ? 1 : 0
  project             = var.billing_project_id
  dataset_id          = google_bigquery_dataset.mcp_questions_read[0].dataset_id
  table_id            = "v_question_answers_public"
  deletion_protection = false

  view {
    query          = local.question_views_sql.v_question_answers_public
    use_legacy_sql = false
  }
}
