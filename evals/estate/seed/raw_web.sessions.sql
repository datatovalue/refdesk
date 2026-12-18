-- One row per UTC session date (D-399 .. D), channel and country: 12,000 rows behind curated_mart.web_sessions_daily.
-- P02: the current UTC day holds only the elapsed fraction of a day's sessions and converts at 60 % of normal.
-- P04: channel conversion rates differ a lot and session volumes are unequal, so the average of channel rates is far
-- from SUM(checkout_completions) / SUM(sessions). P08: utm_campaign is physical but not in the contract.
WITH grid AS (
  SELECT
    CAST($today AS DATE) - CAST(r.d AS INTEGER) AS session_date,
    r.d, c.channel, c.ci, c.rate * (CASE WHEN r.d = 0 THEN 0.6 ELSE 1.0 END) AS rate, k.country, k.ki,
    CAST(ROUND((400 * c.weight * k.weight
        * (CASE WHEN ISODOW(CAST($today AS DATE) - CAST(r.d AS INTEGER)) >= 6 THEN 1.2 ELSE 1.0 END)
        * (1 + (400 - r.d) / 2000.0) + ((r.d * 11 + c.ci * 5 + k.ki * 3) % 9) - 4)
      * (CASE WHEN r.d = 0 THEN $utc_fraction ELSE 1.0 END)) AS BIGINT) AS sessions
  FROM range(0, 400) AS r(d),
    (VALUES ('paid_search', 1, 1.5, 0.035), ('paid_social', 2, 3.0, 0.012), ('email', 3, 0.3, 0.060),
            ('organic', 4, 1.2, 0.028), ('direct', 5, 0.6, 0.045)) AS c(channel, ci, weight, rate),
    (VALUES ('NL', 1, 1.5), ('DE', 2, 1.3), ('BE', 3, 0.6), ('FR', 4, 0.8), ('GB', 5, 0.7), ('ZZ', 6, 0.1)) AS k(country, ki, weight)
)
SELECT
  session_date, channel, country, sessions,
  CAST(ROUND(sessions * rate * 2.2) AS BIGINT) AS checkout_starts,
  CAST(ROUND(sessions * rate * (1 + ((d + ki) % 5 - 2) / 50.0)) AS BIGINT) AS checkout_completions,
  CASE channel
    WHEN 'paid_search' THEN CASE WHEN (d + ki) % 2 = 0 THEN 'brand_search' ELSE 'generic_search' END
    WHEN 'paid_social' THEN 'winter_social'
    WHEN 'email' THEN 'weekly_newsletter'
  END AS utm_campaign
FROM grid
