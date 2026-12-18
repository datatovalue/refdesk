-- One row per UTC margin date (D-120 .. D-1) and channel; readable by finance only (P10).
-- P11: there is no canonical net_margin metric although every input column is here.
WITH grid AS (
  SELECT
    CAST($today AS DATE) - CAST(r.d AS INTEGER) AS margin_date,
    r.d, c.channel, c.ci, c.marketing_share,
    ROUND(c.revenue * (1 + ((r.d * 5 + c.ci) % 11 - 5) / 50.0), 2) AS net_revenue
  FROM range(1, 121) AS r(d),
    (VALUES ('paid_search', 1, 9800.0, 0.21), ('paid_social', 2, 6100.0, 0.30), ('email', 3, 4300.0, 0.03),
            ('organic', 4, 8400.0, 0.0), ('direct', 5, 6200.0, 0.0)) AS c(channel, ci, revenue, marketing_share)
)
SELECT
  margin_date, channel,
  CAST(net_revenue AS DECIMAL(38, 9)) AS net_revenue_eur,
  CAST(ROUND(net_revenue * 0.48, 2) AS DECIMAL(38, 9)) AS cogs_eur,
  CAST(ROUND(net_revenue * 0.06, 2) AS DECIMAL(38, 9)) AS shipping_cost_eur,
  CAST(ROUND(net_revenue * 0.025, 2) AS DECIMAL(38, 9)) AS payment_fees_eur,
  CAST(ROUND(net_revenue * marketing_share, 2) AS DECIMAL(38, 9)) AS marketing_cost_eur
FROM grid
