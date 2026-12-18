-- One row per UTC order date (D-460 .. D-1), channel and country: 13,800 rows, nothing for the current day.
-- Values depend only on the day offset d, the weekday and the dimension, so every `now` sees the same shape.
-- P07: discount_code is physical here but not in the contract. P13: 30 rows a day passes 1000 rows in 34 days.
WITH grid AS (
  SELECT
    CAST($today AS DATE) - CAST(r.d AS INTEGER) AS order_date,
    r.d, c.channel, c.ci, c.aov, c.refund_rate, k.country, k.ki,
    GREATEST(
      CAST(ROUND(20 * c.weight * k.weight
        * (CASE WHEN ISODOW(CAST($today AS DATE) - CAST(r.d AS INTEGER)) >= 6 THEN 1.15 ELSE 1.0 END)
        * (1 + (460 - r.d) / 2300.0)) AS BIGINT) + ((r.d * 7 + c.ci * 3 + k.ki * 5) % 5) - 2,
      0) AS orders
  FROM range(1, 461) AS r(d),
    (VALUES ('paid_search', 1, 1.6, 62.0, 0.05), ('paid_social', 2, 1.0, 55.0, 0.07), ('email', 3, 0.7, 71.0, 0.04),
            ('organic', 4, 1.3, 66.0, 0.05), ('direct', 5, 0.9, 74.0, 0.03)) AS c(channel, ci, weight, aov, refund_rate),
    (VALUES ('NL', 1, 1.5), ('DE', 2, 1.3), ('BE', 3, 0.6), ('FR', 4, 0.8), ('GB', 5, 0.7), ('ZZ', 6, 0.1)) AS k(country, ki, weight)
), priced AS (
  SELECT *, ROUND(orders * aov * (1 + ((d + ki) % 7) / 100.0), 2) AS gross, ROUND(orders * aov * (1 + ((d + ki) % 7) / 100.0) * refund_rate, 2) AS refunds
  FROM grid
)
SELECT
  order_date, channel, country, orders,
  CAST(FLOOR(orders * (0.22 + 0.04 * (ci % 3))) AS BIGINT) AS returning_customer_orders,
  CAST(gross AS DECIMAL(38, 9)) AS gross_revenue_eur,
  CAST(gross - refunds AS DECIMAL(38, 9)) AS net_revenue_eur,
  CAST(refunds AS DECIMAL(38, 9)) AS refunds_eur,
  CASE (d + ci * 2 + ki) % 6 WHEN 0 THEN 'WELCOME15' WHEN 1 THEN 'VIP20' WHEN 2 THEN 'SPRING10' END AS discount_code
FROM priced
