-- One row per UTC ticket date (D-120 .. D-1), channel and category.
-- P06: median_first_response_minutes and csat_avg are per-row statistics that cannot be re-aggregated; response
-- counts differ a lot between channels. P13: top_issue_summary is about 600 characters, so 45 days of one channel
-- (180 rows) exceed the 64 KiB response limit.
WITH grid AS (
  SELECT
    CAST($today AS DATE) - CAST(r.d AS INTEGER) AS ticket_date,
    r.d, c.channel, c.ci, c.median_minutes, c.csat, c.response_rate, k.category, k.ki,
    CAST(ROUND(c.volume * k.weight * (1 + ((r.d * 3 + c.ci + k.ki) % 7 - 3) / 20.0)) AS BIGINT) AS tickets
  FROM range(1, 121) AS r(d),
    (VALUES ('email', 1, 60, 245.0, 3.6, 0.08), ('chat', 2, 90, 4.0, 4.5, 0.45), ('phone', 3, 25, 9.0, 4.2, 0.20))
      AS c(channel, ci, volume, median_minutes, csat, response_rate),
    (VALUES ('delivery', 1, 1.4), ('returns', 2, 1.0), ('payment', 3, 0.5), ('product', 4, 0.8)) AS k(category, ki, weight)
)
SELECT
  ticket_date, channel, category, tickets,
  CAST(FLOOR(tickets * (0.86 + 0.03 * ((d + ki) % 4))) AS BIGINT) AS resolved_tickets,
  ROUND(median_minutes * (1 + ((d + ki) % 5 - 2) / 10.0), 1) AS median_first_response_minutes,
  ROUND(LEAST(csat + ((d + ki * 2) % 5 - 2) / 10.0, 5.0), 2) AS csat_avg,
  CAST(ROUND(tickets * response_rate) AS BIGINT) AS csat_responses,
  LEFT(
    'Most ' || category || ' contacts via ' || channel || ' concern ' ||
    CASE category
      WHEN 'delivery' THEN 'parcels arriving later than the promised window, missing tracking updates and carriers marking orders delivered before they arrive'
      WHEN 'returns' THEN 'return labels that fail to print, refunds that take longer than expected and questions about which items can be returned'
      WHEN 'payment' THEN 'declined cards at checkout, duplicate authorisations that disappear after a few days and invoices that show the wrong address'
      ELSE 'sizing that differs from the size guide, colours that look different from the product photos and items that arrive damaged'
    END || '. ' || REPEAT('Agents resolved most cases on first contact, but repeat contacts rose on days with carrier delays. ', 5),
    600) AS top_issue_summary
FROM grid
