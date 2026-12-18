---
type: Business Concept
title: Web Session
description: A visit to the Acme storefront, counted on the day it began in UTC.
tags: [commerce, sessions]
status: active
x-acme-owner: group:default/analytics
---

# Definition

A web session groups a visitor's activity until there have been 30 minutes of inactivity. A visitor can start several sessions. Channel and country are assigned when a session begins.

# Rules for agents

- Count sessions with `SUM(sessions)` from `web_sessions_daily`.
- Use `metric:commerce/conversion_rate` for orders per session across a reporting period. Filter both sources before joining on UTC date, channel and country. Include sessions with zero orders.
- Sum counts across the period before dividing. Orders use the date they were placed and sessions use the date they began, so this ratio does not track the individual sessions that led to a purchase.

# Not to be confused with

- Unique visitors, who can return for multiple sessions.
- Checkout starts, which count only sessions that reached checkout.

# Example query

```sql
WITH o AS (
  SELECT order_date, channel, country, orders
  FROM `acme-analytics.curated_mart.orders_daily`
  WHERE order_date BETWEEN DATE '2026-10-01' AND DATE '2026-10-31'
),
s AS (
  SELECT session_date, channel, country, sessions
  FROM `acme-analytics.curated_mart.web_sessions_daily`
  WHERE session_date BETWEEN DATE '2026-10-01' AND DATE '2026-10-31'
)
SELECT SAFE_DIVIDE(COALESCE(SUM(o.orders), 0), SUM(s.sessions)) AS conversion_rate
FROM o
FULL OUTER JOIN s
  ON o.order_date = s.session_date AND o.channel = s.channel AND o.country = s.country
```
