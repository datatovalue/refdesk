---
type: Business Concept
title: Organic Search Performance
description: Google Search Console site-level impressions, clicks, CTR, and average top position for acme.example.
tags: [observatory, seo, gsc]
status: active
x-acme-owner: group:default/analytics
---
# Definition
Search performance reflects Google Search visibility exported daily via GSC Bulk Export.

# Rules for agents
- Always compute CTR with `metric:observatory/organic_ctr`: `SAFE_DIVIDE(SUM(clicks), SUM(impressions))`.
- Average position = `SAFE_DIVIDE(SUM(sum_top_position), SUM(impressions)) + 1` (zero-based sum).
- Dates are Pacific Time (`data_date`); expect a 48h export lag.

# Not to be confused with
- URL-grain impressions: never add URL-grain rows to site-grain rows (multi-URL impressions double-count).
- Consented Page Views: UTC-bucketed and consent-gated.
