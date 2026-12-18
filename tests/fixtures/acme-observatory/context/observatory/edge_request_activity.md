---
type: Business Concept
title: Edge Request Activity
description: Deduplicated Cloudflare eyeball HTTP requests on acme.example aggregated by UTC date, path, and claimed crawler family.
tags: [observatory, crawlers, cloudflare]
status: active
x-acme-owner: group:default/analytics
---
# Definition
Counts RayID-deduplicated eyeball requests handled by Cloudflare for acme.example, preserved beyond the 90-day raw log TTL.

# Rules for agents
- Always filter `observation_date` (mandatory partition key).
- Use `metric:observatory/ai_crawler_request_share` for AI crawler share (`training_crawler`, `assistant_fetch`, `training_or_index_crawler`).
- `Google-InspectionTool` is `inspection_tool`, never `assistant_fetch`.

# Not to be confused with
- Human visitors or consent-gated page views (`granted_page_views_daily`).
- Confirmed AI citations (claimed User-Agent strings are spoofable).
