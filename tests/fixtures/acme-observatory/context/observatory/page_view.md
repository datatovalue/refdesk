---
type: Business Concept
title: Consent-Gated Page View
description: A page_view event emitted on acme.example strictly after the visitor grants analytics consent.
tags: [observatory, consent, traffic]
status: active
x-acme-owner: group:default/analytics
---
# Definition
A granted page view records one `page_view` event from a visitor who accepted analytics cookies.

# Rules for agents
- Always compute with `metric:observatory/granted_page_views` (`SUM(granted_page_view_count)`).
- Never add `legacy_page_view_count` to `granted_page_view_count` — it is an immutable prior cohort.
- Dates are UTC (`observation_date`); through `2026-11-18`, `indexability_context` is `unrepresentative_noindex`.

# Not to be confused with
- GSC Clicks: measured in Google Search Console (Pacific Time), independent of site consent.
- Edge Request Activity (`request_activity_daily`): Cloudflare eyeball RayIDs including crawlers, not human visitors.
