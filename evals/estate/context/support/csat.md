---
type: Business Concept
title: Customer Satisfaction
description: The 1 to 5 score customers give in the post-contact survey.
tags: [support, satisfaction]
status: active
x-acme-owner: group:default/analytics
---

# Definition

Each row of `support_tickets_daily` holds the average survey score of that row's responses and how many responses there were.

# Rules for agents

- Use `metric:support/csat`, which weights each row by `csat_responses`.
- Report `median_first_response_minutes` per channel and day; medians cannot be averaged or summed across rows.

# Not to be confused with

- Resolution rate, which is `resolved_tickets / tickets`.
