---
type: Business Concept
title: Attributed Revenue
description: Revenue the ad platforms credit to a campaign, used for return on ad spend.
tags: [marketing, attribution]
status: active
x-acme-owner: group:default/marketing
---

# Definition

Attributed revenue is the net revenue an ad platform credits to a campaign under its own attribution window. Spend and attributed revenue are both booked on the platform's calendar day in Los Angeles.

# Rules for agents

- Use `metric:marketing/roas` and sum attributed revenue and spend over the period before dividing.
- `spend_date` is a Los Angeles date: state which day you used, and do not join it to UTC dates without saying so.
- Aggregate spend to channel and day before joining it to `orders_daily`; several campaigns share a channel and day.

# Not to be confused with

- Net revenue in `orders_daily`, which counts every order once, whatever the platforms claim.
