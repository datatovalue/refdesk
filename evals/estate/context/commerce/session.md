---
type: Business Concept
title: Web Session
description: A visit to the Acme storefront, counted on the UTC day it began.
tags: [commerce, sessions]
status: active
x-acme-owner: group:default/analytics
---

# Definition

A web session groups a visitor's activity until there have been 30 minutes of inactivity. Channel and country are assigned when a session begins. A session converts when it completes checkout.

# Rules for agents

- Count sessions with `SUM(sessions)` from `web_sessions_daily`.
- Use `metric:commerce/conversion_rate`: `SUM(checkout_completions) / SUM(sessions)` over the whole period and set of channels. Never average daily or per-channel rates.
- The current UTC day is still filling up and converts late; leave it out of rates and trends.

# Not to be confused with

- Unique visitors, who can return for several sessions.
- Checkout starts, which count sessions that reached checkout but may not have completed it.
