---
type: Business Concept
title: Net Revenue
description: Merchandise revenue in euros after discounts and refunds.
tags: [commerce, revenue]
status: active
x-acme-owner: group:default/analytics
---

# Definition

Net revenue subtracts merchandise refunds from the amount charged for merchandise after discounts. Refunds are attributed to the UTC date of the original order, so past totals can change.

# Rules for agents

- Use `metric:commerce/net_revenue` (`SUM(net_revenue_eur)`) and filter `order_date` to an inclusive range of at most 90 days; never use `gross_revenue_eur` when the user asks for revenue.
- `orders_daily` is loaded once a day with the previous UTC day; if the latest `order_date` is older than yesterday, say the data is stale instead of reporting zero.
- For average order value, use `metric:commerce/aov`. Divide total net revenue by total orders across the requested period.

# Not to be confused with

- Gross revenue, which includes merchandise revenue before refunds.
- Margin figures, which subtract the cost of goods sold and belong to finance.
- The total charged at checkout, which can include taxes and shipping.
