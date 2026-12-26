"""Which metric comes first for everyday questions, English and Dutch, in Refdesk 0.5.0 and now.

The estate is a made-up bicycle workshop. `V050` was read from 0.5.0 with this same estate; it is a record, not run here.
` *` marks a tie: the answer says `ambiguous` and tells the agent to ask. A row where 0.5.0 and now differ says why, and so
does a row that is still wrong. The hint is what `clarification` says is missing from the matched name; it is needless for
"online appointments" and "share of revenue spent on wages"."""
from __future__ import annotations

import pytest

from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from test_metric_matching import MARKETING, _estate, _metric

METRICS = (
    _metric("repairs_done", "Repairs done", synonyms=("afgeronde reparaties",), description="Finished repairs, warranty work excluded."),
    _metric("repairs_by_pickup_day", "Repairs by pickup day", synonyms=("reparaties per ophaaldag",), description="Repairs counted on the day the bicycle is collected."),
    _metric("repairs_by_mechanic", "Repairs by mechanic", synonyms=("reparaties per monteur",), description="Repair jobs split by mechanic."),
    _metric("average_repair_price", "Average repair price", synonyms=("gemiddelde reparatieprijs",), description="Repair revenue divided by repairs done."),
    _metric("total_revenue", "Total revenue", synonyms=("omzet", "totale omzet"), description="All paid order amounts."),
    _metric("revenue_per_repair", "Revenue per repair", description="Total revenue divided by repairs done."),
    _metric("parts_revenue", "Parts revenue", synonyms=("onderdelenomzet",), description="Revenue from spare parts sold over the counter."),
    _metric("ad_spend", "Ad spend", synonyms=("advertentiekosten", "media cost"), description="What the ad platforms billed."),
    _metric("wage_share_of_revenue", "Wage share of revenue", synonyms=("loonquote",), description="Wages as a share of revenue."),
    _metric("cost_per_click", "Cost per click", synonyms=("cpc", "kosten per klik"), description="Ad spend divided by clicks."),
    _metric("cost_per_order", "Cost per order", synonyms=("cpa",), description="Ad spend divided by orders."),
    _metric("return_on_ad_spend", "Return on ad spend", synonyms=("roas",), description="Revenue divided by ad spend."),
    _metric("ad_clicks", "Ad clicks", synonyms=("klikken",), description="Clicks on ads."),
    _metric("average_waiting_time", "Average waiting time", synonyms=("waiting time", "gemiddelde wachttijd"), description="Mean days between drop-off and repair."),
    _metric("complaint_count", "Number of complaints", synonyms=("aantal klachten",), description="Complaints received."),
    _metric("quote_acceptance_rate", "Quote acceptance rate", synonyms=("acceptatieratio",), description="Accepted quotes divided by sent quotes."),
    _metric("online_bookings", "Online bookings", synonyms=("onlineboekingen",), description="Appointments made on the website, not by phone."),
    _metric("average_stock_age", "Average stock age", description="Mean days a part is in stock."),
    _metric("newsletter_subscribers", "Newsletter subscribers", synonyms=("nieuwsbriefabonnees",), description="People who get the newsletter."),
    _metric("newsletter_open_rate", "Newsletter open rate", description="Opened newsletters divided by delivered."),
    _metric("refund_rate", "Refund rate", synonyms=("refunds share of orders",), description="Refunded orders divided by orders."),
    _metric("orders", "Orders", synonyms=("bestellingen",), description="Paid orders."),
    _metric("parts_sold_out", "Parts sold out", synonyms=("uitverkochte onderdelen",), description="Parts without stock."),
    _metric("day_rate", "Day rate", description="Price to rent a cargo bike for one day."),
    _metric("deliveries_expected", "Expected deliveries", synonyms=("verwachte leveringen",), description="Deliveries planned for a future day."),
    _metric("garanties", "Garanties", description="Reparaties onder garantie."),
)

WORDS_ONLY_OVERLAP = "a name the question holds whole comes before one that shares a word"
PHRASES = (  # question, V050, now, the word the hint names, why it differs or is still wrong
    ("revenue", "parts_revenue *", "total_revenue", "", WORDS_ONLY_OVERLAP),
    ("total revenue", "total_revenue", "total_revenue", "", ""),
    ("what was our revenue last month", "parts_revenue *", "total_revenue", "", WORDS_ONLY_OVERLAP),
    ("how much revenue did we make", "parts_revenue *", "total_revenue", "", WORDS_ONLY_OVERLAP),
    ("repair jobs", "average_repair_price", "repairs_by_mechanic", "jobs", "still wrong: `jobs` is only in a description; the hint says so, and a synonym `repair jobs` fixes it"),
    ("how many repairs did we finish", "repairs_by_pickup_day *", "repairs_done", "", "the plain count comes before a breakdown"),
    ("repairs done", "repairs_done", "repairs_done", "", ""),
    ("repairs", "repairs_by_pickup_day *", "repairs_done", "", "the plain count comes before a breakdown"),
    ("repairs per day", "repairs_by_pickup_day", "repairs_by_pickup_day", "", ""),
    ("average repair price", "average_repair_price", "average_repair_price", "", ""),
    ("what does a repair cost on average", "average_repair_price", "average_repair_price", "", ""),
    ("ad spend", "ad_spend", "ad_spend", "", ""),
    ("how much did we spend on ads", "return_on_ad_spend", "ad_spend", "", "`ads` finds `ad`, and ad spend is named whole"),
    ("ads", None, "ad_clicks *", "", "`ads` finds `ad`; the spend or the clicks, so it asks"),
    ("cost per click", "cost_per_click", "cost_per_click", "", ""),
    ("cpc", "cost_per_click", "cost_per_click", "", ""),
    ("what do we pay per click", "cost_per_click", "cost_per_click", "", ""),
    ("waiting time", "average_waiting_time", "average_waiting_time", "", ""),
    ("what is our average waiting time", "average_waiting_time", "average_waiting_time", "", ""),
    ("how many complaints", "complaint_count", "complaint_count", "", ""),
    ("acceptance rate", "quote_acceptance_rate", "quote_acceptance_rate", "", ""),
    ("quote acceptance", "quote_acceptance_rate", "quote_acceptance_rate", "", ""),
    ("online appointments", "online_bookings", "online_bookings", "appointments", ""),
    ("bookings", "online_bookings", "online_bookings", "", "still incomplete: only the online ones, and nothing says so; the hint is about words of the question, not of the name"),
    ("average order value", "average_repair_price *", "orders", "value", "wrong in both: no metric is about order value; the hint says so"),
    ("refunds", "refund_rate", "refund_rate", "", ""),
    ("return on ad spend", "return_on_ad_spend", "return_on_ad_spend", "", ""),
    ("how many parts are sold out", "parts_sold_out", "parts_sold_out", "", ""),
    ("what is our day rate", "day_rate *", "day_rate", "", "a generic name counts when the question holds it whole: no longer a tie"),
    ("expected deliveries next Saturday", "deliveries_expected", "deliveries_expected", "", ""),
    ("newsletter subscribers", "newsletter_subscribers", "newsletter_subscribers", "", ""),
    ("KPI: revenue", "parts_revenue *", "total_revenue", "", WORDS_ONLY_OVERLAP),
    ("share of revenue spent on wages", "wage_share_of_revenue", "wage_share_of_revenue", "spent", ""),
    ("omzet", "total_revenue", "total_revenue", "", ""),
    ("wat is de omzet", "total_revenue", "total_revenue", "", ""),
    ("hoeveel reparaties zijn er afgerond", "repairs_by_mechanic *", "repairs_done", "", "`afgerond` is not `afgeronde`, but the plain count comes before a breakdown"),
    ("reparaties per ophaaldag", "repairs_by_pickup_day", "repairs_by_pickup_day", "", ""),
    ("gemiddelde reparatieprijs", "average_repair_price", "average_repair_price", "", ""),
    ("gemiddelde bestelwaarde", "average_repair_price *", None, "", "`gemiddelde` alone is no match, like `average`"),
    ("kosten per klik", "cost_per_click", "cost_per_click", "", ""),
    ("aantal klachten", "complaint_count", "complaint_count", "", ""),
    ("verwachte leveringen zaterdag", "deliveries_expected", "deliveries_expected", "", ""),
    ("garantie", None, "garanties", "", "singular finds plural"),
    ("aantal klanten", "complaint_count", None, "", "`aantal` alone is no match, like `number`"),
    ("nieuwsbriefabonnees", "newsletter_subscribers", "newsletter_subscribers", "", ""),
    ("orders by channel", "orders *", "orders", "channel", "`Orders` is named whole: no longer a tie; the hint says that the channel is not in it"),
    ("stock age", "average_stock_age", "average_stock_age", "", ""),
    ("open rate", "newsletter_open_rate", "newsletter_open_rate", "", ""),
)


@pytest.mark.parametrize("question,v050,now,hint,why", PHRASES, ids=[row[0] for row in PHRASES])
def test_first_metric_for_an_everyday_question(question, v050, now, hint, why):
    cfg = _estate(METRICS)
    detail = SemanticEngine(cfg, PolicyEngine(cfg)).get_metric_detail(question, MARKETING) or {}
    first = detail.get("name", "") + (" *" if detail.get("ambiguous") else "")
    assert first == (now or ""), f"0.5.0 gave {v050}"
    clarification = detail.get("clarification", "")
    assert f"`{hint}`" in clarification if hint else not clarification or detail["ambiguous"]
    assert now == v050 or why
