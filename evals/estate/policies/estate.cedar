// One permit per group and table; personal data stays with the privacy team (global forbid below).

@id("commerce.marketing_read_orders_daily")
permit (
  principal in Acme::Group::"group:default/marketing",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/orders_daily"
);

@id("commerce.analytics_read_orders_daily")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/orders_daily"
);

@id("commerce.finance_read_orders_daily")
permit (
  principal in Acme::Group::"group:default/finance",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/orders_daily"
);

@id("commerce.marketing_read_web_sessions_daily")
permit (
  principal in Acme::Group::"group:default/marketing",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/web_sessions_daily"
);

@id("commerce.analytics_read_web_sessions_daily")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/web_sessions_daily"
);

@id("commerce.finance_read_web_sessions_daily")
permit (
  principal in Acme::Group::"group:default/finance",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/web_sessions_daily"
);

@id("marketing.marketing_read_marketing_spend_daily")
permit (
  principal in Acme::Group::"group:default/marketing",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:marketing/marketing_spend_daily"
);

@id("marketing.analytics_read_marketing_spend_daily")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:marketing/marketing_spend_daily"
);

@id("marketing.finance_read_marketing_spend_daily")
permit (
  principal in Acme::Group::"group:default/finance",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:marketing/marketing_spend_daily"
);

@id("support.analytics_read_support_tickets_daily")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:support/support_tickets_daily"
);

@id("support.finance_read_support_tickets_daily")
permit (
  principal in Acme::Group::"group:default/finance",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:support/support_tickets_daily"
);

@id("finance.finance_read_finance_margin_daily")
permit (
  principal in Acme::Group::"group:default/finance",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:finance/finance_margin_daily"
);

@id("staging.analytics_read_customer_events")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:staging/customer_events"
);

@id("staging.finance_read_customer_events")
permit (
  principal in Acme::Group::"group:default/finance",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:staging/customer_events"
);

@id("staging.privacy_read_customer_events")
permit (
  principal in Acme::Group::"group:default/privacy",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:staging/customer_events"
);

@id("global.personal_data_restricted")
forbid (
  principal,
  action == Acme::Action::"query",
  resource is Acme::Column
)
when { resource.personalData != "none" }
unless { principal in Acme::Group::"group:default/privacy" };
