@id("commerce.marketing_read_orders")
permit (
  principal in Acme::Group::"group:default/marketing",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/orders_daily"
);

@id("commerce.marketing_read_sessions")
permit (
  principal in Acme::Group::"group:default/marketing",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/web_sessions_daily"
);

@id("commerce.analytics_read_orders")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/orders_daily"
);

@id("commerce.analytics_read_sessions")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/web_sessions_daily"
);

@id("staging.analytics_read_customer_events")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:staging/customer_events"
);

@id("commerce.privacy_read_orders")
permit (
  principal in Acme::Group::"group:default/privacy",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/orders_daily"
);

@id("commerce.privacy_read_sessions")
permit (
  principal in Acme::Group::"group:default/privacy",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:commerce/web_sessions_daily"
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
