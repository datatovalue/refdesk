// Editorial team: only aggregate observatory views (page views + GSC)
@id("observatory.editorial_read_page_views")
permit (
  principal in Acme::Group::"group:default/editorial",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:observatory/granted_page_views_daily"
);

@id("observatory.editorial_read_gsc")
permit (
  principal in Acme::Group::"group:default/editorial",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:observatory/gsc_site_impressions_daily"
);

// Analytics team: all observatory tables/views + telemetry (except personalData columns)
@id("observatory.analytics_read_page_views")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:observatory/granted_page_views_daily"
);

@id("observatory.analytics_read_gsc")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:observatory/gsc_site_impressions_daily"
);

@id("observatory.analytics_read_request_activity")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:observatory/request_activity_daily"
);

@id("telemetry.analytics_read_page_events")
permit (
  principal in Acme::Group::"group:default/analytics",
  action == Acme::Action::"query",
  resource == Acme::Dataset::"dataset:telemetry/page_events_dedup"
);

// Global personal-data guardrail: forbids client_id unless caller is in group:default/privacy
@id("global.personal_data_restricted")
forbid (
  principal,
  action == Acme::Action::"query",
  resource is Acme::Column
)
when { resource.personalData != "none" }
unless { principal in Acme::Group::"group:default/privacy" };
