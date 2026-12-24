# Mock-provider tests for data-team questions storage: off by default, Stage 1 (datasets, sink, grants), Stage 2
# (views and the authorized view), and the gateway reader's zero write and zero mcp_questions access.
mock_provider "google" {
  mock_data "google_project" {
    defaults = {
      number = "123456789012"
    }
  }
}

mock_provider "google-beta" {}

override_resource {
  target = google_service_account.mcp_reader
  values = {
    email = "refdesk-reader@example-billing.iam.gserviceaccount.com"
  }
}

override_resource {
  target = google_logging_project_sink.question_answers
  values = {
    writer_identity = "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
  }
}

# The runs that apply (against the mocks) need valid identities on the other sinks too.
override_resource {
  target = google_logging_project_sink.telemetry_events
  values = {
    writer_identity = "serviceAccount:telemetry-sink@gcp-sa-logging.iam.gserviceaccount.com"
  }
}

override_resource {
  target = google_logging_project_sink.feedback_events
  values = {
    writer_identity = "serviceAccount:feedback-sink@gcp-sa-logging.iam.gserviceaccount.com"
  }
}

variables {
  billing_project_id = "example-billing"
  data_project_id    = "example-data"
  region             = "europe-west4"
  bq_location        = "EU"
  approved_datasets  = ["curated"]
  default_dataset    = "curated"
  gateway_image_uri  = "europe-west4-docker.pkg.dev/example-billing/refdesk/gateway:test"
  alert_emails       = ["analyst@example.com"]
  triage_viewers     = ["user:analyst@example.com", "group:data-team@example.com", "serviceAccount:triage-bot@example-billing.iam.gserviceaccount.com"]
}

# (a) Defaults create no questions resource at all.
run "questions_off_by_default" {
  command = plan

  assert {
    condition = alltrue([
      length(google_bigquery_dataset.mcp_questions) == 0,
      length(google_bigquery_dataset.mcp_questions_read) == 0,
      length(google_logging_project_sink.question_answers) == 0,
      length(google_bigquery_dataset_access.questions_sink_writer) == 0,
      length(google_bigquery_dataset_access.questions_triage_viewers) == 0,
      length(google_bigquery_dataset_access.questions_public_view) == 0,
      length(google_bigquery_dataset_iam_member.questions_read_gateway_viewer) == 0,
      length(google_bigquery_table.v_question_answers) == 0,
      length(google_bigquery_table.v_question_answers_latest) == 0,
      length(google_bigquery_table.v_question_respondents) == 0,
      length(google_bigquery_table.v_question_answers_public) == 0,
    ])
    error_message = "Without enable_questions, no questions dataset, sink, grant or view may exist."
  }

  assert {
    condition     = output.questions_dataset == null && output.questions_read_dataset == null
    error_message = "The questions dataset outputs must be null without enable_questions."
  }
}

# create_question_views alone does nothing: the views need the datasets.
run "question_views_need_enable_questions" {
  command = plan

  variables {
    create_question_views = true
  }

  assert {
    condition     = length(google_bigquery_dataset.mcp_questions) == 0 && length(google_bigquery_table.v_question_answers_public) == 0 && length(google_bigquery_dataset_access.questions_public_view) == 0
    error_message = "create_question_views without enable_questions must create nothing."
  }
}

# (b) Stage 1: datasets, sink and every mcp_questions grant as dataset access entries; no view yet.
run "stage_1_datasets_sink_and_grants" {
  command = apply # mocked: no real resource; makes the overridden identities known

  variables {
    enable_questions = true
  }

  assert {
    condition = alltrue([for ds in [google_bigquery_dataset.mcp_questions[0], google_bigquery_dataset.mcp_questions_read[0]] :
      ds.project == "example-billing" && ds.location == "EU" && ds.storage_billing_model == "PHYSICAL" && ds.delete_contents_on_destroy == false
    ])
    error_message = "Both questions datasets must live in billing_project_id at bq_location, PHYSICAL, never deleting contents."
  }

  assert {
    condition = (
      google_bigquery_dataset.mcp_questions[0].dataset_id == "mcp_questions" &&
      google_bigquery_dataset.mcp_questions_read[0].dataset_id == "mcp_questions_read"
    )
    error_message = "The questions datasets must be mcp_questions and mcp_questions_read, as the gateway's defaults."
  }

  assert {
    condition = (
      google_logging_project_sink.question_answers[0].destination == "bigquery.googleapis.com/projects/example-billing/datasets/mcp_questions" &&
      strcontains(google_logging_project_sink.question_answers[0].filter, "jsonPayload.event=\"question_answer\"") &&
      strcontains(google_logging_project_sink.question_answers[0].filter, "jsonPayload.logger=\"refdesk\"") &&
      google_logging_project_sink.question_answers[0].unique_writer_identity == true &&
      one(google_logging_project_sink.question_answers[0].bigquery_options).use_partitioned_tables == true
    )
    error_message = "The questions sink must route only question_answer lines into partitioned tables in mcp_questions with its own writer identity."
  }

  assert {
    condition = (
      !strcontains(google_logging_project_sink.telemetry_events.filter, "question_answer") &&
      !strcontains(google_logging_project_sink.feedback_events.filter, "question_answer")
    )
    error_message = "Answers must never reach the telemetry or feedback sinks."
  }

  assert {
    condition = (
      google_bigquery_dataset_access.questions_sink_writer[0].dataset_id == "mcp_questions" &&
      google_bigquery_dataset_access.questions_sink_writer[0].role == "WRITER" &&
      google_bigquery_dataset_access.questions_sink_writer[0].user_by_email == "service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
    )
    error_message = "The sink writer must hold WRITER on mcp_questions as a dataset access entry, by its bare email."
  }

  assert {
    condition = (
      google_bigquery_dataset_access.questions_triage_viewers["user:analyst@example.com"].user_by_email == "analyst@example.com" &&
      google_bigquery_dataset_access.questions_triage_viewers["user:analyst@example.com"].group_by_email == null &&
      google_bigquery_dataset_access.questions_triage_viewers["group:data-team@example.com"].group_by_email == "data-team@example.com" &&
      google_bigquery_dataset_access.questions_triage_viewers["group:data-team@example.com"].user_by_email == null &&
      google_bigquery_dataset_access.questions_triage_viewers["serviceAccount:triage-bot@example-billing.iam.gserviceaccount.com"].user_by_email == "triage-bot@example-billing.iam.gserviceaccount.com" &&
      alltrue([for grant in google_bigquery_dataset_access.questions_triage_viewers : grant.role == "READER" && grant.dataset_id == "mcp_questions"])
    )
    error_message = "Triage viewers must read mcp_questions through dataset access entries: user: and serviceAccount: by user_by_email, group: by group_by_email."
  }

  assert {
    condition = alltrue([
      length(google_bigquery_table.v_question_answers) == 0,
      length(google_bigquery_table.v_question_answers_latest) == 0,
      length(google_bigquery_table.v_question_respondents) == 0,
      length(google_bigquery_table.v_question_answers_public) == 0,
      length(google_bigquery_dataset_access.questions_public_view) == 0,
    ])
    error_message = "Stage 1 must create no view and no authorized view until the sink table exists."
  }

  assert {
    condition     = output.questions_dataset == "example-billing.mcp_questions" && output.questions_read_dataset == "example-billing.mcp_questions_read"
    error_message = "The questions dataset outputs must name both datasets."
  }
}

# (c) Stage 2: the four views, the authorized view on mcp_questions, and the gateway's read on mcp_questions_read only.
run "stage_2_views_and_authorized_view" {
  command = apply # mocked: no real resource; makes the overridden identities known

  variables {
    enable_questions      = true
    create_question_views = true
  }

  assert {
    condition = (
      google_bigquery_table.v_question_answers[0].dataset_id == "mcp_questions" &&
      google_bigquery_table.v_question_answers_latest[0].dataset_id == "mcp_questions" &&
      google_bigquery_table.v_question_respondents[0].dataset_id == "mcp_questions" &&
      google_bigquery_table.v_question_answers_public[0].dataset_id == "mcp_questions_read"
    )
    error_message = "Three views belong in mcp_questions and only v_question_answers_public in mcp_questions_read."
  }

  assert {
    condition = (
      one(google_bigquery_table.v_question_answers_public[0].view).query == local.question_views_sql.v_question_answers_public &&
      strcontains(one(google_bigquery_table.v_question_answers_public[0].view).query, "`example-billing.mcp_questions.run_googleapis_com_stdout`") &&
      !strcontains(one(google_bigquery_table.v_question_answers_public[0].view).query, "v_question_answers`") &&
      !strcontains(one(google_bigquery_table.v_question_answers_public[0].view).query, "requester_email") &&
      !strcontains(one(google_bigquery_table.v_question_answers_public[0].view).query, "actor_id") &&
      !strcontains(one(google_bigquery_table.v_question_answers_public[0].view).query, "actor_groups")
    )
    error_message = "v_question_answers_public must read the raw sink table directly and never name requester_email, actor_id or actor_groups."
  }

  assert {
    condition = (
      google_bigquery_dataset_access.questions_public_view[0].dataset_id == "mcp_questions" &&
      one(google_bigquery_dataset_access.questions_public_view[0].view).project_id == "example-billing" &&
      one(google_bigquery_dataset_access.questions_public_view[0].view).dataset_id == "mcp_questions_read" &&
      one(google_bigquery_dataset_access.questions_public_view[0].view).table_id == "v_question_answers_public"
    )
    error_message = "v_question_answers_public must be authorized on mcp_questions as a dataset access entry."
  }

  assert {
    condition = (
      google_bigquery_dataset_iam_member.questions_read_gateway_viewer[0].dataset_id == "mcp_questions_read" &&
      google_bigquery_dataset_iam_member.questions_read_gateway_viewer[0].role == "roles/bigquery.dataViewer" &&
      google_bigquery_dataset_iam_member.questions_read_gateway_viewer[0].member == "serviceAccount:refdesk-reader@example-billing.iam.gserviceaccount.com"
    )
    error_message = "The gateway reader must hold roles/bigquery.dataViewer on mcp_questions_read and nothing more."
  }
}

# (d) The gateway reader holds no BigQuery write role and no access on mcp_questions in either stage.
run "reader_never_writes_or_reads_mcp_questions" {
  command = apply # mocked: no real resource; makes the overridden identities known

  variables {
    enable_questions      = true
    create_question_views = true
  }

  assert {
    condition = alltrue(concat(
      [google_bigquery_dataset_access.questions_sink_writer[0].user_by_email != "refdesk-reader@example-billing.iam.gserviceaccount.com"],
      [for grant in google_bigquery_dataset_access.questions_triage_viewers :
      grant.user_by_email != "refdesk-reader@example-billing.iam.gserviceaccount.com" && grant.role == "READER"],
      [google_bigquery_dataset_access.questions_public_view[0].user_by_email == null && google_bigquery_dataset_access.questions_public_view[0].role == null],
    ))
    error_message = "No mcp_questions access entry may name the gateway reader."
  }

  assert {
    condition = alltrue(concat(
      [for grant in google_bigquery_dataset_iam_member.approved_dataset_viewer : grant.role == "roles/bigquery.dataViewer"],
      [google_bigquery_dataset_iam_member.questions_read_gateway_viewer[0].role == "roles/bigquery.dataViewer"],
      [google_project_iam_member.reader_job_user.role == "roles/bigquery.jobUser"],
    ))
    error_message = "The gateway reader's BigQuery grants must stay read-only: dataViewer on datasets and jobUser on the billing project."
  }

  # Each of the reader's grants lands exactly where it should: the approved datasets in the data project, the read
  # dataset (never mcp_questions) in the billing project, and jobs in the billing project.
  assert {
    condition = alltrue(concat(
      [length(google_bigquery_dataset_iam_member.approved_dataset_viewer) == 1],
      [for key, grant in google_bigquery_dataset_iam_member.approved_dataset_viewer :
      key == "curated" && grant.project == "example-data" && grant.dataset_id == "curated"],
      [google_bigquery_dataset_iam_member.questions_read_gateway_viewer[0].project == "example-billing"],
      [google_bigquery_dataset_iam_member.questions_read_gateway_viewer[0].dataset_id == "mcp_questions_read"],
      [google_project_iam_member.reader_job_user.project == "example-billing"],
      [length(google_bigquery_dataset_access.upstream_metadata_viewer) == 0],
    ))
    error_message = "Every gateway reader grant must name its exact destination: curated in example-data, mcp_questions_read and jobs in example-billing."
  }
}

# With one project for data and billing, no other input may hand the reader a questions dataset.
run "reject_questions_dataset_in_approved_datasets" {
  command = plan

  variables {
    enable_questions    = true
    data_project_id     = "example-billing"
    enable_query_quotas = false # refused anyway when data and billing share a project
    approved_datasets   = ["curated", "mcp_questions"]
  }

  expect_failures = [google_bigquery_dataset.mcp_questions]
}

run "reject_questions_dataset_as_authorized_grant_upstream" {
  command = plan

  variables {
    enable_questions          = true
    data_project_id           = "example-billing"
    enable_query_quotas       = false
    authorized_dataset_grants = { mcp_questions = "curated" }
  }

  expect_failures = [google_bigquery_dataset.mcp_questions]
}

run "reject_questions_read_dataset_as_authorized_grant_views" {
  command = plan

  variables {
    enable_questions          = true
    data_project_id           = "example-billing"
    enable_query_quotas       = false
    authorized_dataset_grants = { curated = "mcp_questions_read" }
  }

  expect_failures = [google_bigquery_dataset.mcp_questions]
}

# In another data project those names are other datasets, so the plan goes ahead.
run "questions_named_datasets_in_another_data_project_plan" {
  command = plan

  variables {
    enable_questions  = true
    approved_datasets = ["curated", "mcp_questions"]
  }

  assert {
    condition     = length(google_bigquery_dataset.mcp_questions) == 1
    error_message = "A data project apart from the billing project may have its own dataset named mcp_questions."
  }
}

# The gateway reader never joins triage_viewers, however its member is spelled.
run "reject_gateway_reader_in_triage_viewers" {
  command = plan

  variables {
    enable_questions = true
    triage_viewers   = ["user:analyst@example.com", "serviceAccount:Refdesk-Reader@example-billing.iam.gserviceaccount.com"]
  }

  expect_failures = [google_bigquery_dataset.mcp_questions]
}

# Dataset access has no member type for domain: or allUsers, so those triage viewers fail the plan once questions are on.
run "reject_triage_viewers_dataset_access_cannot_express" {
  command = plan

  variables {
    enable_questions = true
    triage_viewers   = ["domain:example.com"]
  }

  expect_failures = [google_bigquery_dataset.mcp_questions]
}
