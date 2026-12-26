# Changelog

## Unreleased

- **Optional `server.covers` estate summary for unprompted tool discovery.** `gateway.yaml` now accepts an optional single-line `server.covers` string (at most 120 printable characters, no line breaks or control characters; invalid values fail config load at startup and in `refdesk inspect`). When set, Refdesk prepends `server.covers` plus fixed guidance ("Use this for any question on how the business is doing, even if data is not named, and to check any claim about these subjects before writing it down.") to the descriptions of the three entry-point tools (`list_tables`, `list_metrics`, `get_metric`), and includes the same line in `server.instructions`, `refdesk export-skill`, and the served MCP skill (`skill://<slug>/SKILL.md`). Built-in tool descriptions keep their 250-character limit; `server.covers` adds its own bounded prefix on top of those three tools so built-in workflow instructions stay intact. When omitted or null, nothing changes byte for byte, and `refdesk inspect` prints a non-failing hint (`hints` in JSON, `Hint:` on stderr).
- **Smaller `list_tables` and `list_metrics` payloads.** `list_tables` emits the view `metadata_note` once at the top level instead of on every view, and leaves out table fields that are null, empty or the default (`rows`, `last_refreshed_utc`, `partition_field`, `require_partition_filter: false`, `physical_type: "table"`, empty `description`/`instructions`/`owner`/`freshness_sla`, and `dataset_id` when equal to `table`); the output schema says how to read a field that is left out. Tables found by discovery now carry `partition_field` and `require_partition_filter: true`, so a missing one never hides a required filter. `list_metrics` leaves out empty `description`/`synonyms`/`source_tables`/`owner`/`dimensions` and `display_name` when equal to `name`. `describe_table` is unchanged.
- **Clients must read `tools/list` again after this upgrade.** Output schemas are closed, so the two new optional fields (`metadata_note` in `list_tables`, `sql` in `run_metric`) fail validation in a client that validates results and still holds the 0.5.0 schemas. A client that reconnects, or does not validate, needs nothing.
- **`get_metric` answers with the metric the question names.** Generic words (`average`, `total`, `number`, `count`, `rate`, `per`, and the Dutch `aantal`, `gemiddelde`, `totaal`) no longer match on their own; they only break ties, or count when a name has nothing else (`Day rate`). A name or synonym the question holds whole comes before one that shares as many words but has more (`revenue` finds `Total revenue`, not `Wage share of revenue`), and tied answers keep close runners-up in `other_matches`. Singular and regular plural find each other. When nothing matches, it says so and lists the closest visible names, marked as no match.
- **`get_metric` says which word it could not place.** When it answers by words and a word of the question is not in the name or synonym that matched, `clarification` names it and tells the agent to say what the metric counts instead of presenting it as the answer: `average order value` that finds `Orders` gets `value`. Words that say when, and whole sentences (`how many orders did we ship`), get no hint. `ambiguous` still means a tie only.
- **`get_concept` finds a page by the words in its title, ID or tags.** `concepts[].tags` in `gateway.yaml` and `tags` in OKF Markdown frontmatter are loaded. The question must fall within a title, ID or tag, or hold one whole: one shared word is not a match. Titles and IDs come before tags; part of a compound word (`omzet` in `Omzetbelasting`) still finds a title. When nothing matches, it lists up to 20 visible concept names.
- **Asking for a hidden metric or concept by its name is a denial.** It no longer returns a visible one that only shares a word with it. Tags of hidden concepts are never used for the denial.
- **Readable SQL in `run_metric` (`sql`).** The query that ran, without the internal filter bitmasks and with filter values written as literals (BigQuery still receives typed query parameters). It names only the table or view and the columns the caller may read, and is the first thing left out when a result would pass 64 KiB.
- **One text where a list is expected.** `synonyms: turnover` and `tags: refunds` in `gateway.yaml` are one entry, no longer one per letter.

## 0.5.0

Two-way **Questions from the data team** with zero BigQuery write IAM, a bundled zero-egress MCP App (`ui://refdesk/questions`), resolution DMs and a validated question-draft helper, plus post-0.4.0 polish and committed-head config isolation.

- **Questions read path and demand exclusion (#32).** New `questions.yaml` ledger (`schemas/questions.v1.schema.json`) loaded alongside `gateway.yaml` with `project_map` rewriting, a 24 KiB authored-content budget, and closed-world visibility across `audience_groups`, `owner`, and every referenced table and metric. New `list_questions` and `get_question` tools (in the `questions` toolset) return question context, glossary terms, dated facts, static dated tables, and up to 3 sequential executable metric evidence queries bounded by one 45-second deadline, one throttle unit, a `DONE`-only fail-closed byte allowance, and bounded `RowIterator` paging, fitted inside the 64 KiB response cap. Evidence queries stamp `question_id` in telemetry and are excluded from `v_recurring_queries`, `v_metric_and_table_gaps`, `v_friction_sessions`, `v_demand_clusters`, and `synth-ticket`.
- **Zero-write-IAM answers, two-dataset Terraform, read-back, CLI and isolation checks (#33).** New `answer_question` tool emits unbuffered `dev.refdesk.question_answer.v1` JSON lines to stdout; on startup with `questions.yaml`, the ASGI lifespan emits one `__schema_init__` record (failing startup closed if stdout cannot be flushed) so the Cloud Logging sink creates the full schema (`actor_groups` as `REPEATED STRING`) before serving traffic. Two-dataset Terraform rollout (`enable_questions` Stage 1, `create_question_views` Stage 2): private `mcp_questions` managed exclusively through `google_bigquery_dataset_access` (preserving authorized views across repeated `terraform apply` runs) and `mcp_questions_read.v_question_answers_public` as the sole answers view readable by the gateway service account. Two-query read-back keeps OAuth callers' latest explanation private to its author (latest answer replaces earlier ones per question) while shared-key and anonymous answers remain append-only with `explanation` withheld from peers (`v_question_answers_public` projects `NULL`). Adds `list_tables.open_questions`, the `review_open_questions` prompt, `refdesk questions [--share]`, `refdesk views --include-questions` (4 new views in byte-for-byte parity with `terraform/views.tf`), `refdesk verify-isolation --check-questions --require-question-views`, and evals E46–E48 + mutation M13.
- **Bundled zero-egress MCP App `ui://refdesk/questions` (#34).** Self-contained interactive HTML/SVG/JS app served via `io.modelcontextprotocol/ui` (`text/html;profile=mcp-app`) under a zero-egress CSP (`connectDomains`, `resourceDomains`, `frameDomains`, `baseUriDomains` all empty) and `textContent`-only DOM rendering. Renders the question list, detail view, dated facts, static tables, honest SVG metric charts (with event markers and null/truncated gap handling instead of fabricated zeroes), prior answers, and a two-step Review & Confirm submission flow with uncertain-delivery recovery (`Check my answer` / `Submit again anyway`) and display-only fallback when a host omits `hostCapabilities.serverTools`. Raises the `tools/list` wire-budget cap from 24,000 to 28,000 bytes (peaking at 27,745 bytes).
- **Resolution notifications and validated question-draft helper (#35).** New `refdesk notify-question-resolved` diffs two committed estate revisions (`--base`, `--head`), resolves verified respondent emails from `v_question_respondents` before sending any DM, bounds Slack `429 Retry-After` retries (60 s per retry, 300 s total), sends data-free DMs (identifiers and links only), and ships an example GitHub Actions recipe (`examples/notify-question-resolved/`) with a `github.run_attempt` re-run guard. New `refdesk question-draft` CLI (with `flock`-locked, `0o600`-temp, symlink- and rollover-safe `--write`) and maintainer `triage_mcp.draft_question` validate candidate questions against `questions.v1` and live estate contracts without echoing secrets or private input in errors.
- **Post-0.4.0 polish and config-isolation hardening (#36, #39).**
  - `refdesk inspect` warns on undeclared or ambiguous `gaps.yaml` tables; `gaps.py`, `shipped.py`, and `spec.py` resolve `gateway.yaml` overlays via `physical_tables()` so overlaid tables are no longer hidden while competing Stringline contracts stay fail-closed Tier B (`ambiguous_target` / `related_table_unresolved`).
  - `report_feedback` secret screening rejects GitHub fine-grained (`github_pat_`) and GitLab (`glpat-`) personal access tokens (including Markdown-wrapped forms); `follows_up` and `related_tables` validation errors no longer print raw regexes; `examples/notify-shipped/README.md` documents the exact `dataViewer` + `jobUser` IAM grants; `tests/conftest.py` preserves process root logging handlers across tests.
  - `load_gateway_config` and `load_gateway_config_with_meta` accept an explicit `env` mapping; committed-head loads (`notify-shipped`, `notify-question-resolved`, and `spec-check --stage post`) pass `env={}` instead of mutating `os.environ` or reading ambient `REFDESK_*` environment variables.

### Upgrading

1. **Refresh `v_events` and the four demand views (`v_recurring_queries`, `v_metric_and_table_gaps`, `v_friction_sessions`, `v_demand_clusters`).** Update `v_events` first so it projects `question_id` and the demand views exclude question evidence queries:
   - **Without Terraform:** run `refdesk views --config gateway.yaml --print --view v_events --view v_recurring_queries --view v_metric_and_table_gaps --view v_friction_sessions --view v_demand_clusters` and apply the SQL with `bq query --use_legacy_sql=false`.
   - **With Terraform:** re-apply `terraform/` (`views.tf` matches `refdesk views` byte for byte).
   - Until `v_events` is refreshed, `refdesk synth-ticket` stops with a message naming `question_id`.
2. **`notify-shipped` environment handling (behavioral change).** `refdesk notify-shipped` no longer reads ambient `REFDESK_BILLING_PROJECT` or other `REFDESK_*` environment variables when loading the committed `--head` configuration. Pass `--billing-project` explicitly if your workflow overrides the committed `bigquery.billing_project`.
3. **Optional: enable Questions from the data team.**
   - **Stage 1:** set `enable_questions = true` and `create_question_views = false` in Terraform, then apply (creates `mcp_questions`, `mcp_questions_read`, the log sink, and read grants).
   - **Deploy:** add `questions.yaml` beside `gateway.yaml`, build and deploy the gateway image (startup `__schema_init__` creates `mcp_questions.run_googleapis_com_stdout`).
   - **Stage 2:** after 1–2 minutes, set `create_question_views = true` and apply (creates the 4 question views and authorizes `v_question_answers_public` on `mcp_questions`). Without Terraform, run `refdesk views --config gateway.yaml --include-questions --print`.
   - **Verify:** run `refdesk verify-isolation --config gateway.yaml --check-questions --require-question-views` as the gateway reader service account.

Install it from PyPI:

```sh
uv tool install refdesk==0.5.0
# or
pip install refdesk==0.5.0
```

## 0.4.0

Filtered and grouped `run_metric` over ODCS dimensions, the shared Stringline executable metric SQL grammar, feedback follow-up chains and `gaps.yaml`, packaged BigQuery view SQL (`refdesk views`), actionable worded `data_gap` tickets, compact `run_query` responses and clearer rate-limit and isolation diagnostics.

- **Executable metric SQL grammar and lenient offline loading (#24).** `run_metric` now accepts conditional expressions inside aggregates — `IF(cond, x, y)`, searched and simple `CASE ... WHEN ... THEN ... [ELSE ...] END`, `COUNTIF(cond)`, `[NOT] IN (literal list)`, `[NOT] BETWEEN`, `IS [NOT] NULL`, `DATE 'YYYY-MM-DD'` literals, bare `BOOL` columns, `AND`/`OR`/`NOT` — validated against the vendored Stringline metric SQL grammar (183 shared conformance cases) before compilation. Compiled metric queries alias the source table (`__refdesk_src`, moving on collision) so a column with the same name as its table resolves to the column, not a table struct. Offline and triage CLI commands (`inspect`, `triage`, `synth-ticket`, `demand`, `spec`, `views`) load leniently so one broken executable metric never stops unrelated work, while `refdesk serve`, `GatewayRuntime`, `SemanticEngine` and `spec-check` stay strictly fail-closed. `refdesk inspect` reports `invalid_executable_metrics` and `excluded_metric_dimensions`.
- **`run_metric` filters, `group_by`, `date_grain` and `unmatched_filter_values` (#18).** Contract columns marked `semanticType: dimension` (with optional `enum`) can filter or split an executable metric without leaving `run_metric`: single- or multi-value `filters`, `group_by` (up to 3 dimensions), `date_grain` (`day`, `week` starting Monday, `month`) and `max_rows`. Every filter value is bound as a typed BigQuery parameter (`ARRAY<...>` / scalar) on both dry run and execution, with Gate 1 continuing to refuse `@param` and `?` in `run_query`. Access stays closed-world against effective overlays (denying restricted or unlabelled columns like unknown dimensions). Multi-value filters (2+ distinct values) compute zero-extra-byte `INT64` `BIT_OR` simple-`CASE` bitmasks in the same query, folded and stripped before the 64 KiB row fit (with a mask-free fallback under tight `max_sql_chars` and stable mask-free `sql_fingerprint`s), reporting `unmatched_filter_values` and a readable `note` whenever rows matched and no groups were truncated; zero matched rows keep the no-match note.
- **Feedback follow-ups and visibility-gated `gaps.yaml` (#26).** `report_feedback` accepts optional `follows_up` (`fb_<hex>`, omitted from logged payloads under `requester_identity: none`). `v_demand_clusters` and `v_feedback_requesters` resolve bounded 1–3 hop chains over 180 days with cycle detection: a root and its follow-ups count as one request in `v_demand_clusters`, all chain IDs join `feedback_ids`, and `v_feedback_requesters` returns only rows with `requester_email` plus `cluster_key` verified by `notify-shipped`. `gaps.yaml` (`schemas/gaps.v1.schema.json`) lets teams record tracked gaps (`open`, `in_progress`, `partly_shipped`, `shipped`) surfaced as visibility-gated, 64 KiB-budgeted `known_gaps` in `list_tables` and `report_feedback` without revealing hidden tables; `refdesk inspect` warns on stale gaps already recorded in `shipped.yaml`.
- **Packaged BigQuery views (`refdesk views`, #19).** All nine Stage 3 telemetry, feedback and demand views are packaged inside `refdesk` in byte-for-byte tested parity with `terraform/views.tf`. Non-Terraform operators can run `refdesk views --config gateway.yaml --print` (or `--billing-project` and repeatable `--view`) to print dependency-ordered `CREATE OR REPLACE VIEW` statements. CLI commands that read the views report a clear upgrade message (`EvidenceUnavailable`) when run against an older view missing `follows_up` or `cluster_key`.
- **Actionable `data_gap` tickets, `shipped.yaml` types and graceful 403 probe fallback (#20, #21, #22).** `synth-ticket` now turns worded `data_gap` reports into actionable tickets with a clean first-sentence title (no HTML entity double-escaping), `related_tables` (`schemas/ticket.v1.schema.json`), standalone vs ODCS targets and `unique_actors >= 1` while `spec.v1` stays identifiers-only. `synth-ticket --live-bq` probes every `allowed_datasets` entry gracefully on 403, stops on transport or quota errors, and gives redacted IAM advice matching the refusal phase. `shipped.v1` adds `add_table` and `change_definition` fixed templates, `whats_new` deduplicates repeated announcements canonically before applying the new default `max_entries: 10`, `shipped-add --change-type` is gated on `tier_a_safe`, and `refdesk inspect` warns when `whats_new` is configured without a `shipped.yaml`.
- **Compact `run_query`, exact feedback wait times and upstream metadata warnings (#23, #25).** `run_query` accepts `format: "columns"` to return positional row arrays against `columns` (fitting more rows within the 64 KiB cap while keeping `content` and `structuredContent` identical and keying cache/singleflight by format; truncation hints suggest `format: "columns"` only when at least one row fits). `FeedbackRejected` reports the exact wait time until the oldest report leaves the rolling 1-hour window (read under the limiter lock), and docs clarify per-instance budgets and shared keys. `refdesk verify-isolation` warns clearly when the reader service account lacks upstream `tables.get` or `datasets.get` metadata access for `data_as_of_utc`.

### Upgrading

1. **Refresh four BigQuery views (`v_feedback`, `v_feedback_inbox`, `v_feedback_requesters`, `v_demand_clusters`).** Update `v_feedback` first because the other three select `follows_up` from it:
   - **Without Terraform:** run `refdesk views --config gateway.yaml --print --view v_feedback --view v_feedback_inbox --view v_feedback_requesters --view v_demand_clusters` (or omit `--view` to print all nine in dependency order) and apply the SQL with `bq query --use_legacy_sql=false`.
   - **With Terraform:** re-apply the `terraform/` stack (`views.tf` matches `refdesk views` byte for byte).
   - Until refreshed, `refdesk triage` / `list_feedback_inbox` stop with a message naming `follows_up`, and `notify-shipped --dm-requesters` stops with one naming `cluster_key`.
2. **Run `refdesk inspect --config gateway.yaml`** before deploying. Review `invalid_executable_metrics` (`refdesk serve` still fails closed on them), `excluded_metric_dimensions`, missing `shipped.yaml` warnings, and stale `gaps.yaml` warnings.
3. **`whats_new.max_entries` default.** Unset configs now default to `10` entries (was `5`). Existing configs that set `max_entries` explicitly keep their value.
4. **Optional additions.** Declare `semanticType: dimension` (and optional `enum`) on ODCS contract columns to enable `run_metric` filters and `group_by`, and add `gaps.yaml` beside `gateway.yaml` to surface `known_gaps`.

Install it from PyPI:

```sh
uv tool install refdesk==0.4.0
# or
pip install refdesk==0.4.0
```

## 0.3.3

One estate served from several environments, `refdesk inspect` warnings for tables outside the data project, and Secret Manager replicas for organizations that restrict resource locations.

- **`bigquery.project_map` and `REFDESK_PROJECT_MAP`.** A map of source to target project (`acme-prod: acme-dev`) rewrites, before any access check, `data_project`, `allowed_datasets`, `authorized_view_upstream_datasets`, declared tables (Stringline contracts and Ossie sources, standalone `tables`) with their 3-part `id` aliases, 3-part `metrics[].source_tables`, 3-part policy `resource_id`s and 3-part `shipped.yaml` tables, also where `notify-shipped` and `spec-check` read them. Not rewritten: `billing_project` (set `REFDESK_BILLING_PROJECT`), `expected_policy_tag` taxonomy paths (their taxonomy and tag IDs are per project), raw metric `sql`, and free text (`description`, `instructions`, concept bodies). `REFDESK_PROJECT_MAP`, a JSON object, overrides the YAML map, which is still validated. The load fails on a project ID that is not 1-128 ASCII letters, digits, `-` or `_`, a null or non-mapping map, a blank or non-object `REFDESK_PROJECT_MAP` (`{}` turns the map off), a source given twice (exactly or in another letter case, in JSON or `gateway.yaml`, even when the environment map overrides it), two sources with one target, and chained or swapped entries. It also fails when a table, table `id`, policy, metric source or shipped entry already names a target project, which could collide with a mapped table or be served through a mapped dataset or rule, and when a dataset in `allowed_datasets` and one in `authorized_view_upstream_datasets` map to one dataset. An identity entry, in any letter case, is a no-op. A policy now compares a 3-part table `id` alias's project ID in any letter case, as it already did for physical names (dataset and table stay case-sensitive), and the map reads aliases and rules alike, so every alias keeps its allow or deny decision. Unqualified declarations keep the file's `data_project` when `REFDESK_DATA_PROJECT` names the target it maps to, as Terraform sets it. `spec-check` ignores `REFDESK_PROJECT_MAP` and reviews `project_map` like the other settings.
- **`refdesk inspect` warns about cross-project tables.** Its JSON carries `project_map` and `warnings`, one per served table outside `data_project`, each also printed to stderr as `Warning: ...`. Cross-project reads stay valid: the exit code stays `0`.
- **Terraform `secret_replica_locations`.** Empty (the default) keeps automatic replication on the gateway keys and actor hash salt secrets. A list of locations (`["europe-west4"]`) uses user-managed replication with one replica each, for organizations whose `constraints/gcp.resourceLocations` policy rejects automatic replication. Changing it on an existing secret replaces the secret and destroys its versions. `null` means the default.
- **Terraform `project_map`.** Reaches Cloud Run as `REFDESK_PROJECT_MAP` only when non-empty; the plan applies the gateway's validation rules. `null` means the default. HCL keeps the last of two identical keys without an error, so list each source once.

### Upgrading

No configuration change is required, unless `gateway.yaml` repeats a top-level `bigquery:` key, a `bigquery.project_map:` key or a key inside the map: that now fails the load instead of keeping the last. Scripts that parse `refdesk inspect` get two new keys, `project_map` and `warnings`.

Setting `secret_replica_locations` on an existing deployment replaces both secrets, and `terraform apply` destroys all their versions. First check which versions the service reads (the `version` in both `secret_key_ref` blocks: `latest`, or a number you pinned) and export each version in use (`gcloud secrets versions access <latest-or-number> --secret=<secret> --out-file=<file>`). After the apply, add the same bytes back, keeping the actor hash salt identical: a new salt changes every pseudonymous `actor_id` in telemetry and feedback. A recreated secret numbers its versions from `1` again, so point any pinned `version` at the restored number, then deploy a new revision. New Cloud Run instances cannot start until the versions they read are back. See [Upgrading to 0.3.3](https://refdesk.dev/docs/deploy-gcp/#upgrading-to-033).

Install it from PyPI:

```sh
uv tool install refdesk==0.3.3
# or
pip install refdesk==0.3.3
```

## 0.3.2

Pilot blockers: unlabelled columns fail closed for everyone, declared tables serve only reviewed descriptions, and `refdesk verify-isolation` proves served views do not expose the tables behind them.

- **Unlabelled columns are refused to every caller.** A contracted column without an explicit personal-data label (`personalData` in an ODCS contract's `customProperties`, `personal_data` in `gateway.yaml`) used to count as `none`. It is now refused before any group rule, a group exempt from the personal-data `forbid` included (`policy_denied`, rule `policy.unlabelled_personal_data`), in both profiles and both loaders: `run_query` refuses it before BigQuery, `describe_table`, skills, metric listings and `export-skill` leave it out, as do the partition and clustering hints of `list_tables`, `describe_table` and skills, an executable metric that reads it fails the load, and `spec-check` refuses a new column without a label. A null, empty or blank label counts as missing. A label that is not text, that is not ASCII letters, digits, `_` and `-` (a zero-width space included), or that is given twice with different values fails the load. `refdesk inspect` lists the `unlabelled_columns` of each table as the gateway serves it (a `gateway.yaml` overlay in place of the contract it supersedes) and their total, `unlabelled_column_count`. Triage marks such a column `unclassified`, classifies the request as `policy_restricted` and proposes labelling the column in its contract, since no group permit can serve it; another policy rule that fired gets its own review in `policies/*.cedar` beside the label. A spec records it as `policy_restricted` with no automatic change (`change_type: none`), so a human labels it. Triage's proposals to expose a column now label it as well: with the label its upstream contract declares, `unclassified` included, and `none` only when no contract labels it.
- **Reviewed descriptions only.** `list_tables` and `describe_table` describe a declared table and its columns only with the descriptions in its contract. BigQuery's live table and column descriptions, which anyone who can alter the table can rewrite, are no longer served for declared tables, even when the contract has none: a declared table without a column contract lists its live columns with empty descriptions. Undeclared tables found by standalone discovery (no table declared at all) keep their live, sanitized description; once any table is declared, an undeclared one that a dataset-wide `permit` lets a caller describe serves none either.
- **`refdesk verify-isolation`.** A new read-only operator command, run as the gateway's service account, that proves each declared view (or each `--view`, resolved by physical name, its project in any letter case, before any `id` alias) is readable while the physical tables behind it are refused. It reads the base tables from the view's own dry run and job on every run, so it follows a SQLMesh snapshot swap with no snapshot name configured; a referenced-table list BigQuery may have cut short (50 or more entries), or a job that resolved other base tables than its dry run, never passes. It then requires each base table, and each `--forbid-table`, to be denied by BigQuery in both a dry run and a `LIMIT 1` job and refused by the gateway's four gates: `outside_dataset`, or `policy_denied` for every combination of the groups that decide the table's access (each principal and `unless` group of a dataset rule naming it) and any `--groups`. Past 12 such groups it asks only none, each alone and all together, and a refusal of all of them is `INDETERMINATE` `gateway_group_search_incomplete`, never `PASS`. Cache off, every real job capped at `bigquery.limits.max_bytes_billed_gib`, no row value printed, text or `--json`; exit `0` only when every check passes. A standalone `physical_type` is read in any letter case. `verify-isolation` and `refdesk verify-tags --canary` report a dropped connection as an `INDETERMINATE` probe error, never a traceback.
- **`scripts/smoke_test.py --forbid-table`.** Repeatable; checks over live HTTP MCP that `run_query` answers `SELECT 1 FROM <table> LIMIT 1` with the gateway's own refusal of the table (outside the approved datasets or denied by policy) and no rows. Any other refusal, such as a missing partition filter, fails the check, as does a timeout or BigQuery error.

### Upgrading

1. **Label every column.** Unlabelled columns now fail closed unconditionally: non-personal columns must declare `personalData: none` (ODCS `customProperties: [{property: personalData, value: none}]`) or `personal_data: "none"` (`gateway.yaml`) explicitly. Run `refdesk inspect --config gateway.yaml` before deploying: each table's `unlabelled_columns`, and their total `unlabelled_column_count`, name every column that is now refused to everyone.
2. **Descriptions.** A declared table or column whose contract has no description now reads an empty one in `list_tables` and `describe_table`. Write the reviewed text into the contract.
3. **Isolation.** Run `refdesk verify-isolation --config gateway.yaml` as the gateway's service account after deploying, and again after every publication that swaps the table behind a view.
4. **Standalone `physical_type`.** A `gateway.yaml` table's `physical_type` must be `table` or `view` (any letter case); another value now fails the load.

Install it from PyPI:

```sh
uv tool install refdesk==0.3.2
# or
pip install refdesk==0.3.2
```

## 0.3.1

Hardening from a blind review of 0.3.0: misspelled settings fail the load, identity functions never reach BigQuery, ticket acceptance SQL passes the guard, demand counts only friction, `list_tables` reads metadata per page, and the OAuth Worker can turn off DCR and pin redirect hosts.

- **Unknown `gateway.yaml` keys fail the load.** Every mapping is checked: the top level, `server`, `bigquery`, `bigquery.limits`, `stringline`, `auth`, `telemetry`, `feedback`, `triage`, `demand`, and each entry of `tables`, `tables[].columns`, `metrics`, `concepts`, `policies` and `allowed_datasets`. The error names the section, the unknown keys and the closest known key, so `max_bytes_billed_gb: 1` no longer leaves the 10 GiB default in force. A `bigquery`, `bigquery.limits` or `server` key with nothing under it (`limits:`) fails the load with the section's name, as `auth`, `telemetry` and `feedback` do, and never stands for the defaults (a 10 GiB cap, `run_query` on); leaving a section out still means its defaults.
- **`refdesk inspect` shows `effective_limits`**: the byte caps (in bytes and GiB), row and SQL limits, timeout, result cache, partition span, per-caller throttle, strict profile and `disable_run_query` the gateway actually enforces.
- **Identity functions are refused.** `SESSION_USER()`, `SECURE_CONTEXT()`, `CURRENT_USER()` and `@@` system variables are `blocked_function` in the lexer, the AST and the full guard, wherever they appear (including a partition bound), so a query can no longer read the gateway's own service-account identity. A bare `current_user` without parentheses is a column, as in GoogleSQL, and is checked against the contract like any other.
- **Connector keys stay out of Cloud Build and local images.** `.gcloudignore` excludes `keys.json`, `*.key.json`, `terraform/keys.json` and `.env` files, `.dockerignore` excludes the same key and `.env.*` files at any depth, and the deploy guide writes the keys file to a private `mktemp` file and deletes it after `gcloud secrets versions add`.
- **Ticket acceptance SQL passes the guard.** Synthesized tickets bound a required partition filter to the last 7 dates (fewer under a smaller `max_partition_span_days`) with bounds of the partition column's contracted type (`DATE`, or a `TIMESTAMP` or `DATETIME` range from midnight UTC of its first date, so a one-day span still reads all of today; placeholders to fill in for an integer-range partition). They quote contracted column, partition column and metric alias names, and a requested missing column given as a single name (`group`), never `SELECT *` a contracted table, and check a contract-only column with a plain projection that `GEOGRAPHY` and `JSON` columns allow. When the gateway would still refuse the check, its SQL says why first: an ingestion-time `_PARTITIONTIME` or `_PARTITIONDATE` partition that the table's column contract does not list yet, or any such partition under `strict_flat_schema`, whose live-schema check never finds a pseudo-column; or an integer-range partition under `max_partition_span_days`, which evaluates only date and time bounds. A `missing_metric` check names `get_metric` plus a formula placeholder that cannot pass before the metric exists. The feedback's `suggested_grain` is carried into `demand_evidence` and the ticket Markdown, and `synthesize_ticket` strips control, bidi and tag characters from it.
- **Demand counts friction only.** `policy_denied` refusals from `run_query` and `run_metric` count as failed queries; a denied `describe_table`, `get_metric` or `get_concept` is friction but not a failed query. Healthy traffic (answered queries, successful lookups) on the feedback's tables no longer adds actors, related events or priority. `run_query`'s `policy_denied` event now names its `tool`, and the `v_events` view has a new `tool` column.
- **`list_tables` reads metadata per page.** A cold page calls `tables.get` only for the tables it measures, not once per catalog table; cursors and the 64 KiB page contract are unchanged.
- **OAuth Worker consent and registration.** The consent page shows the full redirect URI, as percent-encoded ASCII so Unicode in its path cannot disguise it, and the client ID, and marks every client without a CIMD domain as unverified. A redirect URI longer than 2,048 characters as written or percent-encoded is refused at DCR (`invalid_redirect_uri`) and at `/authorize`, consent and the callback, whatever registered the client and whatever port a loopback client adds, so the page never shows a cut address. Optional `DISABLE_DCR: "true"` stops advertising and serving `/register` (CIMD and existing clients keep working); optional `ALLOWED_REDIRECT_HOSTS` limits registration, `/authorize`, consent and the callback to `https` (or loopback `http`) redirect URIs on exact hostnames, and DCR ignores a private-use callback listed beside them, such as Cursor's.
- **Docs.** A credential-free 5-minute demo (`python -m evals serve`), the Terraform stack's release pin, and the landing diagram's cost claim (`Bounded dry-run caps`).

### Upgrading

1. **Configuration.** Run `refdesk inspect --config gateway.yaml` before deploying: a key the gateway never read before (a typo, or a setting from another tool) now fails the load with its name and section. Check `effective_limits` against the caps you meant to set.
2. **Queries.** SQL that called `SESSION_USER()`, `SECURE_CONTEXT()`, `CURRENT_USER()` or read `@@` variables is now refused before BigQuery.
3. **Triage.** Priorities can drop for feedback whose evidence was mostly healthy traffic on the same tables, or whose failed-query count came from denied metadata lookups. Re-apply the Terraform views (`create_ri_views = true`) before running 0.3.1's `refdesk synth-ticket` or `triage-mcp`'s `synthesize_ticket` against live telemetry: their evidence query reads the new `v_events.tool` column.

Install it from PyPI:

```sh
uv tool install refdesk==0.3.1
# or
pip install refdesk==0.3.1
```

## 0.3.0

Executable metrics, operator-owned BigQuery policy tags with a strict flat-schema profile and `verify-tags`, a fail-closed Tier A tag probe, direct Entra ID and Okta pilots, and an OAuth Worker without refresh tokens by default.

- **`run_metric`.** A metric marked `executable: true` with a `date_field` (a contracted `DATE` column of its one source table) runs through the new `run_metric(metric_id, start_date, end_date)` tool in the new `metric_query` toolset: Refdesk compiles the metric's own aggregate for the date range, with no SQL from the agent, and runs it through all four gates, the byte caps, the result cache and singleflight. Executable metrics are checked when the configuration loads (one contracted source table inside `allowed_datasets`, a `DATE` `date_field` that is the partition column where a partition filter is required, a strict aggregate-only grammar, a unique name) and fail the load otherwise. Lookups are exact; a metric the caller may not run, including one whose view Layer 4 refuses, gets the same answer as one that does not exist. A value too large to return is an error, never a null. Metrics stay discovery-only unless marked.
- **Metrics-only servers.** `server.disable_run_query: true` registers no `run_query`: it leaves tool lists, `tools/call`, instructions, skills, prompts and resources. `scripts/smoke_test.py --metrics-only` checks such a server: `run_metric` offered, `run_query` absent, `report_feedback` optional.
- **Per-instance throttle.** Optional `bigquery.limits.actor_requests_per_minute` caps `run_query` and `run_metric` calls per caller in any rolling 60 seconds on each instance (off by default). It is not a distributed or byte budget.
- **Selectors.** `?toolsets=` and `X-MCP-Toolsets` accept `metric_query`; the invalid-selector answer lists it, from the gateway and from the example OAuth Worker.
- **Specs.** An automated `add_canonical_metric` spec that adds an executable metric is refused (`new_metric_executable`).
- **`expected_policy_tag`.** A `gateway.yaml` column may name the full BigQuery policy tag the warehouse owner attached to it. Such a column is never served to any group: `run_query` refuses it (`bigquery.policy_tag`), `describe_table` and skills omit it, and an executable metric that reads it fails the load. Refdesk never creates or changes taxonomies.
- **Strict flat-schema profile.** Opt-in `bigquery.strict_flat_schema: true` serves only contracted flat scalar columns: `STRUCT`/`RECORD`, `ARRAY`, `JSON` and unknown types are denied in `run_query` and `run_metric` and hidden from `describe_table` and skills, tables without a column contract are not served, the dry run's and the executed job's result schemas must be flat, every column a query reads must be flat in the live table too (read fresh, by physical identity, so a contracted `STRING` the warehouse holds as a `RECORD` cannot leave through `TO_JSON_STRING(...)`; a table it cannot read fails the query with the classified BigQuery error, and a read that times out with `BigQuery error (timeout)` and its reference, never the query-job timeout text), `list_tables`, `describe_table` and exported skills name a partition field only when the caller is served it (`list_tables` and `describe_table` a clustering field likewise), and every job runs with `use_query_cache=False`, with no result cache (`limits.result_cache_s` must be `0`, or the load fails) and no singleflight. A contract column without a type, in `gateway.yaml` or a Stringline contract, now has an unknown (empty) type instead of an assumed `STRING`: the profile denies it, and with the profile off `describe_table` shows the live type or an empty one.
- **Case-sensitive table identity.** Dataset and table names keep their spelling wherever Refdesk decides access or checks the warehouse: the `allowed_datasets` boundary (gates 3 and 4), table declarations, `permit` rules, the strict profile's live schema read and `verify-tags`, so `curated.Orders` and `curated.orders` are two tables (only the project ID ignores case). A `forbid` still matches any spelling, and a query that names a declared table in another letter case is refused (`gateway.table_name_case`), with the case hint only for a caller who may query the declared table and the ordinary denial for anyone else. Declarations whose dataset and table names differ only in letter case fail the configuration load, since a dataset created with `is_case_insensitive` would read them as one table under two contracts. Gate 4 names an upstream table only when the query typed it with the same dataset and table spelling. A table declared in both a Stringline contract and a `gateway.yaml` overlay is listed once, as its overlay, in `list_tables` and exported skills, so a partition field the overlay tags is never printed.
- **Unscoped `export-skill`.** Without `--groups`, the export still leaves out every metric, and its SQL, that reads a column or table no caller may read: a policy-tagged column, a column or table the strict profile never serves, or a `forbid` that names no principal and exempts no group.
- **Redacted BigQuery errors.** Always on in the public gateway (`refdesk serve`): a BigQuery error reaches the caller as `BigQuery error (<class>): <fixed text>` plus `Reference: <rid>`, and telemetry as its type, BigQuery reason code and class, even with `telemetry.log_refused_sql: true`. A Google API or credential error outside a job call (`RetryError`, missing or expired credentials) is answered the same way, no longer as `Internal query execution error.`. Failed metadata lookups are logged the same way. The local maintainer server `refdesk triage-mcp` is not redacted.
- **`refdesk verify-tags [--canary] [--json]`.** Read-only: compares declared `expected_policy_tag`s (and, under the strict profile, every physical column) with `tables.get` metadata as `PASS`, `DRIFT` or `INDETERMINATE`, with etag and last-modified. `--canary`, run as the reader, sends a dry run and a bounded `LIMIT 1` job with the cache off for a permitted sibling column and each tagged column: only sibling readable and tagged denied passes; both denied is `FAIL` (`broken_grant`), a readable tagged column `DRIFT` (`tag_not_enforced`), including one a job reads after a failed dry run, while a tagged dry run that ran before a job that failed or was skipped over the byte cap is `INDETERMINATE` (`probe_error`); the sibling must run in both phases. A physical table declared twice is checked as the gateway serves it (the last declaration, so a `gateway.yaml` overlay over a Stringline table; another table's `dataset_id` never stands in for it), and a BigQuery client it cannot build is one `INDETERMINATE` `client_unavailable` finding instead of a traceback. Exits `0` only when everything passed.
- **Fail-closed Tier A tag probe.** The live column probe reads policy tags from `tables.get`; Tier A needs a positively untagged field of a physical table. A tagged column, a `RECORD` with a tag on any nested field included, stays Tier B (`policy_tagged`) with its name and schema withheld from the spec and issue; a view or unreadable metadata stays Tier B (`policy_tags_unknown`). `spec.v1` records the positive observation as `schema_facts.columns[].policy_tags: []`; specs filed earlier lack it and are refused by `spec-check --offline-trust-spec` and `--stage post` until rebuilt with `--live-bq`.
- **Direct Entra ID and Okta (pilot).** Optional `REFDESK_OAUTH_SUBJECT_CLAIM` (`sub`, the default, or `oid`), `REFDESK_OAUTH_TENANT_ID` and `REFDESK_OAUTH_REQUIRE_GROUP_MAP` let the gateway verify a direct identity provider's access tokens. With `oid`, a token without a non-empty `oid` is `401`, never read from `sub`, and startup requires `REFDESK_OAUTH_REQUIRED_SCOPES`, so an app-only token (roles, no delegated `scp`) is `403 insufficient_scope` and never an actor. A pinned tenant requires an exact `tid` (`401` otherwise, before any scope check). `REFDESK_OAUTH_REQUIRE_GROUP_MAP="true"` refuses startup unless the group map is non-empty and maps every value to a `group:<ns>/<name>` group, so no raw claim value passes through. The authentication docs add Entra ID and Okta pilot recipes with acceptance steps; neither is verified end to end with any client yet. New fields go after the existing `OAuthConfig` fields, so positional construction keeps its meaning.
- **Requestable scope in challenges.** A `403 insufficient_scope` names `REFDESK_OAUTH_SCOPES` when set (what a client requests, such as Entra's `https://<resource>/mcp.access`), otherwise the required scopes, which are compared with the token's own `scp` or `scope` values.
- **Terraform OAuth settings.** New `oauth_authorization_servers`, `oauth_groups_claim`, `oauth_required_scopes`, `oauth_subject_claim`, `oauth_tenant_id` and `oauth_require_group_map`, each passed to Cloud Run only when set. `oauth_resource` must be `https://`; an empty one falls back to `oauth_audience` only when that is an `https://` URL, so an Entra application ID is no longer copied into `REFDESK_OAUTH_RESOURCE` (where it failed startup). An explicit `oauth_resource`'s host joins `REFDESK_ALLOWED_HOSTS`. `oauth_scopes` refuses `offline_access`. The plan refuses `oauth_require_group_map` without a map and `oauth_subject_claim = "oid"` without required scopes.
- **OAuth Worker: no refresh by default, 15-minute access tokens.** `REFRESH_TOKEN_TTL_SECONDS` now defaults to `0` (no refresh tokens) instead of seven days, and access tokens last 900 seconds instead of an hour; a finite refresh window from 960 seconds to 30 days is an explicit opt-in. With refresh off, a refresh token from before is refused with `invalid_grant` only once the Worker has marked its grant revoked in KV, deleted its access tokens and then deleted the grant; if KV fails at any step, the client gets a retryable `503 temporarily_unavailable` and a retry while refresh is still off finishes the job. Refresh checks that `revoked_grant:` marker, so once it has propagated (KV, usually within 60 seconds — best-effort, not a strict guarantee), turning refresh back on cannot revive the grant, even if a refresh the previous version had already accepted writes it back during the rollout. The docs explain the best-effort wait, failed marker-write retries, and keeping refresh disabled on every serving version past pre-cutover grant expiry for a strict gap-free cutover. Previously this answered `unsupported_grant_type`, which left the grant to come back if refresh was turned on again. The README and authentication docs describe the rollout for existing grants, the `wrangler kv` revocation commands and the Worker as a second cloud on the data path.

### Upgrading OAuth deployments

1. **Worker sessions.** After deploying the new Worker, users sign in again when their access token expires. Refresh tokens issued before are revoked on first use; to keep seven-day refresh, set `REFRESH_TOKEN_TTL_SECONDS: "604800"`. Changing one positive refresh window to another affects new sign-ins only: existing grants keep their original expiry until revoked. To sign everyone out at once, block `/token` with a WAF custom rule (Worker settings cannot stop code exchanges and refreshes together), let in-flight requests finish, delete the `grant:` and `token:` keys in `OAUTH_KV`, list both prefixes again after propagation, then remove the rule (the Worker README has the steps).
2. **Terraform.** Remove `offline_access` from `oauth_scopes`, which is space-separated and no longer accepts commas. A deployment whose `oauth_audience` is not an `https://` URL and that sets no `oauth_resource` no longer receives `REFDESK_OAUTH_RESOURCE`; set `oauth_resource` to the canonical MCP URL. Setting `oauth_resource` also admits its host in `REFDESK_ALLOWED_HOSTS`, which rolls a new revision. `oauth_resource` and `oauth_authorization_servers` follow the gateway's URL rules at plan time: a port from 1 to 65535, no `#fragment`, and bracketed IPv6 hosts allowed. `oauth_require_group_map` needs `oauth_group_map` to be a non-empty JSON object.
3. **Telemetry.** Switching the issuer (Worker to direct provider) or `REFDESK_OAUTH_SUBJECT_CLAIM` gives every user a new `actor_id`.

Install it from PyPI:

```sh
uv tool install refdesk==0.3.0
# or
pip install refdesk==0.3.0
```

## 0.2.1

Demand-cluster parity, privacy-first defaults, exact NUMERIC values, OAuth and Host hardening, and honest copy.

- **Bare-column demand.** A report naming a bare column (`missing_entity: discount_code`) with exactly one related table now clusters with that table's column (`column:curated_mart.orders_daily.discount_code`), joining its policy denials, in `v_demand_clusters` and in Refdesk alike. `v_feedback_requesters` projects `related_tables`, so `notify-shipped` keys requesters the same way. `report_feedback` now refuses a blank `related_tables` entry or a stray backtick instead of dropping or rewriting it, so a stored report keys like the one sent; its tool schema now accepts an entry in one pair of backticks or with surrounding whitespace, which is stored unquoted and trimmed.
- **Strict config Booleans.** `feedback.enabled`, `telemetry.*` switches, `tables[].require_partition_filter` and the new `auth.allow_static_keys_with_oauth` accept only YAML `true`/`false`; a quoted `"false"`, `0` or `null` fails the load. A present `feedback`, `telemetry` or `auth` section must be a mapping (`null` fails the load, as in 0.2.0); omitted or `{}` means the defaults. ODCS `requirePartitionFilter` accepts Booleans or `"true"`/`"false"`.
- **SQL-free failure telemetry.** `telemetry.log_refused_sql` is off by default, and parser, provider and internal failure reasons no longer quote SQL unless it is on. Gate 4 refusals no longer name upstream tables the caller cannot see.
- **Exact NUMERIC.** `run_query` returns `NUMERIC` and `BIGNUMERIC` cells as exact fixed-point strings, as BigQuery's REST API does.
- **OAuth only by default.** With `REFDESK_OAUTH_*` set, static keys are ignored unless `auth.allow_static_keys_with_oauth: true`. New optional `REFDESK_OAUTH_REQUIRED_SCOPES` enforces scopes (403 `insufficient_scope`); `REFDESK_OAUTH_SCOPES` stays discovery-only.
- **Host first.** With allowed hosts configured, a request without exactly one allowed `Host` gets `421` before discovery, `405`, challenges or token checks. Without a resource or allowed hosts, OAuth discovery returns `404` and challenges reflect no host. `refdesk serve` trusts forwarded headers from loopback unless `REFDESK_FORWARDED_ALLOW_IPS` is set.
- **Scoped skill export.** `export-skill` without `--groups` warns on stderr when policies exist; docs pass `--groups`.
- **Docs and site.** Alpha status, catalog-defined metric SQL, the supported Cedar subset, host-prompted feedback approval, where data goes, hard per-job versus approximate daily cost limits, what `data_as_of_utc` means, and a homepage `gateway.yaml` that loads and governs as shown.

### Upgrading from 0.2.0

1. **Re-apply the BigQuery views before upgrading the CLI.** The 0.2.1 CLI reads `related_tables` from `v_feedback_requesters`. Clusters for bare-column reports get a new `cluster_key`; records that stored the old `entity:` key keep it, and `notify-shipped` notifies nobody for an entry whose key no longer matches.
2. **Opt in to mixed authentication.** If static keys must keep working on an OAuth deployment, set `auth.allow_static_keys_with_oauth: true` before rolling out.
3. **Parse NUMERIC strings.** Clients that do arithmetic on `NUMERIC` or `BIGNUMERIC` cells must parse the strings.

Refused SQL text is no longer logged by default; set `telemetry.log_refused_sql: true` to keep it.

Install it from PyPI:

```sh
uv tool install refdesk==0.2.1
# or
pip install refdesk==0.2.1
```

## 0.2.0

Skills over MCP, OAuth Client ID Metadata Documents, connection diagnostics, and untrusted-text hardening.

- **Skills over MCP (SEP-2640).** Upgraded to `mcp[skills]>=2.4.0,<2.5`. The gateway now serves a deterministic, LRU-cached, group- and toolset-scoped warehouse skill (`skill://<slug>/SKILL.md` with `references/{metrics,tables,concepts}.md`) over MCP `2026-07-28`, with startup size/name checks, zero-grant discovery handling, unambiguous lookup keys, and fault-isolated `resources/list`.
- **Scoped skill export hardening.** `refdesk export-skill` now filters hidden tables/datasets/metrics/concepts, restricted columns, and disabled tools from table instructions/descriptions, metric display names/synonyms (including frontmatter), and concept text.
- **Connection diagnostics (`gateway_context`).** Added a read-only diagnostic tool (`title="Connection diagnostics"`) reporting server name, sanitized client, sign-in mode, access groups, visible toolsets, BigQuery location, dry-run and billed byte caps, row cap, partition span limit, and feedback status without leaking emails, actor IDs, or config digests.
- **Untrusted text sanitization.** Strips 7-bit/8-bit ANSI CSI and OSC escape sequences, C0/C1 controls, bidi overrides, and Unicode Tag characters from untrusted BigQuery metadata and triage text (preserving raw `run_query` cells and lookup keys), and annotates `RunQueryOutput.rows` as untrusted data.
- **Cloudflare OAuth Worker CIMD.** `examples/cloudflare-oauth-worker/` now supports OAuth Client ID Metadata Documents (`client_id_metadata_document_supported: true`) behind `global_fetch_strictly_public` with `fallback=false`, displays `clientDomain` on the consent page, handles rotated redirect URIs and `CimdFetchError` cleanly, and keeps `/register` (DCR) active as a fallback.
- **Client connection guide & `llms.txt`.** Added `/docs/connect/` (Claude.ai, Claude Team/Enterprise, Claude Code, Codex, Cursor, ChatGPT setup + Client Support matrix) and static `/llms.txt` on `refdesk.dev`.

Install it from PyPI:

```sh
uv tool install refdesk==0.2.0
# or
pip install refdesk==0.2.0
```

## 0.1.0

The first public release.

- **Read-only MCP gateway.** `refdesk serve` exposes approved BigQuery
  tables over MCP Streamable HTTP with seven tools (`list_tables`,
  `describe_table`, `list_metrics`, `get_metric`, `get_concept`, `run_query`,
  `report_feedback`), byte-bounded results and signed cursors.
- **SQL guard.** Every query passes a GoogleSQL lexer, scope-aware column
  resolution, partition-filter and cost caps and a BigQuery dry-run before
  it runs. DDL, DML, scripts and metadata tables are refused.
- **Policies.** Cedar or YAML group rules for tables and columns, contract
  column allowlists and `personalData` restrictions.
- **Semantic layer.** Loads a Stringline v0.1 estate (ODCS contracts,
  Apache Ossie metrics, OKF context) or standalone YAML, and exports a Claude
  skill.
- **Authentication.** Group-bound Bearer keys, or OAuth 2.1 / OIDC JWTs with
  salted, hashed actor IDs; the Cloudflare Worker example is an OAuth 2.1
  front door.
- **Telemetry, feedback and demand.** Query telemetry and user-confirmed
  feedback reach BigQuery through Cloud Logging sinks with zero write IAM.
  `refdesk triage`, `synth-ticket`, `triage-mcp`, `demand`, `spec`,
  `spec-check`, `shipped-add` and `notify-shipped` turn repeated demand into
  tickets, spec issues and checked changes.
- **Terraform stack.** Cloud Run, least-privilege IAM, Secret Manager, daily
  Cloud Quotas, a Billing Budget, log sinks, views and alerts.
- **JSON Schemas.** `telemetry.v1`, `feedback.v1`, `ticket.v1`, `spec.v1`
  and `shipped.v1`, published under `https://refdesk.dev/schemas/`
  (reference at `https://refdesk.dev/docs/schemas/`).

Install it from PyPI:

```sh
uv tool install refdesk==0.1.0
# or
pip install refdesk==0.1.0
```
