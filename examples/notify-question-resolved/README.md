# Notify-Question-Resolved GitHub Action recipe

`notify-question-resolved.yml` sends a Slack DM to each person who answered a data-team question once a push to
`main` resolves it in `questions.yaml`. Copy it to `.github/workflows/` in the estate repository. It assumes
`gateway.yaml` and `questions.yaml` sit at the repository root; otherwise change `CONFIG` and `paths`.

`refdesk notify-question-resolved` first ships in Refdesk 0.5.0. Install that release or a later one; an earlier
release has no such command.

`refdesk notify-question-resolved` reads `questions.yaml` at the base and head commits from git objects, never from
the working tree. A question counts when it is `resolved` at the head commit and was not resolved at the base. A
later push, whose base already has it resolved, does not announce it again, and neither does a later edit to a
resolved entry. More newly resolved questions than `--max-posts` (default 10) refuses the whole run.

Nothing records what was sent. Running the command again over the same base and head sends the same DMs again, and
so does a retry after a partial failure, to the people already told as well. The workflow therefore refuses a re-run
attempt (`github.run_attempt` above 1) unless the repository variable `REFDESK_NOTIFY_ALLOW_RERUN` is `true`. Before
you set it, weigh who would be told twice (`dms_sent`) against who was missed (`dms_failed`, `dms_not_attempted`).

Respondents come from `mcp_questions.v_question_respondents` (`questions.dataset`), read in the billing project of
the gateway config committed at the head commit. `REFDESK_BILLING_PROJECT` and the other `REFDESK_*` settings are
ignored here; only `--billing-project` overrides it. Everyone who answered gets one DM per question, even when two of
their addresses map to the same Slack user.

Every address is looked up in Slack (`users.lookupByEmail`) once, before the first DM goes out. A lookup that fails
(bad token, missing scope, transport, a rate limit that outlasts the retries) sends no DM at all. Slack's HTTP 429 is
retried after its `Retry-After`: at most twice per call, 60 seconds per wait, 300 seconds per run. A post that fails
is counted (`dms_failed`) and the others still go. When the rate limit outlasts its retries, delivery stops, and the
DMs not yet posted count as `not attempted` (`dms_not_attempted`). A failed lookup is a reason (`lookup_failed`), not
a DM: every DM it stops counts as not attempted. Each recipient is counted once, so `recipients_found` is `dms_sent`
plus `dms_skipped`, `dms_failed` and `dms_not_attempted`.

## What a DM says

Only identifiers, from a fixed template:

```text
A question you answered through Refdesk has been resolved: `q_orders_zz_country_spike`.
Decision: `geoip_bug_backfill`
Changed: `dataset:commerce/orders_daily`, `issue:112`
Issue: <https://github.com/acme/commerce-estate/issues/112|#112>
Thank you for answering. Ask your data team for the details.
```

That is the question id, `resolution.chosen_choice_id`, each `resolution.changed_refs` entry written as
`kind:identifier` of a known kind (`dataset`, `table`, `metric`, `contract`, `policy`, `view`, `issue`, `pr`, `gap`,
`question`, `model`, `column`; any other entry is left out and counted as `changed_refs_omitted`) and the question's
`issue`, linked under `--repo-url` or `demand.issue_repo`. A link with anything token-shaped in it is never sent: such
a `--repo-url` is refused, and such an `issue_repo` leaves the issue unlinked (`issue_link_omitted`). Never the
prompt, an explanation, the resolution summary, facts, evidence, names or addresses. The command prints counts,
question ids and reason codes, never addresses or the token.

## What it needs

- Verified respondent email: `questions.requester_identity: email` in `gateway.yaml` and the OAuth Worker's
  `FORWARD_REQUESTER_EMAIL: "true"` (see Requester email in the Refdesk Authentication docs). Answers recorded
  under `hashed` or `none` carry no address, so nobody is told.
- The answers views (Terraform Stage 2, `create_question_views = true`).
- A service account that can read `mcp_questions.v_question_respondents` and run jobs in the billing project
  (`roles/bigquery.jobUser`). A member of Terraform's `triage_viewers` can; that group reads every answer in
  `mcp_questions`, so give this account nothing else.
- Workload Identity Federation, so no key file exists. Restrict the provider to this repository and the `main`
  branch. Only this job gets `id-token: write`.
- A Slack bot token (`SLACK_BOT_TOKEN` in the `refdesk-notifications` environment) with `users:read`,
  `users:read.email` and `chat:write`.

## How the workflow is hardened

- **Permissions.** `permissions: {}` at the top; the job gets `contents: read` and `id-token: write` only.
- **Full history.** `fetch-depth: 0`. The command refuses a base commit it cannot find.
- **Pinned actions and refdesk.** Every action is pinned to a full commit SHA, and refdesk to its exact PyPI release.
- **No expressions in shell.** `github.event.before` and `github.sha` reach the script only as the `BASE` and `HEAD`
  environment variables.
- **Protected secret.** `SLACK_BOT_TOKEN` lives in the `refdesk-notifications` environment. Restrict that
  environment to the `main` branch.
- **No concurrency group.** Each push notifies for its own `github.event.before`..`github.sha` range.
- **No silent re-send.** The first step refuses a re-run attempt, before any checkout or credential, unless
  `REFDESK_NOTIFY_ALLOW_RERUN` is `true`.
- **New branch.** A push that creates `main` has an all-zero base, so the job sends nothing.

Try it locally first (it reads the respondents but sends nothing and needs no token):

```bash
refdesk notify-question-resolved --config gateway.yaml --base HEAD~1 --head HEAD --dry-run
```

Exit codes: `0` sent, dry run or nothing newly resolved; `1` an error, or a delivery with a failed or unattempted
DM (a Slack lookup that fails for any reason but an unknown user sends none); `2` a refusal (an all-zero base without
`--allow-initial`, more than `--max-posts` questions, more than 1,000 respondent rows).
