# Notify-Question-Resolved GitHub Action recipe

`notify-question-resolved.yml` sends a Slack DM to each person who answered a data-team question once a push to
`main` resolves it in `questions.yaml`. Copy it to `.github/workflows/` in the estate repository. It assumes
`gateway.yaml` and `questions.yaml` sit at the repository root; otherwise change `CONFIG` and `paths`.

`refdesk notify-question-resolved` reads `questions.yaml` at the base and head commits from git objects, never from
the working tree. A question counts when it is `resolved` at the head commit and was not resolved at the base, so a
re-run, or a later edit to a resolved entry, sends nothing again. More newly resolved questions than `--max-posts`
(default 10) refuses the whole run.

Respondents come from `mcp_questions.v_question_respondents` (`questions.dataset`), read in the billing project of
the gateway config committed at the head commit. Everyone who answered gets one DM per question, even when two of
their addresses map to the same Slack user.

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
`kind:identifier` (any other entry is left out and counted as `changed_refs_omitted`) and the question's `issue`,
linked under `--repo-url` or `demand.issue_repo`. Never the prompt, an explanation, the resolution summary, facts,
evidence, names or addresses. The command prints counts, question ids and reason codes, never addresses or the token.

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
- **New branch.** A push that creates `main` has an all-zero base, so the job sends nothing.

Try it locally first (it reads the respondents but sends nothing and needs no token):

```bash
refdesk notify-question-resolved --config gateway.yaml --base HEAD~1 --head HEAD --dry-run
```

Exit codes: `0` sent, dry run or nothing newly resolved; `1` an error or a failed delivery (a Slack lookup that
fails for any reason but an unknown user stops every remaining DM); `2` a refusal (an all-zero base without
`--allow-initial`, more than `--max-posts` questions, more than 1,000 respondent rows).
