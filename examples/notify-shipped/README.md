# Notify-Shipped GitHub Action recipe

`notify-shipped.yml` posts one Slack message for each `shipped.yaml` entry added by a push to `main`. Copy it to
`.github/workflows/` in the estate repository. It assumes `gateway.yaml` and `shipped.yaml` sit at the
repository root; otherwise change `CONFIG` and `paths`.

`refdesk notify-shipped` reads `shipped.yaml` at the base and head commits from git objects, never from the
working tree. It judges visibility against the gateway config committed at the head commit and writes each
message from a fixed template. An entry whose tables the default groups cannot see gets a generic sentence. More
new entries than `--max-posts` (default 10) refuses the whole run.

## How the workflow is hardened

- **Permissions.** `permissions: {}` at the top; the job gets `contents: read` only.
- **Full history.** `fetch-depth: 0`. The command refuses a base commit it cannot find, so a shallow clone would
  fail instead of announcing everything.
- **Pinned actions.** `actions/checkout` and `actions/setup-python` are pinned to full commit SHAs, with the
  version as a comment.
- **Pinned refdesk.** The workflow installs the exact PyPI release, `"refdesk==0.4.0"`. For a strict lock, commit a
  `requirements.txt` holding `refdesk==0.4.0 --hash=sha256:<digest>` and every dependency with its hash (for
  example from `uv pip compile --generate-hashes`), and install with `pip install --require-hashes -r requirements.txt`.
  To install from source instead, pin the tag's full commit SHA
  (`git+https://github.com/datatovalue/refdesk@<full commit sha>`).
- **No expressions in shell.** `github.event.before` and `github.sha` reach the script only as the `BASE` and `HEAD`
  environment variables. No `${{ }}` expression appears inside a `run:` block.
- **Protected secrets.** `SLACK_WEBHOOK_URL` lives in the `refdesk-notifications` environment, not in repository
  secrets. Restrict that environment to the `main` branch and add required reviewers if you want a human gate.
  The command reads the URL from the environment variable it names and accepts only `https://hooks.slack.com/`.
- **No concurrency group.** Each push announces the entries between its own `github.event.before` and
  `github.sha`. A shared group would let a newer pending run replace an older one, and the older push's
  entries would never be announced, so runs are left to start independently.
- **New branch.** A push that creates `main` has an all-zero base, so every entry would count as new. The job
  announces nothing unless the repository variable `REFDESK_ALLOW_INITIAL` is `true`; then it passes
  `--allow-initial`.

Try it locally first:

```bash
refdesk notify-shipped --config gateway.yaml --base HEAD~1 --head HEAD --dry-run
```

## Optional: DM requesters

The commented `dm-requesters` job messages the people whose feedback led to an entry. It needs:

- Requester email turned on: `feedback.requester_identity: email` in `gateway.yaml` and the OAuth Worker's
  `FORWARD_REQUESTER_EMAIL: "true"` (see Requester email in the Refdesk Authentication docs).
- A service account that can read the requester rows, with `roles/bigquery.jobUser` on the billing project. The
  command reads `<billing project>.mcp_feedback.v_feedback_requesters`, and that view reads `v_feedback`, which
  reads the feedback sink table, all in `mcp_feedback`. A grant on the one view alone is not enough, because
  BigQuery requires every view in a chain to be authorized on the dataset it reads. Choose one:
  - **Simplest:** grant the account `roles/bigquery.dataViewer` on `mcp_feedback`. It can then read every stored
    report, not only the requester rows.
  - **Least access:** authorize every view in the chain, `v_feedback_requesters` and `v_feedback`, on
    `mcp_feedback`, and grant the account `roles/bigquery.dataViewer` on `v_feedback_requesters` only. Google
    recommends keeping authorized views in a separate dataset in the same location as their source; the command
    always reads the view from `mcp_feedback`, so that layout is not available yet. Add the view entries with
    `google_bigquery_dataset_access`. The `google_bigquery_dataset_iam_*` resources remove authorized-view entries
    from a dataset, and the Refdesk Terraform grants the feedback sink writer and `triage_viewers` on `mcp_feedback`
    with `google_bigquery_dataset_iam_member`, so move those grants to `google_bigquery_dataset_access` too.
- Workload Identity Federation, so no key file exists. Restrict the provider to this repository and the `main`
  branch. Only this job gets `id-token: write`.
- A Slack bot token (`SLACK_BOT_TOKEN` in the same environment) with `users:read`, `users:read.email`
  and `chat:write`.

Each requester row's cluster key is re-derived from the feedback itself, and rows that do not match the entry are
dropped, so a feedback id copied into `shipped.yaml` cannot route a message to the wrong person. The command
prints counts, never addresses.
