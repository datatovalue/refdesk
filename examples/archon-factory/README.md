# Archon factory recipe

This recipe turns a Tier A Refdesk spec issue into a Draft PR. A human adds `refdesk:factory-ready`, and
[Archon](https://github.com/coleam00/Archon) runs `refdesk-fulfill`. A trusted preflight approves the spec and
records the approval where the workflow cannot write. The workflow then implements the spec with no GitHub
credential and reviews it. A separate publisher reads the approval, verifies the change again and opens the Draft
PR. A human still reviews and merges.

Requires **Archon v0.19.0 or later** (tag `v0.19.0`, commit `f94d0e8e400abdd44dd9cbfdc1fe65e7faf582fc`), on a
Linux host with sudo. The workflow uses only v0.19 keys: no `approval:` nodes, `steps:` or workflow-level
`interactive:`.

```
.archon/workflows/refdesk/refdesk-fulfill/
  refdesk-fulfill.yaml        the workflow
  scripts/fetch_spec.py       trusted preflight: runs as the publisher user (install a root-owned copy)
  scripts/publish_pr.py       trusted publisher: runs as the publisher user (install a root-owned copy)
  commands/implement.md       Claude, sandboxed, no network
  commands/review.md          Codex, read-only review
  fixtures/*.stubs.yaml       archon workflow test
triggers/refdesk-factory-ready.json   label trigger binding
github-required-check.yml             required PR check (copy to .github/workflows/)
labels.sh                             creates the four labels
```

## Flow

```
issue + refdesk:factory-ready (allowlisted actor)
  -> fetch-spec      sudo -u refdesk-publisher fetch_spec.py: base from GitHub, gh issue view,
                     spec-check --stage pre --live-bq, approved record in the publisher's private state directory
  -> preflight       refdesk spec-check --stage pre --offline-trust-spec (defense in depth)
  -> build           loop_group, at most 3 rounds:
                       implement (Claude) -> commit (bash, no hooks)
                       -> check: refdesk spec-check --stage post --base <base_sha>
  -> review          Codex, context: fresh, output_format {approved, findings}
  -> rejected        cancel when approved == false
  -> final-guard-and-publish
                     sudo -u refdesk-publisher publish_pr.py: reads the approved record, pushes one commit
```

## Trust domains

Archon runs every node as one OS user with one environment, so whatever a bash or script node can read or
write, an AI node can too, in this run and in later ones. That is why the credential that can push, the live
BigQuery probe and the record of what was approved all live with another user. The split:

| Domain | Runs | Holds |
| --- | --- | --- |
| Archon user (untrusted: an AI node runs as it) | the shell around fetch-spec, preflight, implement, commit, check, review | `refdesk==0.2.1` from PyPI; a credential that can **read** the estate repository's contents. No GitHub write credential, no BigQuery identity, no write access to the state directory. |
| Publisher user `refdesk-publisher` | `fetch_spec.py` and `publish_pr.py`, through one sudo rule | A GitHub App installation with **contents: write** and **pull requests: write** only. It has **no workflows permission**, no administration and no secrets. A BigQuery identity with metadata access only (`roles/bigquery.metadataViewer` on the estate datasets, `roles/bigquery.jobUser` on the billing project) for the live probe. A private approval directory pinned in `/etc/refdesk-factory/config.json`. |
| GitHub (enforced server-side) | Required check, rulesets, CODEOWNERS | The base branch protection the PR must pass |

AI nodes start only after `fetch-spec` and `preflight` have recorded their outputs. Claude runs with `sandbox`
enabled, no allowed domains, and no web tools. Codex nodes always have network access. The review is therefore
advisory, and nothing downstream trusts it. Node outputs are only hints: the publisher ignores them and reads the
approved record.

Do not use Archon's GitHub App mode with write permissions for this workflow. In that mode each run gets a git
credential helper and a `gh` shim, and AI shells could use them. Give the Archon host a read-only identity.

## What the preflight approves

`fetch_spec.py` runs as `refdesk-publisher` before any AI node. It never runs git inside the checkout, so the
checkout's git config, hooks and attributes never execute as that user. In order, it:

1. Reads the repository, base branch, gateway config path and state directory from the publisher-owned config.
   The state directory must be owned by `refdesk-publisher` and have mode `0700`. It locks the repository and issue's
   approval, removes any earlier record, and holds the lock until the check and any replacement are complete.
2. Fetches the checkout's `HEAD` and the pinned GitHub base branch into a fresh repository it owns. Only upload-pack
   runs in the checkout. It requires `HEAD` to be the base branch tip and `demand.issue_repo` in the base gateway
   config to match the pinned repository. A stale checkout is refused.
3. Fetches the issue with its own token. The issue must be open, carry `refdesk:factory-ready` and
   `refdesk:tier-a` (not `refdesk:tier-b`), and hold one spec v1 with `risk_tier: tier_a_safe`.
4. Runs `refdesk spec-check --stage pre --live-bq` on the canonical spec against the estate extracted from the base
   commit, with the metadata-only BigQuery identity.
5. Writes the approved record `{version, issue, repo, base_branch, base_sha, config_path, spec_sha256, spec}` to
   `<owner>+<repo>+<issue>.json` in private state. It returns the canonical spec to the workflow, which checks the
   digest and saves its own copy under `$ARTIFACTS_DIR/refdesk/spec.json` for later nodes.

## What the publisher checks

`publish_pr.py` never runs git inside the candidate checkout either. It accepts only `--candidate` and `--issue`.
In order, it:

1. Checks every argument against a fixed pattern.
2. Reads the approval from the same private state directory and checks its repository, base branch and config path
   against the pinned settings. The record's spec must be a canonical Tier A spec v1 whose SHA-256 is the recorded one.
3. Re-fetches the issue with its own token. The issue must still be open, still carry `refdesk:factory-ready` and
   `refdesk:tier-a`, and still hold the approved spec. A spec edited after the preflight is refused.
4. Builds a fresh repository it owns. It fetches the approved base branch from GitHub and the candidate `HEAD` from
   the checkout, which runs only upload-pack there. The approved `base_sha` must be on the base branch, and the head
   must descend from it.
5. Requires a clean tree: the checkout's files must equal the head commit exactly. Modified, untracked and ignored
   files all fail it, and so do symlinks.
6. Builds one new commit with `git commit-tree`: the head's tree, `base_sha` as its only parent, author and
   committer `Refdesk factory <refdesk-factory@example.invalid>` dated like the base commit, and a fixed message.
   The build rounds' commits never leave the host, so a file added in one round and removed in the next is not
   pushed. The same approval and tree always give the same commit id.
7. Runs `refdesk spec-check --stage post --base <base_sha> --head <that commit>` in its own repository.
8. Writes the PR title (`issue_title`) and body (`Closes #<issue>`, cluster, change, files, verification, spec
   digest) itself from the verified spec. Agent-written PR text is never used.
9. Pushes that commit with `--force-with-lease=refs/heads/refdesk/fulfil-<issue>:` and the explicit refspec
   `<commit>:refs/heads/refdesk/fulfil-<issue>` to `https://github.com/<repo>.git`. The empty expected value makes
   the push create-only: an existing branch is never moved, not even by a fast-forward, and the run is refused
   with `branch_exists`. A branch already at this exact commit is a retry after a failed PR creation; it is not
   pushed again. The push uses no hooks and `gh auth git-credential` as the only credential helper.
10. Opens the PR with `gh pr create --draft`.

## Setup

1. **Labels.** Run `./labels.sh acme/commerce-estate`. Set `demand.issue_repo` in `gateway.yaml` to the same
   repository, and leave `auto_factory_ready: false`.
2. **Workflow.** Copy `.archon/` into the estate repository root and commit it. Then validate and test:

   ```bash
   archon validate workflows refdesk-fulfill
   archon workflow test refdesk-fulfill
   archon workflow run refdesk-fulfill --dry-run --stubs .archon/workflows/refdesk/refdesk-fulfill/fixtures/tier-a.stubs.yaml --input issue=42
   ```

   `tier-b-refused` runs the real preflight (`exec-code: true`). It needs `refdesk` on `PATH` and `gateway.yaml`
   at the repository root.
3. **Archon host.** Install Refdesk 0.2.1 from PyPI for the Archon user, for example
   `uv tool install refdesk==0.2.1`. Give it a read-only credential for the estate repository's contents and
   nothing else: no GitHub write token and no BigQuery identity. Keep the Archon worktrees at the current tip of
   the base branch when a run starts; `fetch-spec` refuses a stale checkout.
4. **Publisher user.** Create a local `config.json` with the protected base and estate paths, and a
   `requirements.txt` that pins `refdesk==0.2.1 --hash=sha256:<digest>` and every dependency with its hash (for
   example from `uv pip compile --generate-hashes`), so the publisher installs exactly the files you reviewed.

   ```json
   {
     "repo": "acme/commerce-estate",
     "base_branch": "main",
     "config_path": "gateway.yaml",
     "state_dir": "/var/lib/refdesk-factory"
   }
   ```

   ```bash
   sudo useradd --system --create-home refdesk-publisher
   sudo python3 -m venv /opt/refdesk-publisher/venv
   sudo /opt/refdesk-publisher/venv/bin/pip install --require-hashes -r requirements.txt
   sudo install -o root -g root -m 0644 .archon/workflows/refdesk/refdesk-fulfill/scripts/fetch_spec.py /opt/refdesk-publisher/fetch_spec.py
   sudo install -o root -g root -m 0644 .archon/workflows/refdesk/refdesk-fulfill/scripts/publish_pr.py /opt/refdesk-publisher/publish_pr.py
   sudo install -d -o root -g root -m 0755 /etc/refdesk-factory
   sudo install -d -o refdesk-publisher -g refdesk-publisher -m 0700 /var/lib/refdesk-factory
   sudo install -o refdesk-publisher -g refdesk-publisher -m 0600 config.json /etc/refdesk-factory/config.json
   ```

   Keep `/etc/refdesk-factory` root-owned and the JSON file publisher-owned with mode `0600`. On an upgrade,
   discard old approval records before enabling the new sudo rules and run fresh preflights under the pinned policy.

   Add the sudoers rules with `visudo -f /etc/sudoers.d/refdesk-publisher`:

   ```
   Defaults>refdesk-publisher env_reset
   archon ALL=(refdesk-publisher) NOPASSWD:NOSETENV: /opt/refdesk-publisher/venv/bin/python -I /opt/refdesk-publisher/fetch_spec.py *, /opt/refdesk-publisher/venv/bin/python -I /opt/refdesk-publisher/publish_pr.py *
   ```

   Both sudo calls use `/etc/refdesk-factory/config.json`. Keep `REFDESK_FACTORY_CONFIG` out of sudoers
   `env_keep`; it is a test override for runs outside sudo. The Archon user must be unable to write
   `/etc/refdesk-factory`, `/var/lib/refdesk-factory`, `/opt/refdesk-publisher` or the venv.

   Log the publisher's `gh` in with a GitHub App installation token. Installation tokens expire after an hour, so
   mint one per run, or use a credential helper that mints them. Give it the metadata-only BigQuery identity as
   Application Default Credentials in its home directory, or in a credential file only it can read. The publisher
   user needs read access to the Archon worktrees, for example through a shared group. Reinstall both scripts
   whenever you change them; the copies in the repository are not what runs.
5. **GitHub.**
   - GitHub App for the publisher: contents write, pull requests write, metadata read. No workflows permission.
   - A ruleset that lets the App create and update only `refdesk/*` branches.
   - Base branch: require a PR, require the `refdesk spec-check` check from `github-required-check.yml`, turn on
     **Require branches to be up to date before merging**, and require a CODEOWNERS review. Allow no admin bypass.
     The check refuses a head that does not contain the current base commit, and the up-to-date rule makes GitHub
     run it again whenever the base moves, so no change merges after being checked only against superseded policy.
   - The check runs only for `refdesk/fulfil-*` branches. It installs its pinned `refdesk` into `/tmp` before it
     checks out the PR and runs it from `/tmp` with explicit paths, so no Python file from the PR runs.
   - CODEOWNERS covering `policies/`, `gateway.yaml`, `.github/` and `.archon/`.
6. **Trigger.** Add the object in `triggers/refdesk-factory-ready.json` to the `bindings` array of the
   `archon:github` source config that `ARCHON_WEBHOOK_SOURCES` names. Replace the host id, user id, `cwd`,
   repository and the `label.actor.login` allowlist. Labels already present when the binding is first seen start
   nothing; only a new add by an allowlisted login does.

## Residual risks

- The review node runs on Codex, which has network access and can read whatever the Archon user can. Keep that
  user's credentials read-only and narrow.
- The Archon user can call both sudo rules directly. `fetch_spec.py` records only what it verified itself against
  GitHub and BigQuery, and `publish_pr.py` publishes only a recorded approval, re-checked against the issue and
  the base branch. A direct call can therefore open at most the Draft PR the workflow would have opened.
- A spec can only be as good as the issue a maintainer approved. `refdesk:factory-ready` is the human decision,
  and the actor allowlist plus the publisher's issue re-check keep it that way.
