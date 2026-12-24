# Security

## Report a vulnerability

Report it privately. Open the
[Security tab](https://github.com/datatovalue/refdesk/security) of this
repository and choose **Report a vulnerability**. Do not open a public issue.

Say what you found, how to reproduce it and which version or commit you ran.
Use a synthetic `gateway.yaml` and synthetic data; never send credentials,
tokens or warehouse rows.

## Scope

Refdesk ships two MCP servers with different trust models:

- **The gateway** (`refdesk serve`, also the Cloud Run image): a remote
  Streamable HTTP server that authenticates each request with Bearer keys or
  OAuth 2.1 JWTs and runs read-only BigQuery queries.
- **The maintainer server** (`refdesk triage-mcp`): a local stdio server that
  runs with the maintainer's own Google Application Default Credentials and,
  only when enabled, creates GitHub issues.

In scope, for example:

- A query that gets past the SQL guard, a Cedar or YAML table or column
  policy, a contract column allowlist or a cost cap.
- JWT or OAuth flaws: a token accepted with the wrong audience, issuer,
  algorithm or expiry, or group mapping that grants more than configured.
- Forged or replayed `next_cursor` values, or a cursor that substitutes for
  per-request authorization.
- Server-side request forgery from the gateway, the maintainer server or the
  OAuth worker example.
- Terraform in `terraform/` that grants the gateway's service account any
  BigQuery write role or other write access it should not have.
- Warehouse rows, SQL literals, feedback text or personal data leaving the
  operator's project in alerts, logs, errors or tool results beyond what the
  docs describe.
- A `spec-check` path that lets a change pass as Tier A when it should be
  refused or stay Tier B.

## Trust boundaries

These are documented operator and client responsibilities, not software
vulnerabilities:

- **Indirect prompt injection.** Values in authorized BigQuery cells and
  user feedback text can contain instructions aimed at an AI agent. Refdesk
  limits the damage (read-only IAM, user approval cards on `report_feedback`,
  deterministic Tier A checks, untrusted-data framing in tool results) but
  cannot make an arbitrary model ignore them.
- **Operator configuration.** Cedar or YAML policies, contracts, IdP group
  maps and `REFDESK_KEYS` entries that grant more than intended.
- **Cloud Run ingress.** With `allow_unauthenticated = true` (the default)
  anyone can reach the service and the gateway's own authentication is the
  only gate. Set it to `false` to add Cloud Run IAM or IAP in front.

Report a flaw in a dependency, such as the MCP SDK, `sqlglot` or
`@cloudflare/workers-oauth-provider`, to that project.

## Supported versions

The latest 0.4.x release gets security fixes.
