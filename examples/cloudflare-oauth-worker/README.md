# Cloudflare Worker OAuth front door

An OAuth 2.1 authorization server for Refdesk on Cloudflare Workers. People sign in
with Google Workspace or Microsoft Entra ID. For every MCP request, the Worker sends
Refdesk a 60-second ES256 JWT carrying the user's subject and Refdesk groups. Cloud
Run verifies that JWT against the Worker's public key. The Worker never forwards
Google or Entra tokens and never logs MCP bodies.

**A second cloud on the data path.** Every MCP request body and every Refdesk response, query
results included, passes through this Worker on Cloudflare on its way between the client and
Cloud Run. `OAUTH_KV` holds client registrations and grants, with each grant's identity props
(subject, groups, email key) encrypted under its tokens. If your data must stay on Google
Cloud, use a [direct identity provider](https://refdesk.dev/docs/authentication/#direct-identity-providers-pilot-recipes)
instead.

Built on [`@cloudflare/workers-oauth-provider`](https://github.com/cloudflare/workers-oauth-provider/tree/v1.4.2)
(client registration, tokens, consent and state helpers) and [`jose`](https://github.com/panva/jose)
(JWT verification and signing over Web Crypto).

## How sign-in works

1. The MCP client calls `https://mcp.acme.example/mcp`, gets a `401`, reads the
   protected resource metadata, identifies itself with a
   [client metadata document or registers at `/register`](#client-registration-cimd-and-dcr),
   and opens `/authorize`.
2. The Worker shows a consent page naming the client, the host that will receive
   access, the full redirect URI (as percent-encoded ASCII, so a bidi control or a
   look-alike letter in its path cannot disguise it) and the client ID. The client's name is self-asserted,
   so the page says it is not verified. For a CIMD client it also shows the domain its
   metadata document comes from; any other client gets an **unverified app** warning.
   Nothing is sent to the identity provider until the user selects **Continue**.
3. On **Continue**, the Worker creates a random `state`, OIDC `nonce` and PKCE verifier,
   stores them encrypted in `OAUTH_KV` for 10 minutes, binds them to the browser with
   an `HttpOnly; Secure; SameSite=Lax` `__Host-` cookie, and redirects to Google (with
   `hd`) or the Entra tenant.
4. At `/oidc/callback`, the Worker requires the matching cookie, consumes the state
   once, exchanges the code with the PKCE verifier and client secret, and verifies the
   RS256 ID token: signature (upstream JWKS, 10-second timeout, cached in memory),
   `iss`, a single `aud` equal to `OIDC_CLIENT_ID`, `azp`, `exp`, `nonce`, and the
   tenant lock (`hd` plus `email_verified` for Google, `tid` for Entra). A user with no
   groups gets a `403` and no grant.
5. At `/token`, the Worker checks the grant's tenant and the user's current groups
   before exchanging the code for a 15-minute access token, and on every refresh.
   By default it issues no refresh token: the grant ends with that access token and
   the user signs in again (see [Token lifetimes](#token-lifetimes-and-refresh)).
6. On each `POST /mcp`, the Worker validates the token and checks the tenant and
   groups again.
   `USER_GROUPS_JSON` takes precedence, followed by any Entra groups captured at
   sign-in, then `DEFAULT_DOMAIN_GROUPS`. A malformed Entra group claim requires an
   explicit override. With access, the Worker signs a new JWT with
   `iss` = the Worker origin, `aud` = `REFDESK_AUDIENCE`, `sub`, `groups`, `iat` and
   `exp` = `iat` + 60 (plus `email` and `email_verified` only with
   [`FORWARD_REQUESTER_EMAIL`](#forward-the-requesters-email-optional)), and forwards the request to `REFDESK_ORIGIN/mcp`, with
   the request's query string and only `Authorization`, `Accept`, `Content-Type`, `Mcp-Protocol-Version`,
   `Mcp-Session-Id`, `Mcp-Method` and `Mcp-Name` (which route 2026-07-28 requests), and the
   [tool selectors](#narrow-the-tools-per-connection) `X-MCP-Readonly` and `X-MCP-Toolsets`.

Subjects are `google:<sub>` or `entra:<oid>`. Refdesk stores only a salted hash of the
issuer and subject.

### Client registration: CIMD and DCR

Clients register in one of two ways:

- **Client ID Metadata Documents (CIMD)**, the MCP 2026-07-28 default. The client's
  `client_id` is an `https://` URL that serves its metadata. The Worker fetches that
  document (no redirects, 5 KiB, 10-second timeout), checks that its `client_id`
  matches the URL, and only accepts the redirect URIs it lists. The consent page shows the
  document's domain beside the client's self-asserted name. The provider caches a valid
  document per Cloudflare location for as long as its `Cache-Control` allows. The Worker
  keeps no last-good copy in `OAUTH_KV` (`clientIdMetadataDocumentFallback: false`), so
  once that cache lapses, an outage at the document's host blocks that client's sign-ins
  and refreshes. If the document cannot be fetched or is invalid, the user gets a plain
  error page.
- **Dynamic Client Registration (DCR)** at `/register`, for clients without CIMD.
  `DISABLE_DCR: "true"` turns it off: the authorization server metadata drops
  `registration_endpoint` and `/register` answers `404`. CIMD clients, and clients
  registered before you turned DCR off, keep signing in. Because a DCR client picks its
  own name, ID and redirect URI, the consent page marks every client without a CIMD
  domain as unverified and shows its full redirect URI and client ID. A redirect URI
  longer than 2,048 characters as written or percent-encoded is refused: by DCR
  (`invalid_redirect_uri`), and by `/authorize`, consent and the callback (`400`, no
  redirect) for a client listed by CIMD or registered another way, or a loopback client
  whose port pushes it past the limit. The consent page always prints the address whole.

`ALLOWED_REDIRECT_HOSTS` limits where access can be sent: a comma-separated list of
exact hostnames, such as `claude.ai,localhost`. `localhost` and `127.0.0.1` are the only
non-public entries; schemes, ports, paths and wildcards fail the configuration. With it
set, a redirect URI is allowed only as `https` on a listed host, or `http` on a listed
`localhost` or `127.0.0.1`; a custom scheme never counts, even on a listed host
(`myapp://client.example/cb`). DCR refuses a client whose `https` or `http` redirect URIs
are not all allowed (`invalid_redirect_uri`), and `/authorize`, the consent form and the
callback refuse any client whose redirect URI is not allowed, CIMD and earlier
registrations included, with an error page instead of a redirect. Empty or unset allows
every host.

- **Private-use callbacks.** DCR ignores a private-use redirect URI listed beside allowed
  ones, as Cursor lists `cursor://anysphere.cursor-mcp/oauth/callback` beside its `https`
  callback: the Worker never sends a code to one, and a client that lists only private-use
  URIs is refused (`invalid_client_metadata`).
- **Ports.** A listed host allows any port: `https://client.example:8443/cb` passes with
  `client.example` listed, and a local client on `localhost` may use any port.
- **What cannot be listed.** `[::1]` and hosts with an internationalized (`xn--`) top-level domain
  fail the configuration; list `127.0.0.1` or `localhost` instead.
- **Existing grants.** Setting it does not revoke grants issued before: their access
  tokens, and refresh tokens if refresh is on, keep working until they expire. Revoke
  them in `OAUTH_KV` ([Revoke grants in KV](#revoke-grants-in-kv)) to cut them off at once.

CIMD needs the `global_fetch_strictly_public` compatibility flag, which `wrangler.jsonc`
sets. The Worker turns CIMD on only when the running Worker reports that flag. Without
it, a URL `client_id` gets `invalid_client` and the authorization server metadata says
`client_id_metadata_document_supported: false`; DCR keeps working.

The flag is a routing setting, not an IP blocklist. It makes **every** `fetch()` from
this Worker go out as a request from the public internet, including the proxy to
`REFDESK_ORIGIN`. A request to a hostname on the Worker's own zone goes back through
Cloudflare's front door: your WAF, Access and Worker routes apply, and it can loop back
to this Worker. Without the flag, such a request goes straight to the zone's origin. The
example serves Refdesk from a different zone, so it is unaffected. **If `REFDESK_ORIGIN`
is a proxied hostname on this Worker's zone**, test `POST /mcp` on a deployed Worker
before you rely on it. Local `wrangler dev` does not route through Cloudflare's front
door, so it cannot show this.

## Narrow the tools per connection

A client can show an agent fewer Refdesk tools than its groups allow, with `?read_only=true` or
`?toolsets=metrics,query` on the MCP URL, or the same values in the `X-MCP-Readonly` and
`X-MCP-Toolsets` headers. Selectors only narrow; Refdesk applies and validates them (see the
Refdesk docs overview). The Worker forwards the query string and both headers unchanged,
and after authentication refuses with Refdesk's own `400 invalid_selector` answer, before
anything reaches Refdesk:

- any other `X-MCP-*` header, so a typo such as `X-MCP-Read-Only` fails instead of silently
  showing every tool;
- an `X-MCP-Readonly` with a comma. Fetch joins a repeated header into one value with `, `, so
  this is how a repeated `X-MCP-Readonly` arrives.

A repeated `X-MCP-Toolsets` arrives joined the same way (`catalog, query`). The Worker forwards
it, and Refdesk refuses it with the same `400`, because its list allows no spaces or duplicates.
Send each selector once.

## Set up the identity provider

**Google Workspace.** In a Google Cloud project owned by your Workspace organization,
set the OAuth consent screen to **Internal** and create an OAuth client of type
**Web application** with the redirect URI `https://mcp.acme.example/oidc/callback`.
Set `IDP_PROVIDER=google` and `GOOGLE_ALLOWED_HD` to the Workspace primary domain.
Accounts without that `hd` claim, including consumer Gmail accounts, are refused.
Map users to Refdesk groups by verified email in `USER_GROUPS_JSON`, for example
`{"alice@acme.example": ["group:default/analytics"]}`. To give every verified user in the
domain groups, set `DEFAULT_DOMAIN_GROUPS` (comma-separated). Leave it empty to refuse
unmapped users.

**Microsoft Entra ID.** Register a single-tenant app with the Web redirect URI
`https://mcp.acme.example/oidc/callback` and a client secret. Under **Token
configuration**, add a groups claim (security groups) to the ID token, and consider
**Assignment required** on the enterprise application. Set `IDP_PROVIDER=entra` and
`ENTRA_TENANT_ID` to the tenant ID (a GUID). The Worker refuses `common`,
`organizations`, `consumers` and the personal Microsoft account tenant. The token's
group object IDs pass through to Refdesk, which maps them with
`REFDESK_OAUTH_GROUP_MAP`. Entra omits the groups claim for users in more than 200
groups. To give a user groups directly, key `USER_GROUPS_JSON` by their object ID
(`oid`). Entra email claims are not verified, so email keys are rejected for Entra.

## Configure and deploy the Worker

| Setting | Kind | Example | Meaning |
| --- | --- | --- | --- |
| `OAUTH_KV` | KV namespace | `OAUTH_KV` | Stores client registrations, grants, access tokens and `revoked_grant:` markers |
| `REFRESH_COORDINATOR` | Durable Object | `RefreshCoordinator` | Per-grant SQLite Durable Object that serializes refresh rotation and handles concurrent refreshes (required for reliable refresh when `REFRESH_TOKEN_TTL_SECONDS > 0`; supported on the Workers Free plan) |
| `IDP_PROVIDER` | var | `google` | `google` or `entra` |
| `OIDC_CLIENT_ID` | var | from the identity provider | Upstream OAuth client ID |
| `OIDC_CLIENT_SECRET` | secret | from the identity provider | Upstream OAuth client secret |
| `GOOGLE_ALLOWED_HD` | var | `acme.example` | Required for Google |
| `ENTRA_TENANT_ID` | var | `00000000-0000-0000-0000-000000000000` | Required for Entra |
| `USER_GROUPS_JSON` | var or secret | `{"alice@acme.example":["group:default/analytics"]}` | Groups per user; replaces Entra token groups for that user |
| `DEFAULT_DOMAIN_GROUPS` | var | `group:default/analytics` | Groups for allowed users with no other groups |
| `FORWARD_REQUESTER_EMAIL` | var | `false` | `true` adds the verified Google email to each Refdesk JWT; see below |
| `DISABLE_DCR` | var | `false` | `true` turns off Dynamic Client Registration at `/register`; see [Client registration](#client-registration-cimd-and-dcr) |
| `ALLOWED_REDIRECT_HOSTS` | var | `claude.ai,localhost` | Exact hostnames client redirect URIs may use; empty or unset allows any; see [Client registration](#client-registration-cimd-and-dcr) |
| `REFRESH_TOKEN_TTL_SECONDS` | var | `"0"` | `"0"`, the default when unset or empty, issues no refresh tokens. A whole number of seconds from `"960"` to `"2592000"` (30 days) opts in to refresh for that long after the code exchange; see [Token lifetimes](#token-lifetimes-and-refresh). In `wrangler.jsonc` use a quoted string. |
| `REFDESK_ORIGIN` | var | `https://acme-refdesk.example` | Cloud Run origin, HTTPS, no path |
| `REFDESK_AUDIENCE` | var | `https://mcp.acme.example/mcp` | This Worker's MCP URL: the OAuth resource and the JWT audience |
| `REFDESK_SIGNING_PRIVATE_JWK` | secret | generated below | ES256 private JWK with a `kid` |

Group values are printable ASCII without spaces, at most 128 characters and 200 per
user. If any setting is missing or invalid, every route answers `500` and the Worker
logs the setting's name, never its value.

```sh
npm ci
npx wrangler@4.174.0 kv namespace create OAUTH_KV   # put the ID in wrangler.jsonc
# Edit wrangler.jsonc: custom domain, vars. The private key goes straight from stdin to the secret.
node --input-type=module -e 'import { exportJWK, generateKeyPair } from "jose";
const { privateKey } = await generateKeyPair("ES256", { extractable: true });
console.log(JSON.stringify({ ...(await exportJWK(privateKey)), kid: `refdesk-${new Date().toISOString().slice(0, 10)}` }));' \
  | npx wrangler@4.174.0 secret put REFDESK_SIGNING_PRIVATE_JWK
npx wrangler@4.174.0 secret put OIDC_CLIENT_SECRET
npx wrangler@4.174.0 deploy
```

`wrangler.jsonc` serves the Worker on its custom domain only (`workers_dev` and
`preview_urls` are off), because tokens are bound to `REFDESK_AUDIENCE`. Because the
Worker binds a Durable Object (`REFRESH_COORDINATOR`), the Cloudflare account still
needs a `workers.dev` subdomain enabled or `wrangler deploy` fails with error `10063`;
`workers_dev` can stay `false` for this Worker itself. Wrangler also remembers the
account from an earlier deploy, so after moving to another Cloudflare account set
`account_id` in `wrangler.jsonc` or pass `CLOUDFLARE_ACCOUNT_ID`.

## Token lifetimes and refresh

Access tokens last 15 minutes (900 seconds). By default the Worker issues no refresh
token, so a grant ends with its access token and the client sends the user through
sign-in again. The 60-second Refdesk JWT the Worker mints for each forwarded request
(Refdesk allows 30 seconds of clock skew) is used once and never reaches the client.

Refresh is an explicit trade-off. Set `REFRESH_TOKEN_TTL_SECONDS` to a whole number of
seconds from `"960"` to `"2592000"` and clients can refresh for that long after the code
exchange, without signing in. Refresh re-checks the grant against the Worker's current
group settings and the Entra groups captured at sign-in. It never asks Google or Entra,
so a user suspended at the identity provider keeps access for the rest of that window
unless you remove them from the Worker's settings or revoke their grants (see
[Operate](#operate)). A refreshed access token never outlives the grant.

A grant's refresh window is fixed at its code exchange, and refreshing never moves it.
Changing one positive `REFRESH_TOKEN_TTL_SECONDS` to another applies to new sign-ins
only. Lowering `"604800"` to `"960"` leaves every existing grant refreshable until its
original seven-day expiry, and raising it does not lengthen existing grants either. For
an immediate cutover to the shorter window,
[revoke the existing grants in KV](#revoke-grants-in-kv) after the new setting is live,
and their users sign in again.

### Concurrent refreshes and reuse detection (`RefreshCoordinator`)

Cloudflare KV is eventually consistent and has no atomic compare-and-set. Without
coordination, two chats or dashboard panels refreshing the same expired access token at
the same second both rotate the grant in KV (`A -> B` and `A -> C`); last write wins,
and whichever caller stored `B` fails every later refresh with `invalid_grant`
(`refresh_token_mismatch`), forcing a new sign-in even though the grant is still valid.

`wrangler.jsonc` binds a SQLite-backed Durable Object (`REFRESH_COORDINATOR`, supported
on the Cloudflare Workers Free plan) keyed by grant (`grant:<user>:<grantId>`):

- **Serialized rotation, client revocation and strongly-consistent shadow.** Every
  refresh and RFC 7009 revocation for a grant runs sequentially inside that grant's
  Durable Object through the real `OAuthProvider`. The Durable Object stores the last
  written grant record (ciphertext and hashes, matching `OAUTH_KV`) and one
  `token:<hash>` status entry (`live` or `retired`) per refresh token seen, so stale KV
  reads at another Cloudflare edge location cannot reject a freshly rotated token or
  resurrect a client-revoked grant (on client refresh-token revocation, the provider
  deletes access tokens before the coordinator records `revoked_grant:` and `revoked`
  and deletes the grant; a 503 during the marker write can leave access tokens already
  removed while the retry finishes deleting the grant). All Durable Object storage for a
  grant is deallocated (`deleteAll()`) by an alarm once the grant expires.
- **30-second idempotent grace window and lost-answer recovery.** The Durable Object
  keeps the most recent rotated response in memory only (never written to Durable Object
  storage) for 30 seconds, held awake by a pending timer across Cloudflare's ~10-second
  idle hibernation (up to 30 seconds of billed Durable Object duration per refresh).
  Within a single uninterrupted instance — and while the grant stays eligible under the
  provider's rules, including its 60-second minimum remaining lifetime before grant
  expiry — concurrent or retried refreshes presenting the just-rotated token `A` within
  30 seconds run a full provider dry run (re-verifying client authentication, including
  `client_secret` and `private_key_jwt` assertions, groups, revocation, scope and CORS
  headers, without rotating again) and return the same rotated pair `(AT, B)` with
  adjusted `expires_in`. If the client never received `B` (for example, a dropped
  connection) and retries `A` after 30 seconds — or after a Durable Object restart
  (deploy or crash) during the window — `A` is still unretired until `B` has been
  presented, so a single client rotates cleanly instead of being signed out (retiring the
  unused `B`). If two independent panels split across a Durable Object restart inside the
  30-second window, they can receive different pairs and the older pair's next refresh
  will trigger reuse revocation, requiring sign-in.
- **Stolen-token reuse detection.** Once the client presents `B` (proving it received `B`),
  `A` is marked `retired` in Durable Object storage for the lifetime of the grant.
  Similarly, if `A` is rotated again after a lost response (producing `C`), the unused `B`
  is marked `retired` so two diverging holders are both caught. If any retired token is
  presented later, the Worker revokes the whole grant durably (`revoked_grant:` marker,
  access tokens and grant deleted, and `revoked` recorded in the Durable Object so stale
  KV cannot serve it) and logs `{"event":"oauth_error","status":400,"code":"invalid_grant","category":"refresh-token-grant","reason":"refresh_token_reuse_detected"}`.
  Unknown or forged secrets return `invalid_grant` (`refresh_token_mismatch`) without
  revoking the legitimate user's grant, and unknown grant IDs never instantiate a Durable
  Object. If `refresh_token_reuse_detected` ever fires for a normal user (for example, a
  client holding independent per-tab copies of one refresh token across rotations), the
  user recovers by signing in again; check Workers Logs for the frequency of
  `refresh_token_reuse_detected` before deciding whether a client needs special handling.
- **Upgrading an install with signed-in users (and rolling back).**
  1. Add `"observability"` (with `"invocation_logs": false`) and the `durable_objects` +
     `migrations` (`new_sqlite_classes: ["RefreshCoordinator"]`) blocks from
     `wrangler.jsonc`, keep your positive `REFRESH_TOKEN_TTL_SECONDS`, then deploy.
  2. **First refresh after the upgrade:** Existing live grants already in `OAUTH_KV` have
     no Durable Object state yet. On their first refresh, `RefreshCoordinator` reads the
     existing grant straight from `OAUTH_KV`, rotates it normally and seeds its shadow —
     signed-in users keep working with no forced sign-ins.
  3. **Rolling back to an earlier Worker version:** Cloudflare refuses `wrangler rollback`
     across a Durable Object class addition. To roll back, redeploy the earlier Worker
     code with the `RefreshCoordinator` class export kept (use a `deleted_classes`
     migration only when permanently removing the Durable Object). Every rotation through
     `RefreshCoordinator` writes the updated grant and access tokens back to `OAUTH_KV`,
     so active grants stay valid on rollback once KV propagates (usually within 60
     seconds, best effort). If you later deploy `RefreshCoordinator` again after one or
     more rotations on the older version, it recognizes the unseen KV token and adopts
     KV's newer grant state cleanly. If `REFRESH_TOKEN_TTL_SECONDS` is non-zero without
     `REFRESH_COORDINATOR` bound, the Worker logs a warning and falls back to
     uncoordinated KV refreshes.

### Upgrading from the seven-day default

Earlier versions issued one-hour access tokens and, by default, seven-day refresh
tokens. Once the new Worker is live:

- **New sign-ins** get a 15-minute access token and no refresh token.
- **Authorization codes issued before the upgrade** (at most 10 minutes old) are
  redeemed under the new settings: 15 minutes, no refresh token.
- **Access tokens issued before the upgrade** keep their own expiry, up to an hour.
- **Refresh tokens issued before the upgrade** are refused with `invalid_grant` the first
  time a client presents one. Before answering, the Worker marks the grant revoked in KV
  (a `revoked_grant:` key that outlives any grant), deletes its access tokens and then
  deletes the grant. If KV fails at any step, the client gets a retryable
  `503 temporarily_unavailable` instead, and a retry while refresh is still off finishes
  the job. Once the marker has propagated, turning refresh back on cannot revive the
  grant: refresh checks the marker first, even when a refresh that the previous version
  had already accepted writes the grant back during the rollout. An access token issued
  by such an overlapping refresh works until its own expiry, up to an hour, or until its
  client next refreshes.

  The marker only protects where KV can already see it. KV changes usually reach every
  Cloudflare location within 60 seconds, which is a best-effort delay rather than a strict
  guarantee. Until every edge sees the marker, a location that has not seen it yet can
  refresh a grant that the rollout wrote back and issue a new access token from it. If
  the first step fails (the marker write), the `503` means no marker exists yet: the grant
  stays usable, and turning refresh back on before a successful retry lets it refresh
  again. The Worker logs `Could not revoke a refused Refdesk OAuth grant` for each `503`.
  For best-effort re-enablement, keep `REFRESH_TOKEN_TTL_SECONDS` at `"0"` until every
  client refused with a `503` has retried successfully and allow at least a minute after
  the last refusal (or [revoke the grants in KV](#revoke-grants-in-kv) with `/token`
  blocked if you cannot confirm the retries). For a strict cutover with no gap on the
  existing Worker, keep `REFRESH_TOKEN_TTL_SECONDS` at `"0"` on every serving version
  until the affected pre-cutover grants have passed their original expiry.
- **A grant whose client never refreshes while refresh is off** stays in `OAUTH_KV` until
  its original expiry, up to seven days after its code exchange. If you turn refresh back
  on before then, that client can refresh again. To end such sessions, revoke them in KV.

To make everyone sign in again at the upgrade, delete every `grant:` and then every
`token:` key ([Revoke grants](#revoke-grants-in-kv)). To keep the old behaviour, set
`REFRESH_TOKEN_TTL_SECONDS` to `"604800"` explicitly.

## Configure Refdesk on Cloud Run

| Environment variable | Value |
| --- | --- |
| `REFDESK_OAUTH_ISSUER` | `https://mcp.acme.example` |
| `REFDESK_OAUTH_JWKS_URI` | `https://mcp.acme.example/.well-known/jwks.json` |
| `REFDESK_OAUTH_AUDIENCE` | `https://mcp.acme.example/mcp` |
| `REFDESK_OAUTH_RESOURCE` | `https://mcp.acme.example/mcp` |
| `REFDESK_OAUTH_ALGORITHMS` | `ES256` |
| `REFDESK_OAUTH_SCOPES` | `mcp` |
| `REFDESK_OAUTH_GROUP_MAP` | Entra pass-through: `{"<group-object-id>":"group:default/analytics"}` |
| `REFDESK_ACTOR_HASH_SALT` | A stable per-deployment secret from Secret Manager |

When `REFDESK_OAUTH_GROUP_MAP` is set, Refdesk keeps only groups listed in it and drops
`group:` values the Worker sends directly. Leave it unset when the Worker sends Refdesk
groups (Google, or Entra users in `USER_GROUPS_JSON`). If you combine both, map each
Refdesk group to itself as well.

The Worker does not authenticate to Cloud Run itself; Refdesk's JWT check is the
gate. If the origin enforces Cloud Run IAM, extend the Worker to send a Cloud Run
identity token in `X-Serverless-Authorization` and give its identity Run Invoker. Keep
the Refdesk JWT in `Authorization`. See
[Cloud Run service authentication](https://cloud.google.com/run/docs/authenticating/service-to-service).

## Forward the requester's email (optional)

Off by default: feedback names only a pseudonymous actor. For the data team to follow up on
feedback by email, turn on both settings. With only one, no email is recorded.

1. **Worker:** `FORWARD_REQUESTER_EMAIL=true`. For Google, each Refdesk JWT also carries
   `email` (the address Google verified at sign-in, lowercased) and `email_verified: true`.
   Entra forwards nothing, because its email claims are not verified. A value other than
   `true`, `false` or unset fails closed like any other invalid setting.
2. **Refdesk `gateway.yaml`:** `feedback.requester_identity: email`. Refdesk reads the email
   only from a JWT that passed the signature, issuer, audience, expiry and group checks and
   has a Boolean `email_verified: true`, and writes it only into `report_feedback` records
   (see Requester email in the Refdesk Authentication docs). The tool description tells the
   agent to mention it before the user confirms.

The consent page says the email is sent. Grants issued before you turn this on keep
working and forward the email from their next request, without new consent. For everyone to
see the new consent text, [delete the `grant:` and `token:` keys](#revoke-grants-in-kv) in
`OAUTH_KV` first, so everyone signs in again.

Where the email ends up: the feedback log line reaches the `mcp_feedback` sink table and also
stays in the project's `_Default` log bucket for its retention period. Whoever can read that
dataset or the project's logs can read the email. If that is too broad, add a `_Default`
exclusion for feedback events and a partition expiration on `mcp_feedback`. To erase one
requester's email, delete their rows from the sink table.

## Operate

- **Remove access.** Once new Worker settings are live, changes to `USER_GROUPS_JSON`
  and `DEFAULT_DOMAIN_GROUPS` apply on the next `POST /mcp`, code exchange or refresh. A grant
  that resolves to zero groups is denied at once: `/token` answers `invalid_grant` and
  revokes that grant in KV, and `POST /mcp` answers `401 invalid_token`. For Google, the
  Worker also tries to revoke all of the user's grants. Other Entra sessions stay in KV,
  each with its own group snapshot. Grants whose hosted domain or tenant no longer
  matches need a new sign-in.

  The Worker never contacts Google or Entra after sign-in. Suspending or deleting an
  account at the identity provider alone leaves it with access until its access token
  expires (15 minutes) or, with refresh turned on, for the rest of the
  `REFRESH_TOKEN_TTL_SECONDS` window, especially with `DEFAULT_DOMAIN_GROUPS` or Entra
  groups captured at sign-in. Allow up to 10 minutes for an outstanding authorization
  code to be exchanged as well.

  To cut access sooner, remove the user from `USER_GROUPS_JSON` if no default or
  Entra pass-through groups cover them. Otherwise, [revoke their grants in KV](#revoke-grants-in-kv).
  Setting `REFRESH_TOKEN_TTL_SECONDS` back to `"0"` stops refreshes for everyone once
  the new settings are live and revokes each grant whose refresh token is presented.
  Access tokens already issued keep their own expiry.
- **Rotate the signing key.** Store a new JWK with a new `kid`. Refdesk refetches the
  JWKS when it sees an unknown `kid`. JWTs are minted per request, so only requests from
  Worker instances still running the old key during the rollout can fail.
- **Replay.** Callback `state` is deleted after use, but Cloudflare KV has no atomic
  get-and-delete and deletes propagate with a delay, so a second callback (concurrent, or
  from another edge location) can still read the state. Reusing the *same* authorization
  code still fails at the identity provider (single-use codes and PKCE). Blocking a second
  callback with a *different* valid code for the same browser transaction needs a Durable
  Object for an atomic claim.
- **Logs and observability.** `wrangler.jsonc` enables Cloudflare Workers Logs with
  `"invocation_logs": false` (`"observability": { "enabled": true, "logs": { "enabled": true, "invocation_logs": false } }`).
  Keeping `invocation_logs` off (or setting `"redact_query_string": true` if you turn
  invocation logs on) prevents Cloudflare from recording `/oidc/callback` query strings
  (`code`, `state`). Every OAuth refusal handled by the provider's `onError` hook or the
  coordinator fallback emits a structured JSON line:
  `{"event":"oauth_error","status":400,"code":"invalid_grant","category":"refresh-token-grant","reason":"..."}`
  carrying fixed reason codes (`refresh_token_mismatch`, `refresh_token_reuse_detected`,
  `refresh_token_expired`, `grant_not_found`, `refresh_disabled`, `grant_revoked`,
  `no_groups`, `client_mismatch`, `kv_unavailable`, `coordinator_unavailable`) and never
  tokens, emails, user IDs or request bodies. Note that `@cloudflare/workers-oauth-provider`
  also emits its own non-structured warnings outside `onError` (for example, failed CIMD
  metadata fetches naming the client's `client_id` URL).
- **Test.** `npm ci && npm test && npm run typecheck` run the Worker offline against
  in-memory KV, Durable Objects and simulated Google, Entra and Refdesk endpoints.

### Revoke grants in KV

Access tokens are checked against their own `token:` keys and refresh against `grant:`
keys, so delete both. `<user>` is `google%3A<sub>` or `entra%3A<oid>`; use the bare
prefixes `grant:` and `token:` to sign everyone out.

A token request that read a grant before you deleted it writes that grant back to KV, with
a new access token, when it finishes — and with `RefreshCoordinator` bound, a stale KV
read that still returns the pre-rotation grant can also let the coordinator's shadow
write the grant back without a `revoked_grant:` marker. Code exchanges and refreshes both
write grants, and Worker settings cannot stop both (`REFRESH_TOKEN_TTL_SECONDS: "0"`
still redeems codes), so **blocking `/token` before sweeping is required**:

1. **Block `/token`.** In the Cloudflare dashboard for the Worker's zone, add a WAF custom
   rule with the action *Block* and the expression
   `(http.host eq "<worker-host>" and http.request.uri.path eq "/token")`. WAF rules run
   before the Worker on its custom domain, so this refuses code exchanges and refreshes
   alike; sign-ins and refreshes fail until you reopen. On Pro plans and above, give the
   rule a custom response with status `503` so clients treat it as temporary. With the
   default `403`, a client may drop its session, and its user signs in again.
2. **Let in-flight requests finish.** Wait a couple of minutes after saving the rule, so
   a token request that started before it has written whatever it was going to write.
3. **Sweep.** Delete the grants first, then the tokens:

   ```sh
   npx wrangler@4.174.0 kv key list --binding OAUTH_KV --remote --prefix "grant:<user>:" > grants.json
   npx wrangler@4.174.0 kv bulk delete grants.json --binding OAUTH_KV --remote
   npx wrangler@4.174.0 kv key list --binding OAUTH_KV --remote --prefix "token:<user>:" > tokens.json
   npx wrangler@4.174.0 kv bulk delete tokens.json --binding OAUTH_KV --remote
   ```

4. **Verify.** KV deletions usually propagate within 60 seconds. After that, list both
   prefixes again; if either still has keys, repeat steps 3 and 4.
5. **Reopen.** Delete or disable the WAF rule.

Keep the `client:` keys, which are the client registrations, and the `revoked_grant:`
keys, which expire on their own.
