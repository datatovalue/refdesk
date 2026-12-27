import { DurableObject } from "cloudflare:workers";
import OAuthProvider, {
  AuthorizationError,
  CimdFetchError,
  GrantType,
  OAuthError,
  authorizationErrorRedirect,
  insufficientScope,
} from "@cloudflare/workers-oauth-provider";
import type { ConsentDescription, OAuthErrorInternal, OAuthHelpers, OAuthResourceContext } from "@cloudflare/workers-oauth-provider";
import { SignJWT, base64url, createRemoteJWKSet, importJWK, jwtVerify } from "jose";
import type { JWK, JWTPayload } from "jose";

const MCP_PATH = "/mcp";
const MCP_SCOPE = "mcp";
const CALLBACK_PATH = "/oidc/callback";
const JWKS_PATH = "/.well-known/jwks.json";
// Short-lived access and, by default, no refresh: a grant ends 15 minutes after the code exchange unless the operator
// opts in to REFRESH_TOKEN_TTL_SECONDS, which keeps sign-in group snapshots usable for that long.
const ACCESS_TOKEN_TTL_SECONDS = 900;
const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 0;
const MIN_REFRESH_TOKEN_TTL_SECONDS = ACCESS_TOKEN_TTL_SECONDS + 60;
const MAX_REFRESH_TOKEN_TTL_SECONDS = 2_592_000; // 30 days, in this and every earlier release.
// A revoked grant's marker outlives any grant: a grant never lasts longer than the refresh window it was issued with.
const REVOKED_GRANT_TTL_SECONDS = MAX_REFRESH_TOKEN_TTL_SECONDS + 86_400;
// Window during which a concurrent or retried refresh with the just-rotated token receives the same new token pair.
const IDEMPOTENT_REFRESH_WINDOW_SECONDS = 30;
// Bounded history of retired refresh token SHA-256 hashes per grant for stolen-token reuse detection.
const MAX_RETIRED_TOKEN_HASHES = 16;
const MAX_TOKEN_BODY_BYTES = 65_536;
const REFDESK_JWT_TTL_SECONDS = 60;
const UPSTREAM_TIMEOUT_MS = 10_000;
const CLOCK_TOLERANCE_SECONDS = 30;
const MAX_GROUPS = 200; // Entra stops listing groups in a token above 200.
// Mcp-Method and Mcp-Name route 2026-07-28 requests; X-MCP-Readonly and X-MCP-Toolsets are Refdesk's tool selectors.
const FORWARDED_HEADERS = [
  "accept", "content-type", "mcp-protocol-version", "mcp-session-id", "mcp-method", "mcp-name", "x-mcp-readonly",
  "x-mcp-toolsets",
];
const SELECTOR_HEADERS = new Set(["x-mcp-readonly", "x-mcp-toolsets"]);
// Refdesk's own answer to a selector it cannot apply: the allowed values only, never what the caller sent.
const INVALID_SELECTOR = {
  error: "invalid_selector",
  allowed: { read_only: ["true", "false"], toolsets: ["catalog", "metrics", "concepts", "query", "metric_query", "feedback", "questions"] },
};
const GROUP = /^[\x21-\x7e]{1,128}$/; // Refdesk caps groups at 128 characters.
const SUBJECT = /^[\x21-\x7e]{1,255}$/;
const AUTH_CODE = /^[\x21-\x7e]{1,4096}$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EMAIL = /^[^\s@]+@[^\s@]+$/;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
// The loopback hosts ALLOWED_REDIRECT_HOSTS accepts besides public hostnames, for MCP clients that run locally.
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1"]);
// Longest redirect URI, as written or percent-encoded, that DCR registers and an authorization request may use.
const MAX_REDIRECT_URI_CHARS = 2048;
// Personal Microsoft accounts sign in through this tenant. Allowing it would admit any consumer account.
const MICROSOFT_CONSUMER_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad";
const NO_STORE = { "Cache-Control": "no-store" };

export interface Env {
  OAUTH_KV: KVNamespace;
  OAUTH_PROVIDER: OAuthHelpers;
  /** Optional per-grant Durable Object that serializes refresh rotation and handles short-window retries. */
  REFRESH_COORDINATOR?: DurableObjectNamespace;
  IDP_PROVIDER: string;
  OIDC_CLIENT_ID: string;
  OIDC_CLIENT_SECRET: string;
  GOOGLE_ALLOWED_HD?: string;
  ENTRA_TENANT_ID?: string;
  USER_GROUPS_JSON?: string;
  DEFAULT_DOMAIN_GROUPS?: string;
  /** "true" adds the verified Google email to each Refdesk JWT; anything but "true", "false" or unset fails. */
  FORWARD_REQUESTER_EMAIL?: string;
  REFRESH_TOKEN_TTL_SECONDS?: string;
  /** "true" turns Dynamic Client Registration off; anything but "true", "false" or unset fails. */
  DISABLE_DCR?: string;
  /** Comma-separated exact hostnames client redirect URIs may use; empty or unset allows any host. */
  ALLOWED_REDIRECT_HOSTS?: string;
  REFDESK_ORIGIN: string;
  REFDESK_AUDIENCE: string;
  REFDESK_SIGNING_PRIVATE_JWK: string;
}

/** Encrypted by the provider and returned to the API handler for every MCP request. */
interface GrantProps {
  sub: string;
  tenant: string;
  userKey: string;
  groups: string[];
  idpGroups?: string[];
  idpGroupsInvalid?: true;
}

/** Returned at the callback from the provider's encrypted, browser-bound upstream transaction. */
interface UpstreamData {
  nonce: string;
  codeVerifier: string;
}

type IdentityProvider =
  | { name: "google"; hd: string; authorizeUrl: string; tokenUrl: string; jwksUrl: string; issuers: string[] }
  | { name: "entra"; tenant: string; authorizeUrl: string; tokenUrl: string; jwksUrl: string; issuers: string[] };

interface Config {
  idp: IdentityProvider;
  clientId: string;
  clientSecret: string;
  userGroups: Map<string, string[]>;
  defaultGroups: string[];
  /** Google only: Entra email claims are not verified, so Entra never forwards one. */
  forwardRequesterEmail: boolean;
  refreshTokenTtlSeconds: number;
  /** Whether /register is served and advertised (DISABLE_DCR unset or "false"). */
  dcrEnabled: boolean;
  /** Hostnames a client redirect URI must use, or null when any host may receive access. */
  allowedRedirectHosts: Set<string> | null;
  issuer: string;
  resource: string;
  callbackUrl: string;
  refdeskMcpUrl: string;
  signingKey: CryptoKey;
  publicJwk: JWK;
}

/** Messages name the setting, never its value. */
class ConfigError extends Error {}

function identityProvider(env: Env): IdentityProvider {
  if (env.IDP_PROVIDER === "google") {
    const hd = env.GOOGLE_ALLOWED_HD?.toLowerCase() ?? "";
    if (!HOSTNAME.test(hd)) throw new ConfigError("GOOGLE_ALLOWED_HD must be the Google Workspace primary domain.");
    return {
      name: "google",
      hd,
      authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
      tokenUrl: "https://oauth2.googleapis.com/token",
      jwksUrl: "https://www.googleapis.com/oauth2/v3/certs",
      issuers: ["https://accounts.google.com", "accounts.google.com"],
    };
  }
  if (env.IDP_PROVIDER === "entra") {
    const tenant = env.ENTRA_TENANT_ID?.toLowerCase() ?? "";
    if (!GUID.test(tenant) || tenant === MICROSOFT_CONSUMER_TENANT) {
      throw new ConfigError("ENTRA_TENANT_ID must be your organization's tenant ID (a GUID), not common, organizations or consumers.");
    }
    const base = `https://login.microsoftonline.com/${tenant}`;
    return {
      name: "entra",
      tenant,
      authorizeUrl: `${base}/oauth2/v2.0/authorize`,
      tokenUrl: `${base}/oauth2/v2.0/token`,
      jwksUrl: `${base}/discovery/v2.0/keys`,
      issuers: [`${base}/v2.0`],
    };
  }
  throw new ConfigError('IDP_PROVIDER must be "google" or "entra".');
}

function isGroupList(value: unknown): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.length <= MAX_GROUPS &&
    value.every((group) => typeof group === "string" && GROUP.test(group));
}

function parseGroups(value: unknown, setting: string): string[] {
  if (!isGroupList(value)) {
    throw new ConfigError(`${setting} groups must be 1-${MAX_GROUPS} printable ASCII strings of at most 128 characters without spaces.`);
  }
  return [...new Set(value)];
}

/** Google keys are verified email addresses; Entra keys are object IDs, because Entra email claims are not verified. */
function parseUserGroups(raw: string | undefined, idp: IdentityProvider["name"]): Map<string, string[]> {
  const groups = new Map<string, string[]>();
  if (!raw?.trim()) return groups;
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new ConfigError("USER_GROUPS_JSON is not valid JSON.");
  }
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    throw new ConfigError("USER_GROUPS_JSON must be a JSON object mapping users to group lists.");
  }
  for (const [rawKey, value] of Object.entries(data)) {
    const key = rawKey.toLowerCase();
    if (!(idp === "entra" ? GUID : EMAIL).test(key)) {
      throw new ConfigError(`USER_GROUPS_JSON keys must be ${idp === "entra" ? "Entra object IDs (oid)" : "email addresses"}.`);
    }
    if (groups.has(key)) throw new ConfigError("USER_GROUPS_JSON lists the same user more than once.");
    groups.set(key, parseGroups(value, "USER_GROUPS_JSON"));
  }
  return groups;
}

function parseDefaultGroups(raw: string | undefined): string[] {
  if (!raw?.trim()) return [];
  return parseGroups(raw.split(",").map((group) => group.trim()), "DEFAULT_DOMAIN_GROUPS");
}

function parseForwardRequesterEmail(raw: string | undefined, idp: IdentityProvider): boolean {
  if (raw === undefined || raw === "" || raw === "false") return false;
  if (raw !== "true") throw new ConfigError('FORWARD_REQUESTER_EMAIL must be "true" or "false".');
  return idp.name === "google";
}

function parseRefreshTokenTtl(raw: string | undefined): number {
  if (raw === undefined || raw === "") return DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
  const invalid = new ConfigError(
    `REFRESH_TOKEN_TTL_SECONDS must be 0 or a whole number from ${MIN_REFRESH_TOKEN_TTL_SECONDS} to ${MAX_REFRESH_TOKEN_TTL_SECONDS}.`,
  );
  if (typeof raw !== "string" || /[^0-9]/.test(raw)) throw invalid;
  const seconds = Number(raw);
  // The provider requires at least 60 seconds of grant lifetime left when the access token expires.
  if ((seconds > 0 && seconds < MIN_REFRESH_TOKEN_TTL_SECONDS) || seconds > MAX_REFRESH_TOKEN_TTL_SECONDS) throw invalid;
  return seconds;
}

function parseDisableDcr(raw: string | undefined): boolean {
  if (raw === undefined || raw === "" || raw === "false") return false;
  if (raw !== "true") throw new ConfigError('DISABLE_DCR must be "true" or "false".');
  return true;
}

function parseAllowedRedirectHosts(raw: string | undefined): Set<string> | null {
  if (raw === undefined || !raw.trim()) return null;
  const hosts = raw.split(",").map((host) => host.trim().toLowerCase());
  if (!hosts.every((host) => HOSTNAME.test(host) || LOOPBACK_HOSTS.has(host))) {
    throw new ConfigError(
      "ALLOWED_REDIRECT_HOSTS must be comma-separated exact hostnames (or localhost, 127.0.0.1), without schemes, ports, paths or wildcards.",
    );
  }
  return new Set(hosts);
}

/**
 * Whether ALLOWED_REDIRECT_HOSTS lets `redirectUri` receive access: any URI when unset, else an https URI (or http on
 * localhost or 127.0.0.1) whose hostname is listed exactly. A custom scheme never matches, even on a listed host
 * (`myapp://client.example/cb` has hostname `client.example`).
 */
function redirectAllowed(config: Config, redirectUri: unknown): boolean {
  if (config.allowedRedirectHosts === null) return true;
  if (typeof redirectUri !== "string") return false;
  try {
    const url = new URL(redirectUri);
    const web = url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname));
    return web && config.allowedRedirectHosts.has(url.hostname);
  } catch {
    return false;
  }
}

/** Whether `redirectUri` is an http(s) URI, the only kind the provider sends a code to (private-use URIs are off). */
function isWebRedirect(redirectUri: string): boolean {
  try {
    return ["https:", "http:"].includes(new URL(redirectUri).protocol);
  } catch {
    return true; // unparseable: judged, and refused, as if it could receive a code
  }
}

/**
 * The redirect URI as the consent page prints it: the parsed URL, which is ASCII (punycode host, percent-encoded path
 * and query), so a bidi override or a look-alike letter in the path cannot disguise it; the raw string if it does not
 * parse. The provider has already parsed a URI it signs in with, so that fallback is never printed in practice.
 */
function serializedRedirect(redirectUri: string): string {
  try {
    return new URL(redirectUri).href;
  } catch {
    return redirectUri;
  }
}

/** Whether `redirectUri` is longer than MAX_REDIRECT_URI_CHARS as written or as the consent page prints it. */
function redirectTooLong(redirectUri: string): boolean {
  return redirectUri.length > MAX_REDIRECT_URI_CHARS || serializedRedirect(redirectUri).length > MAX_REDIRECT_URI_CHARS;
}

/**
 * Whether an authorization request's redirect URI may receive access: allowed by ALLOWED_REDIRECT_HOSTS and no longer
 * than MAX_REDIRECT_URI_CHARS, so the consent page always prints it whole. DCR registers nothing longer, but a client
 * listed by a CIMD document or registered another way can hold a longer one, and a loopback client may add any port at
 * /authorize (RFC 8252), which can push a URI registered at the limit past it.
 */
function authorizationRedirectAllowed(config: Config, redirectUri: string): boolean {
  return !redirectTooLong(redirectUri) && redirectAllowed(config, redirectUri);
}

function parseHttpsUrl(value: string | undefined, setting: string): URL {
  let url: URL | undefined;
  try {
    url = new URL(value ?? "");
  } catch {
    // Reported below.
  }
  if (!url || url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new ConfigError(`${setting} must be an https:// URL without credentials, query or fragment.`);
  }
  return url;
}

async function loadSigningKey(raw: string | undefined): Promise<{ signingKey: CryptoKey; publicJwk: JWK }> {
  const invalid = new ConfigError("REFDESK_SIGNING_PRIVATE_JWK must be an ES256 (P-256) private JWK with a kid.");
  let jwk: Record<string, unknown>;
  try {
    jwk = JSON.parse(raw ?? "");
  } catch {
    throw invalid;
  }
  if (
    typeof jwk !== "object" || jwk === null || jwk.kty !== "EC" || jwk.crv !== "P-256" ||
    typeof jwk.d !== "string" || typeof jwk.x !== "string" || typeof jwk.y !== "string" ||
    typeof jwk.kid !== "string" || !KEY_ID.test(jwk.kid) || (jwk.alg !== undefined && jwk.alg !== "ES256")
  ) {
    throw invalid;
  }
  // Build the public key from named fields only, so the private `d` can never be published.
  const publicJwk: JWK = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, kid: jwk.kid, alg: "ES256", use: "sig" };
  try {
    // Web Crypto refuses a private JWK whose x/y do not belong to d.
    return { signingKey: (await importJWK({ kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }, "ES256")) as CryptoKey, publicJwk };
  } catch {
    throw invalid;
  }
}

async function loadConfig(env: Env): Promise<Config> {
  const idp = identityProvider(env);
  if (!env.OIDC_CLIENT_ID?.trim() || !env.OIDC_CLIENT_SECRET?.trim()) {
    throw new ConfigError("OIDC_CLIENT_ID and the OIDC_CLIENT_SECRET secret are required.");
  }
  const resource = parseHttpsUrl(env.REFDESK_AUDIENCE, "REFDESK_AUDIENCE");
  if (resource.pathname !== MCP_PATH || resource.href !== env.REFDESK_AUDIENCE) {
    throw new ConfigError("REFDESK_AUDIENCE must be this Worker's canonical MCP URL, such as https://mcp.acme.example/mcp.");
  }
  const origin = parseHttpsUrl(env.REFDESK_ORIGIN, "REFDESK_ORIGIN");
  if (origin.pathname !== "/") throw new ConfigError("REFDESK_ORIGIN must be the Refdesk origin without a path.");
  return {
    idp,
    clientId: env.OIDC_CLIENT_ID,
    clientSecret: env.OIDC_CLIENT_SECRET,
    userGroups: parseUserGroups(env.USER_GROUPS_JSON, idp.name),
    defaultGroups: parseDefaultGroups(env.DEFAULT_DOMAIN_GROUPS),
    forwardRequesterEmail: parseForwardRequesterEmail(env.FORWARD_REQUESTER_EMAIL, idp),
    refreshTokenTtlSeconds: parseRefreshTokenTtl(env.REFRESH_TOKEN_TTL_SECONDS),
    dcrEnabled: !parseDisableDcr(env.DISABLE_DCR),
    allowedRedirectHosts: parseAllowedRedirectHosts(env.ALLOWED_REDIRECT_HOSTS),
    issuer: resource.origin,
    resource: resource.href,
    callbackUrl: `${resource.origin}${CALLBACK_PATH}`,
    refdeskMcpUrl: new URL(MCP_PATH, origin).href,
    ...(await loadSigningKey(env.REFDESK_SIGNING_PRIVATE_JWK)),
  };
}

const remoteJwksByUrl = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

/** Upstream keys are cached in memory per isolate, with a 10-second fetch timeout. */
function remoteJwks(url: string) {
  let jwks = remoteJwksByUrl.get(url);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(url), { timeoutDuration: UPSTREAM_TIMEOUT_MS });
    remoteJwksByUrl.set(url, jwks);
  }
  return jwks;
}

function randomToken(): string {
  return base64url.encode(crypto.getRandomValues(new Uint8Array(32)));
}

async function pkceChallenge(verifier: string): Promise<string> {
  return base64url.encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

/** Plain text and fixed messages only: nothing from the request or the identity provider is echoed. */
function errorPage(status: number, message: string, headers = new Headers()): Response {
  headers.set("Content-Type", "text/plain; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(`${message}\n`, { status, headers });
}

/** A Client ID Metadata Document that could not be fetched or validated; the provider logs which one and why. */
function clientMetadataError(headers?: Headers): Response {
  return errorPage(400, "This app's client metadata could not be loaded. Start again from your app.", headers);
}

/**
 * A redirect URI outside ALLOWED_REDIRECT_HOSTS or longer than MAX_REDIRECT_URI_CHARS: refused here, never redirected
 * to (the provider's cookies kept).
 */
function redirectNotAllowed(headers?: Headers): Response {
  headers?.delete("Location");
  return errorPage(400,"This app's redirect address is not allowed on this Refdesk server. Ask your administrator.", headers);
}

/**
 * What the pinned provider (1.4.2) throws, as a plain Error, when completeAuthorization finds that the client's current
 * registration no longer lists the redirect URI the sign-in started with: a Client ID Metadata Document refetched
 * after its operator rotated `redirect_uris` while the user was at the identity provider, or a client that is gone.
 */
const CLIENT_REGISTRATION_CHANGED = "Invalid redirect URI. The redirect URI provided does not match any registered URI for this client.";

/** Whether completeAuthorization refused the sign-in because the client's registration changed since it started. */
function clientRegistrationChanged(error: unknown): boolean {
  return error instanceof AuthorizationError ||
    (error instanceof Error && error.constructor === Error && error.message === CLIENT_REGISTRATION_CHANGED);
}

function consentPage(details: ConsentDescription, handle: string, config: Config): string {
  const { idp } = config;
  const name = escapeHtml(truncate(details.clientName, 100));
  const host = escapeHtml(truncate(details.redirectHost, 253));
  // A Client ID Metadata Document client's ID is an https URL on a domain it controls; its name is still self-asserted.
  const source = details.clientDomain
    ? ` Its details come from <strong>${escapeHtml(truncate(details.clientDomain, 253))}</strong>.`
    : "";
  const signIn = idp.name === "google" ? `your ${escapeHtml(idp.hd)} Google Workspace account` : "your Microsoft Entra ID account";
  const receives = config.forwardRequesterEmail
    ? "Refdesk receives your account ID, access groups and verified email address. Your email may be recorded with feedback you choose to send."
    : "Refdesk receives your account ID and access groups.";
  const loopback = details.redirectIsLoopback
    ? "<p><strong>This sends access to an app on your computer.</strong> Continue only if you just started connecting from it.</p>"
    : "";
  // Only a CIMD client's domain is checked. Any other client chose its own name, ID and redirect URI when it was
  // registered: by itself through DCR, or before DCR was turned off.
  const how = config.dcrEnabled
    ? "Any app can register itself here under any name."
    : "Its name was chosen when it was registered and was never checked.";
  const unverified = details.clientDomain
    ? ""
    : `<p><strong>This app is not verified.</strong> ${how} Continue only if you just started connecting from it and recognize the address below.</p>\n`;
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect to Refdesk</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem}button{font:inherit;padding:.5rem 1rem;margin-right:.5rem}code{overflow-wrap:anywhere}dd{margin:0 0 .5rem}</style>
<h1>Allow ${name} to use Refdesk as you?</h1>
${unverified}<p>Its name is not verified.${source} Access will be sent to <strong>${host}</strong>.</p>
<dl>
<dt>Full address that receives access</dt><dd><code>${escapeHtml(serializedRedirect(details.redirectUri))}</code></dd>
<dt>App ID</dt><dd><code>${escapeHtml(details.clientId)}</code></dd>
</dl>
${loopback}<p>You will sign in with ${signIn}. ${receives}</p>
<form method="post" action="/authorize">
<input type="hidden" name="handle" value="${escapeHtml(handle)}">
<button name="decision" value="approve">Continue</button>
<button name="decision" value="deny">Cancel</button>
</form>
</html>`;
}

async function showConsent(request: Request, oauth: OAuthHelpers, config: Config): Promise<Response> {
  // Enforce the length cap on the requested redirect_uri before parseAuthRequest can turn a later error into a 302.
  const requestedRedirect = new URL(request.url).searchParams.get("redirect_uri");
  if (requestedRedirect !== null && redirectTooLong(requestedRedirect)) return redirectNotAllowed();
  let authRequest;
  try {
    authRequest = await oauth.parseAuthRequest(request);
  } catch (error) {
    // Redirect only to a validated client redirect URI on an allowed host; render everything else here.
    if (error instanceof AuthorizationError && error.redirectTo) {
      return redirectAllowed(config, error.redirectTo) ? Response.redirect(error.redirectTo, 302) : redirectNotAllowed();
    }
    if (error instanceof CimdFetchError) return clientMetadataError();
    if (error instanceof AuthorizationError) return errorPage(400, "This authorization request is invalid.");
    throw error;
  }
  if (!authorizationRedirectAllowed(config, authRequest.redirectUri)) return redirectNotAllowed();
  let details: ConsentDescription;
  try {
    // Without the Cache API (or on a miss) the provider fetches the document again here.
    details = await oauth.describeConsent(authRequest);
  } catch (error) {
    if (error instanceof CimdFetchError) return clientMetadataError();
    throw error;
  }
  const consent = await oauth.beginConsent(authRequest);
  consent.headers.set("Content-Type", "text/html; charset=utf-8");
  consent.headers.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
  consent.headers.set("Referrer-Policy", "no-referrer");
  return new Response(consentPage(details, consent.handle, config), { headers: consent.headers });
}

/** The user approved: only now create state, nonce and PKCE and hand the browser to the identity provider. */
async function submitConsent(request: Request, oauth: OAuthHelpers, config: Config): Promise<Response> {
  let form: FormData;
  try {
    form = await request.formData();
  } catch {
    return errorPage(400, "This consent form is invalid.");
  }
  const handle = form.get("handle");
  if (typeof handle !== "string") return errorPage(400, "This consent form is invalid.");
  try {
    // Checked again in case ALLOWED_REDIRECT_HOSTS changed while the consent page was open.
    if (form.get("decision") !== "approve") {
      const denied = await oauth.denyConsent(request, handle);
      if (!authorizationRedirectAllowed(config, denied.request.redirectUri)) return redirectNotAllowed(denied.headers);
      return new Response(null, { status: 302, headers: denied.headers });
    }
    const approved = await oauth.approveConsent(request, handle, { scope: [MCP_SCOPE] });
    if (!authorizationRedirectAllowed(config, approved.request.redirectUri)) return redirectNotAllowed(approved.headers);
    const data: UpstreamData = { nonce: randomToken(), codeVerifier: randomToken() };
    const { state, headers } = await oauth.beginUpstream(approved.request, { data, headers: approved.headers });
    const authorize = new URL(config.idp.authorizeUrl);
    authorize.search = new URLSearchParams({
      response_type: "code",
      client_id: config.clientId,
      redirect_uri: config.callbackUrl,
      scope: "openid email profile",
      state,
      nonce: data.nonce,
      code_challenge: await pkceChallenge(data.codeVerifier),
      code_challenge_method: "S256",
      ...(config.idp.name === "google" ? { hd: config.idp.hd } : { response_mode: "query" }),
    }).toString();
    headers.set("Location", authorize.href);
    return new Response(null, { status: 303, headers });
  } catch (error) {
    if (error instanceof CimdFetchError) return clientMetadataError();
    if (error instanceof AuthorizationError) return errorPage(400, "This consent page expired, was already used, or was opened in another browser. Start again from your app.");
    throw error;
  }
}

async function exchangeCode(config: Config, code: string, codeVerifier: string): Promise<string> {
  const response = await fetch(config.idp.tokenUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: config.callbackUrl,
      client_id: config.clientId,
      client_secret: config.clientSecret,
      code_verifier: codeVerifier,
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
  });
  if (response.status >= 300 && response.status < 400) throw new Error(`token endpoint redirected (${response.status})`);
  if (!response.ok) throw new Error(`token endpoint answered ${response.status}`);
  const body: unknown = await response.json();
  const idToken = typeof body === "object" && body !== null ? (body as Record<string, unknown>).id_token : undefined;
  if (typeof idToken !== "string") throw new Error("token response has no id_token");
  // The upstream access token is discarded: Refdesk only ever sees the Worker's own JWT.
  return idToken;
}

async function verifyIdToken(config: Config, idToken: string, nonce: string): Promise<JWTPayload> {
  const { payload } = await jwtVerify(idToken, remoteJwks(config.idp.jwksUrl), {
    algorithms: ["RS256"],
    issuer: config.idp.issuers,
    audience: config.clientId,
    requiredClaims: ["sub", "iat", "exp", "nonce"],
    clockTolerance: CLOCK_TOLERANCE_SECONDS,
  });
  const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (audiences.length !== 1) throw new Error("ID token has more than one audience");
  if (payload.azp !== undefined && payload.azp !== config.clientId) throw new Error("ID token azp mismatch");
  if (payload.nonce !== nonce) throw new Error("ID token nonce mismatch");
  return payload;
}

function resolveCurrentGroups(config: Config, props: Pick<GrantProps, "userKey" | "idpGroups" | "idpGroupsInvalid">): string[] {
  const override = config.userGroups.get(props.userKey);
  if (override) return override;
  if (config.idp.name === "entra") {
    if (props.idpGroupsInvalid) return [];
    if (props.idpGroups?.length) return props.idpGroups;
  }
  return config.defaultGroups;
}

/** The tenant lock, a stable subject, and the user's Refdesk groups; a string is the reason for denial. */
function resolveGrant(config: Config, claims: JWTPayload): GrantProps | string {
  const { idp } = config;
  let sub: string;
  let userKey: string;
  let idpGroups: string[] | undefined;
  let idpGroupsInvalid: true | undefined;
  if (idp.name === "google") {
    // `hd` is present only for Workspace accounts, so consumer Gmail accounts fail here.
    if (typeof claims.hd !== "string" || claims.hd.toLowerCase() !== idp.hd) return "google_hd_mismatch";
    if (claims.email_verified !== true || typeof claims.email !== "string" || !EMAIL.test(claims.email)) return "google_email_unverified";
    if (typeof claims.sub !== "string" || !SUBJECT.test(claims.sub)) return "invalid_subject";
    sub = `google:${claims.sub}`;
    if (!SUBJECT.test(sub)) return "invalid_subject";
    userKey = claims.email.toLowerCase();
  } else {
    if (typeof claims.tid !== "string" || claims.tid.toLowerCase() !== idp.tenant) return "entra_tenant_mismatch";
    const oid = typeof claims.oid === "string" ? claims.oid.toLowerCase() : "";
    if (!GUID.test(oid)) return "invalid_subject";
    sub = `entra:${oid}`;
    userKey = oid;
    // Overage and absent or empty group lists can use defaults.
    const tokenGroups = claims.groups;
    if (isGroupList(tokenGroups)) {
      idpGroups = [...new Set(tokenGroups)];
    } else if (tokenGroups !== undefined && !(Array.isArray(tokenGroups) && tokenGroups.length === 0)) {
      if (!config.userGroups.has(userKey)) return "invalid_groups";
      idpGroupsInvalid = true;
    }
  }
  const groups = resolveCurrentGroups(config, { userKey, idpGroups, idpGroupsInvalid });
  if (groups.length === 0) return "no_groups";
  return { sub, tenant: idp.name === "google" ? idp.hd : idp.tenant, userKey, groups, idpGroups, idpGroupsInvalid };
}

async function finishSignIn(request: Request, oauth: OAuthHelpers, config: Config): Promise<Response> {
  let resumed;
  try {
    // Requires the browser-bound cookie set before the redirect, and consumes the state once.
    resumed = await oauth.finishUpstream<UpstreamData>(request);
  } catch (error) {
    if (error instanceof AuthorizationError) return errorPage(400, "This sign-in expired, was already used, or was started in another browser. Start again from your app.");
    throw error;
  }
  const { request: authRequest, data, headers } = resumed;
  if (!authorizationRedirectAllowed(config, authRequest.redirectUri)) return redirectNotAllowed(headers);
  const params = new URL(request.url).searchParams;
  if (params.has("error")) {
    headers.set("Location", authorizationErrorRedirect(authRequest, "access_denied"));
    return new Response(null, { status: 302, headers });
  }
  const code = params.get("code");
  if (!code || !AUTH_CODE.test(code)) return errorPage(400, "The identity provider returned no authorization code.", headers);
  if (typeof data?.nonce !== "string" || typeof data.codeVerifier !== "string") {
    return errorPage(400, "This sign-in is incomplete. Start again from your app.", headers);
  }

  let idToken: string;
  try {
    idToken = await exchangeCode(config, code, data.codeVerifier);
  } catch (error) {
    console.warn("OIDC code exchange failed:", error instanceof Error ? error.message : "unknown error");
    return errorPage(502, "The identity provider could not complete sign-in. Try again.", headers);
  }
  let claims: JWTPayload;
  try {
    claims = await verifyIdToken(config, idToken, data.nonce);
  } catch (error) {
    console.warn("OIDC ID token rejected:", error instanceof Error ? error.message : "unknown error");
    return errorPage(401, "Your sign-in could not be verified. Start again from your app.", headers);
  }
  const grant = resolveGrant(config, claims);
  if (typeof grant === "string") {
    console.warn("OIDC sign-in denied:", grant);
    return errorPage(403, "This account is not allowed to use Refdesk. Ask your administrator for access.", headers);
  }
  let redirectTo: string;
  try {
    ({ redirectTo } = await oauth.completeAuthorization({
      request: authRequest,
      userId: encodeURIComponent(grant.sub), // The provider reserves ':' in user IDs.
      metadata: { idp: config.idp.name },
      scope: authRequest.scope,
      props: grant,
    }));
  } catch (error) {
    if (error instanceof CimdFetchError) return clientMetadataError(headers);
    if (clientRegistrationChanged(error)) {
      // No grant was issued. Anything else (a KV outage, a provider bug) is rethrown and logged as a Worker error.
      console.warn("OAuth client registration changed during sign-in:", error instanceof Error ? error.message : "unknown error");
      return errorPage(400, "This app's registration changed while you were signing in. Start again from your app.", headers);
    }
    throw error;
  }
  headers.set("Location", redirectTo);
  return new Response(null, { status: 302, headers });
}

/** A fresh 60-second ES256 JWT per MCP request; Refdesk verifies it against this Worker's JWKS. */
async function mintRefdeskJwt(config: Config, sub: string, groups: string[], email?: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT(email ? { groups, email, email_verified: true } : { groups })
    .setProtectedHeader({ alg: "ES256", kid: config.publicJwk.kid, typ: "JWT" })
    .setIssuer(config.issuer)
    .setAudience(config.resource)
    .setSubject(sub)
    .setIssuedAt(now)
    .setExpirationTime(now + REFDESK_JWT_TTL_SECONDS)
    .sign(config.signingKey);
}

function isGrantProps(props: unknown, idp: IdentityProvider): props is GrantProps {
  const { sub, tenant, userKey, groups, idpGroups, idpGroupsInvalid } = (props ?? {}) as Partial<GrantProps>;
  return (
    typeof sub === "string" && SUBJECT.test(sub) && isGroupList(groups) &&
    tenant === (idp.name === "google" ? idp.hd : idp.tenant) &&
    typeof userKey === "string" && userKey === userKey.toLowerCase() &&
    (idp.name === "entra" ? GUID : EMAIL).test(userKey) &&
    (idpGroups === undefined || (idp.name === "entra" && isGroupList(idpGroups))) &&
    (idpGroupsInvalid === undefined || (idp.name === "entra" && idpGroupsInvalid === true && idpGroups === undefined))
  );
}

function invalidToken(config: Config): Response {
  return Response.json({ error: "invalid_token" }, {
    status: 401,
    headers: {
      ...NO_STORE,
      "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${config.issuer}/.well-known/oauth-protected-resource${MCP_PATH}"`,
    },
  });
}

async function revokeUserGrants(oauth: OAuthHelpers, userId: string): Promise<void> {
  const grantIds: string[] = [];
  try {
    let cursor: string | undefined;
    // Collect pages before deleting keys from the listing.
    do {
      const page = await oauth.listUserGrants(userId, { cursor });
      grantIds.push(...page.items.map((grant) => grant.id));
      cursor = page.cursor;
    } while (cursor);
  } catch {
    console.warn("Could not list Refdesk OAuth grants for revocation.");
  }
  for (const grantId of grantIds) {
    try {
      await oauth.revokeGrant(grantId, userId);
    } catch {
      console.warn("Could not revoke a Refdesk OAuth grant.");
    }
  }
}

/**
 * True when the request carries an `x-mcp-*` header Refdesk would refuse here already: any but its two selectors (so a
 * typo such as X-MCP-Read-Only fails instead of silently widening), or an X-MCP-Readonly holding a comma. Fetch joins
 * a repeated header into one value with ", ", so that comma is how a repeated X-MCP-Readonly shows. A repeated
 * X-MCP-Toolsets arrives joined the same way, and Refdesk refuses it: its list allows no spaces or duplicates.
 */
function hasInvalidSelectorHeader(headers: Headers): boolean {
  for (const [name, value] of headers) { // Fetch lowercases header names
    if (!name.startsWith("x-mcp-")) continue;
    if (!SELECTOR_HEADERS.has(name) || (name === "x-mcp-readonly" && value.includes(","))) return true;
  }
  return false;
}

async function proxyMcp(request: Request, env: Env, ctx: OAuthResourceContext<unknown>, config: Config): Promise<Response> {
  if (new URL(request.url).pathname !== MCP_PATH) return new Response(null, { status: 404 });
  if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
  const { auth, props } = ctx;
  if (!auth.scope.includes(MCP_SCOPE)) return insufficientScope(auth, [MCP_SCOPE]);
  if (!isGrantProps(props, config.idp)) return invalidToken(config);
  const effectiveGroups = resolveCurrentGroups(config, props);
  if (effectiveGroups.length === 0) {
    // Entra grants for the same user can have different group snapshots.
    if (config.idp.name === "google" && auth.userId) await revokeUserGrants(env.OAUTH_PROVIDER, auth.userId);
    return invalidToken(config);
  }
  // Judged only once the caller is known, as Refdesk does, so an unauthenticated request still gets its 401 first.
  if (hasInvalidSelectorHeader(request.headers)) return Response.json(INVALID_SELECTOR, { status: 400, headers: NO_STORE });
  // A Google grant's userKey is the email Google verified at sign-in (resolveGrant), lowercased.
  const email = config.forwardRequesterEmail ? props.userKey : undefined;
  const headers = new Headers({ Authorization: `Bearer ${await mintRefdeskJwt(config, props.sub, effectiveGroups, email)}` });
  for (const name of FORWARDED_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  // The query carries ?read_only= and ?toolsets= selectors. A fresh URL keeps Refdesk's origin and path (and with them
  // the OAuth resource) fixed and drops any fragment.
  const upstreamUrl = new URL(config.refdeskMcpUrl);
  upstreamUrl.search = new URL(request.url).search;
  try {
    const upstream = await fetch(upstreamUrl.href, { method: "POST", headers, body: request.body, redirect: "manual" });
    if (upstream.status >= 300 && upstream.status < 400) {
      return Response.json({ error: "upstream_unavailable" }, { status: 502, headers: NO_STORE });
    }
    return upstream;
  } catch {
    return Response.json({ error: "upstream_unavailable" }, { status: 502, headers: NO_STORE });
  }
}

async function routeDefault(request: Request, env: Env, config: Config): Promise<Response> {
  const { pathname } = new URL(request.url);
  const method = request.method;
  if (pathname === JWKS_PATH) {
    if (method !== "GET") return new Response(null, { status: 405, headers: { Allow: "GET" } });
    return Response.json({ keys: [config.publicJwk] }, { headers: { "Cache-Control": "public, max-age=300" } });
  }
  if (pathname === "/authorize") {
    if (method === "GET") return showConsent(request, env.OAUTH_PROVIDER, config);
    if (method === "POST") return submitConsent(request, env.OAUTH_PROVIDER, config);
    return new Response(null, { status: 405, headers: { Allow: "GET, POST" } });
  }
  if (pathname === CALLBACK_PATH) {
    if (method !== "GET") return new Response(null, { status: 405, headers: { Allow: "GET" } });
    return finishSignIn(request, env.OAUTH_PROVIDER, config);
  }
  return new Response(null, { status: 404 });
}

/**
 * Whether this deployment sets the `global_fetch_strictly_public` compatibility flag (wrangler.jsonc). The provider
 * fetches Client ID Metadata Documents only with it and otherwise throws a plain Error at every URL client_id, so CIMD
 * stays off without it: such a client is then unknown (`invalid_client`) and the metadata says it is unsupported.
 */
function fetchesStrictlyPublic(): boolean {
  return typeof Cloudflare !== "undefined" && Cloudflare.compatibilityFlags?.global_fetch_strictly_public === true;
}

/**
 * DCR refuses (RFC 7591 `invalid_redirect_uri`) a redirect URI longer than MAX_REDIRECT_URI_CHARS as written or as
 * the consent page prints it (percent-encoding can triple a Unicode path), so the page never cuts a registered one;
 * and, with ALLOWED_REDIRECT_HOSTS, a client whose http(s) redirect URIs are not all allowed or that lists no allowed
 * one. A private-use URI beside them (Cursor lists `cursor://anysphere.cursor-mcp/oauth/callback`) is ignored: the
 * provider never sends it a code, and /authorize, consent and the callback refuse it on their own.
 */
function refuseDisallowedRedirects(config: Config) {
  return ({ clientMetadata }: { clientMetadata: Record<string, unknown> }) => {
    const uris: unknown[] = Array.isArray(clientMetadata.redirect_uris) ? clientMetadata.redirect_uris : [];
    if (uris.some((uri) => typeof uri === "string" && redirectTooLong(uri))) {
      return {
        code: "invalid_redirect_uri",
        description: `A redirect URI is longer than ${MAX_REDIRECT_URI_CHARS} characters as written or percent-encoded.`,
        status: 400,
      };
    }
    if (config.allowedRedirectHosts === null) return undefined;
    const web = uris.filter((uri) => typeof uri !== "string" || isWebRedirect(uri));
    if (web.length > 0 && web.every((uri) => redirectAllowed(config, uri))) return undefined;
    return { code: "invalid_redirect_uri", description: "A redirect URI's host is not allowed on this server.", status: 400 };
  };
}

function logOAuthError(error: {
  status: number;
  code: string;
  internal?: OAuthErrorInternal;
}): void {
  // Log only fixed OAuth error codes and internal category/reason slugs: never tokens, emails, user IDs or caller text.
  console.warn(JSON.stringify({
    event: "oauth_error",
    status: error.status,
    code: error.code,
    ...(error.internal?.category ? { category: error.internal.category } : {}),
    ...(error.internal?.reason ? { reason: error.internal.reason } : {}),
  }));
}

function createProvider(config: Config, onRefreshProps?: (props: GrantProps) => void): OAuthProvider<Env> {
  return new OAuthProvider<Env>({
    apiRoute: MCP_PATH,
    apiHandler: { fetch: (request, env, ctx) => proxyMcp(request, env, ctx as OAuthResourceContext<unknown>, config) },
    defaultHandler: { fetch: (request, env) => routeDefault(request, env, config) },
    authorizeEndpoint: "/authorize",
    tokenEndpoint: "/token",
    onError: logOAuthError,
    // Dynamic Client Registration, for clients without CIMD, unless DISABLE_DCR: then /register is not advertised and
    // answers 404, while CIMD clients and clients already registered keep signing in.
    ...(config.dcrEnabled ? { clientRegistrationEndpoint: "/register" } : {}),
    clientRegistrationCallback: refuseDisallowedRedirects(config),
    clientIdMetadataDocumentEnabled: fetchesStrictlyPublic(),
    // No last-good copy in OAUTH_KV: once the provider's per-location cache of a document lapses, an outage at its
    // host blocks that client's sign-ins and refreshes until the host is back.
    clientIdMetadataDocumentFallback: false,
    scopesSupported: [MCP_SCOPE],
    requiredScopes: [MCP_SCOPE],
    resourceMetadata: { resource: config.resource, authorization_servers: [config.issuer] },
    accessTokenTTL: ACCESS_TOKEN_TTL_SECONDS,
    refreshTokenTTL: config.refreshTokenTtlSeconds,
    tokenExchangeCallback: async ({ grantType, props, env, userId, grantId }) => {
      if (grantType === GrantType.REFRESH_TOKEN) {
        if (config.refreshTokenTtlSeconds === 0) {
          // A refresh token from before refresh was turned off: revoked, so turning refresh back on cannot revive it.
          return revokeAndRefuse(
            env.OAUTH_KV, userId, grantId, "Refresh tokens are disabled. Sign in again to use Refdesk.", "refresh_disabled",
          );
        }
        // A refresh that a refresh-enabled version had already accepted can write a revoked grant back to KV after the
        // revocation. Its marker outlives it, so this grant ends here instead.
        if (await grantWasRevoked(env.OAUTH_KV, userId, grantId)) {
          return revokeAndRefuse(
            env.OAUTH_KV, userId, grantId, "This session has ended. Sign in again to use Refdesk.", "grant_revoked",
          );
        }
      }
      if (isGrantProps(props, config.idp)) {
        const groups = resolveCurrentGroups(config, props);
        if (groups.length > 0) {
          const nextProps = { ...props, groups };
          if (grantType === GrantType.REFRESH_TOKEN) onRefreshProps?.(nextProps);
          return { newProps: nextProps };
        }
      }
      // The provider catches invalid_grant and revokes this grant before replying. Its revocation is best effort, which
      // is enough here: every later use of a grant that survives comes back through these group checks.
      throw new OAuthError("invalid_grant", {
        description: "Sign in again to use Refdesk.",
        internal: {
          category: grantType === GrantType.REFRESH_TOKEN ? "refresh-token-grant" : "authorization-code-grant",
          reason: "no_groups",
        },
      });
    },
  });
}

/**
 * Revoke a grant durably, then refuse it with invalid_grant. The provider's own revocation after invalid_grant logs and
 * swallows a KV failure while still answering the permanent error, and nothing would check a surviving grant once
 * refresh is turned back on. Here every step must succeed first, in this order:
 *
 * 1. A revoked_grant: marker, which refresh checks even if a stale write brings the grant back.
 * 2. The grant's access tokens.
 * 3. The grant itself, last: while it is still in KV, the provider passes a retry to this callback, which finishes the
 *    job. Without the grant the provider answers invalid_grant before calling back, leaving any surviving access token.
 *
 * A KV failure at any step answers a retryable 503 instead, so the client tries again.
 */
async function revokeGrantDurably(kv: KVNamespace, userId: string, grantId: string): Promise<void> {
  try {
    await kv.put(`revoked_grant:${userId}:${grantId}`, "revoked", { expirationTtl: REVOKED_GRANT_TTL_SECONDS });
    const prefix = `token:${userId}:${grantId}:`;
    let cursor: string | undefined;
    do {
      const page = await kv.list({ prefix, cursor });
      await Promise.all(page.keys.map((key) => kv.delete(key.name)));
      cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);
    await kv.delete(`grant:${userId}:${grantId}`);
  } catch {
    console.warn("Could not revoke a refused Refdesk OAuth grant; answering temporarily_unavailable.");
    throw sessionNotEnded();
  }
}

async function revokeAndRefuse(
  kv: KVNamespace,
  userId: string,
  grantId: string,
  description: string,
  reason: string,
): Promise<never> {
  await revokeGrantDurably(kv, userId, grantId);
  throw new OAuthError("invalid_grant", {
    description,
    internal: { category: "refresh-token-grant", reason },
  });
}

async function grantWasRevoked(kv: KVNamespace, userId: string, grantId: string): Promise<boolean> {
  try {
    return (await kv.get(`revoked_grant:${userId}:${grantId}`)) !== null;
  } catch {
    // Fail closed: refreshing a grant that may be revoked could bring it back.
    console.warn("Could not check a Refdesk OAuth grant for revocation; answering temporarily_unavailable.");
    throw sessionNotEnded();
  }
}

function sessionNotEnded(): OAuthError {
  return new OAuthError("temporarily_unavailable", {
    description: "Refdesk could not check or end this session. Try again shortly.",
    statusCode: 503,
    headers: { "Retry-After": "5" },
    internal: { category: "refresh-token-grant", reason: "kv_unavailable" },
  });
}

interface StoredGrantRecord {
  id?: string;
  clientId?: string;
  userId?: string;
  scope?: string[];
  encryptedProps?: string;
  expiresAt?: number;
  resource?: string | string[];
  refreshTokenId?: string;
  refreshTokenWrappedKey?: string;
  previousRefreshTokenId?: string;
  previousRefreshTokenWrappedKey?: string;
  [key: string]: unknown;
}

interface RotationShadow {
  refreshTokenId: string;
  refreshTokenWrappedKey: string;
  previousRefreshTokenId?: string;
  previousRefreshTokenWrappedKey?: string;
  encryptedProps: string;
  expiresAt?: number;
  resource?: string | string[];
  retiredTokenHashes: string[];
}

interface GraceTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token: string;
  scope: string;
  resource?: string;
}

interface GraceSecret {
  responseBody: GraceTokenResponse;
  grantProps: GrantProps;
}

interface StoredGrace {
  consumedTokenHash: string;
  requestBindingHash: string;
  encrypted: { iv: string; data: string };
  graceExpiresAtMs: number;
  accessTokenExpiresAtMs: number;
}

interface ParsedRefreshRequest {
  bodyText: string;
  params: URLSearchParams;
  userId: string;
  grantId: string;
  refreshToken: string;
}

async function sha256Bytes(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

async function sha256Hex(value: string): Promise<string> {
  const bytes = await sha256Bytes(value);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqualStrings(a: string, b: string): boolean {
  const bytesA = new TextEncoder().encode(a);
  const bytesB = new TextEncoder().encode(b);
  if (bytesA.byteLength !== bytesB.byteLength) return false;
  const subtle = crypto.subtle as SubtleCrypto & { timingSafeEqual?: (x: ArrayBufferView, y: ArrayBufferView) => boolean };
  if (typeof subtle.timingSafeEqual === "function") return subtle.timingSafeEqual(bytesA, bytesB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) diff |= bytesA[i]! ^ bytesB[i]!;
  return diff === 0;
}

async function deriveGraceKey(refreshToken: string, usages: ("encrypt" | "decrypt")[]): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", await sha256Bytes(refreshToken), "AES-GCM", false, usages);
}

async function encryptGracePayload(refreshToken: string, secret: GraceSecret): Promise<{ iv: string; data: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveGraceKey(refreshToken, ["encrypt"]);
  const plaintext = new TextEncoder().encode(JSON.stringify(secret));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext));
  return { iv: base64url.encode(iv), data: base64url.encode(ciphertext) };
}

async function decryptGracePayload(
  refreshToken: string,
  stored: { iv: string; data: string },
): Promise<GraceSecret | null> {
  try {
    const key = await deriveGraceKey(refreshToken, ["decrypt"]);
    const iv = base64url.decode(stored.iv);
    const data = base64url.decode(stored.data);
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, data);
    return JSON.parse(new TextDecoder().decode(plaintext)) as GraceSecret;
  } catch {
    return null;
  }
}

async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null && Number(contentLength) > maxBytes) return null;
  const clone = request.clone();
  const reader = clone.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

async function parseRefreshRequest(request: Request): Promise<ParsedRefreshRequest | null> {
  if (request.method !== "POST") return null;
  if (new URL(request.url).pathname !== "/token") return null;
  const mediaType = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (mediaType !== "application/x-www-form-urlencoded") return null;
  const bodyText = await readBoundedText(request, MAX_TOKEN_BODY_BYTES);
  if (bodyText === null) return null;
  const params = new URLSearchParams(bodyText);
  if (params.getAll("grant_type").length !== 1 || params.get("grant_type") !== GrantType.REFRESH_TOKEN) return null;
  if (params.getAll("refresh_token").length !== 1) return null;
  const refreshToken = params.get("refresh_token") ?? "";
  const parts = refreshToken.split(":");
  if (parts.length !== 3) return null;
  const [userId, grantId, secret] = parts;
  if (!userId || !grantId || !secret || userId.length > 512 || grantId.length > 128) return null;
  return { bodyText, params, userId, grantId, refreshToken };
}

/**
 * Bind an idempotent grace replay to the caller's exact credentials, scope and resource. Returns null for
 * `private_key_jwt` assertions (`client_assertion`), which must always be verified fresh by the provider.
 */
async function computeRequestBindingHash(request: Request, params: URLSearchParams): Promise<string | null> {
  if (params.has("client_assertion") || params.has("client_assertion_type")) return null;
  const material = JSON.stringify([
    request.headers.get("authorization") ?? "",
    params.get("client_id") ?? "",
    params.get("client_secret") ?? "",
    params.get("scope") ?? "",
    [...params.getAll("resource")].sort(),
  ]);
  return sha256Hex(material);
}

function oauthErrorResponse(error: OAuthError): Response {
  logOAuthError({ status: error.statusCode, code: error.code, internal: error.options.internal });
  return Response.json(
    { error: error.code, error_description: error.description },
    { status: error.statusCode, headers: { ...NO_STORE, ...error.options.headers } },
  );
}

function overlayGrantRecord(raw: StoredGrantRecord, shadow: RotationShadow): StoredGrantRecord {
  const merged: StoredGrantRecord = {
    ...raw,
    refreshTokenId: shadow.refreshTokenId,
    refreshTokenWrappedKey: shadow.refreshTokenWrappedKey,
    encryptedProps: shadow.encryptedProps,
  };
  if (shadow.previousRefreshTokenId !== undefined) {
    merged.previousRefreshTokenId = shadow.previousRefreshTokenId;
    merged.previousRefreshTokenWrappedKey = shadow.previousRefreshTokenWrappedKey;
  } else {
    delete merged.previousRefreshTokenId;
    delete merged.previousRefreshTokenWrappedKey;
  }
  if (shadow.expiresAt !== undefined) merged.expiresAt = shadow.expiresAt;
  if (shadow.resource !== undefined) merged.resource = shadow.resource;
  return merged;
}

function createGrantOverlayKv(
  base: KVNamespace,
  grantKey: string,
  grantRecord: StoredGrantRecord,
  callbacks: { onPut: (written: StoredGrantRecord) => void; onDelete: () => void },
): KVNamespace {
  return new Proxy(base, {
    get(target, prop, receiver) {
      if (prop === "get") {
        return async (key: string, options?: unknown) => {
          if (key === grantKey) {
            const type = typeof options === "string" ? options : (options as { type?: string } | undefined)?.type;
            return type === "json" ? structuredClone(grantRecord) : JSON.stringify(grantRecord);
          }
          return (target.get as (k: string, o?: unknown) => Promise<unknown>).call(target, key, options);
        };
      }
      if (prop === "put") {
        return async (key: string, value: string, options?: KVNamespacePutOptions) => {
          await target.put(key, value, options);
          if (key === grantKey) {
            try {
              callbacks.onPut(JSON.parse(value) as StoredGrantRecord);
            } catch {
              // Ignore non-JSON writes; only structured grant records update the shadow.
            }
          }
        };
      }
      if (prop === "delete") {
        return async (key: string) => {
          await target.delete(key);
          if (key === grantKey) callbacks.onDelete();
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function cloneTokenRequest(request: Request, bodyText: string): Request {
  return new Request(request.url, { method: request.method, headers: request.headers, body: bodyText });
}

/**
 * Per-grant Durable Object that serializes refresh token rotation, shields rotation from Cloudflare KV's eventual
 * consistency, returns the same rotated token pair to concurrent/retried refreshes within 30 seconds, lets a lost
 * refresh response retry cleanly until the new token is used, and revokes the grant if an old token is replayed after
 * its successor has been presented (stolen-token reuse detection).
 */
export class RefreshCoordinator extends DurableObject<Env> {
  private pending: Promise<void> = Promise.resolve();
  private runtime?: Promise<{ config: Config; provider: OAuthProvider<Env> }>;
  private capturedRefreshProps: GrantProps | undefined;

  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.pending.then(fn, fn);
    this.pending = next.then(() => undefined, () => undefined);
    return next;
  }

  private getRuntime(): Promise<{ config: Config; provider: OAuthProvider<Env> }> {
    if (!this.runtime) {
      this.runtime = loadConfig(this.env).then((config) => ({
        config,
        provider: createProvider(config, (props) => {
          this.capturedRefreshProps = props;
        }),
      }));
    }
    return this.runtime;
  }

  private async clearState(): Promise<void> {
    await this.ctx.storage.delete(["shadow", "grace"]);
  }

  private async scheduleCleanup(shadow: RotationShadow | undefined, grace: StoredGrace | undefined): Promise<void> {
    const candidates: number[] = [];
    if (grace) candidates.push(grace.graceExpiresAtMs);
    if (shadow?.expiresAt !== undefined) candidates.push((shadow.expiresAt + 60) * 1000);
    if (candidates.length > 0 && typeof this.ctx.storage.setAlarm === "function") {
      await this.ctx.storage.setAlarm(Math.min(...candidates));
    }
  }

  async alarm(): Promise<void> {
    await this.serialize(async () => {
      const nowMs = Date.now();
      let shadow = await this.ctx.storage.get<RotationShadow>("shadow");
      let grace = await this.ctx.storage.get<StoredGrace>("grace");
      if (grace && nowMs >= grace.graceExpiresAtMs) {
        await this.ctx.storage.delete("grace");
        grace = undefined;
      }
      if (shadow?.expiresAt !== undefined && nowMs >= shadow.expiresAt * 1000) {
        await this.clearState();
        shadow = undefined;
        grace = undefined;
      }
      await this.scheduleCleanup(shadow, grace);
    });
  }

  async fetch(request: Request): Promise<Response> {
    let config: Config;
    let provider: OAuthProvider<Env>;
    try {
      ({ config, provider } = await this.getRuntime());
    } catch (error) {
      if (!(error instanceof ConfigError)) throw error;
      console.error("Refdesk OAuth Worker is misconfigured:", error.message);
      return Response.json({ error: "server_misconfigured" }, { status: 500, headers: NO_STORE });
    }
    const parsed = await parseRefreshRequest(request);
    if (!parsed) return provider.fetch(request, this.env, this.ctx as unknown as ExecutionContext);

    return this.serialize(() => this.handleSerializedRefresh(request, parsed, config, provider));
  }

  private async handleSerializedRefresh(
    request: Request,
    parsed: ParsedRefreshRequest,
    config: Config,
    provider: OAuthProvider<Env>,
  ): Promise<Response> {
    const { bodyText, params, userId, grantId, refreshToken } = parsed;
    const grantKey = `grant:${userId}:${grantId}`;
    const tokenHash = await sha256Hex(refreshToken);
    const nowMs = Date.now();
    const bindingHash = await computeRequestBindingHash(request, params);
    const execCtx = this.ctx as unknown as ExecutionContext;

    let rawKvGrant: StoredGrantRecord | null;
    try {
      rawKvGrant = await this.env.OAUTH_KV.get<StoredGrantRecord>(grantKey, { type: "json" });
    } catch {
      console.warn("Could not read a Refdesk OAuth grant from KV; answering temporarily_unavailable.");
      return oauthErrorResponse(sessionNotEnded());
    }
    if (!rawKvGrant) {
      await this.clearState();
      return provider.fetch(cloneTokenRequest(request, bodyText), this.env, execCtx);
    }

    if (config.refreshTokenTtlSeconds === 0) {
      const response = await provider.fetch(cloneTokenRequest(request, bodyText), this.env, execCtx);
      if (response.status !== 503) await this.clearState();
      return response;
    }
    let revoked: boolean;
    try {
      revoked = await grantWasRevoked(this.env.OAUTH_KV, userId, grantId);
    } catch (error) {
      if (error instanceof OAuthError) return oauthErrorResponse(error);
      throw error;
    }
    if (revoked) {
      const response = await provider.fetch(cloneTokenRequest(request, bodyText), this.env, execCtx);
      if (response.status !== 503) await this.clearState();
      return response;
    }

    let shadow = await this.ctx.storage.get<RotationShadow>("shadow");
    let grace = await this.ctx.storage.get<StoredGrace>("grace");
    if (grace && nowMs >= grace.graceExpiresAtMs) {
      await this.ctx.storage.delete("grace");
      grace = undefined;
    }

    // Reconcile KV with DO shadow: if an older Worker version rotated the grant directly in KV ahead of this shadow,
    // adopt KV; otherwise overlay the strongly-consistent shadow over possibly stale KV edge reads.
    let effectiveGrant: StoredGrantRecord = rawKvGrant;
    if (shadow) {
      if (rawKvGrant.refreshTokenId !== shadow.refreshTokenId && rawKvGrant.previousRefreshTokenId === shadow.refreshTokenId) {
        await this.clearState();
        shadow = undefined;
        grace = undefined;
        effectiveGrant = rawKvGrant;
      } else {
        effectiveGrant = overlayGrantRecord(rawKvGrant, shadow);
      }
    }

    // 1. Short-window idempotent replay for concurrent/retried refreshes with the exact token that was just rotated.
    if (grace && nowMs < grace.graceExpiresAtMs && constantTimeEqualStrings(tokenHash, grace.consumedTokenHash)) {
      if (bindingHash !== null && constantTimeEqualStrings(bindingHash, grace.requestBindingHash)) {
        const secret = await decryptGracePayload(refreshToken, grace.encrypted);
        if (secret) {
          if (!isGrantProps(secret.grantProps, config.idp) || resolveCurrentGroups(config, secret.grantProps).length === 0) {
            try {
              await revokeAndRefuse(this.env.OAUTH_KV, userId, grantId, "Sign in again to use Refdesk.", "no_groups");
            } catch (error) {
              if (error instanceof OAuthError) {
                if (error.statusCode !== 503) await this.clearState();
                return oauthErrorResponse(error);
              }
              throw error;
            }
          }
          const remainingSec = Math.floor((grace.accessTokenExpiresAtMs - nowMs) / 1000);
          if (remainingSec >= 1) {
            return Response.json(
              { ...secret.responseBody, expires_in: remainingSec },
              { status: 200, headers: NO_STORE },
            );
          }
        }
      }
      // Same consumed token within the grace window, but with mismatched client credentials/scope/resource (or a
      // private_key_jwt assertion): do NOT let the provider rotate via previousRefreshTokenId and clobber the current token.
      const withoutPrev = { ...effectiveGrant };
      delete withoutPrev.previousRefreshTokenId;
      delete withoutPrev.previousRefreshTokenWrappedKey;
      const overlayKv = createGrantOverlayKv(this.env.OAUTH_KV, grantKey, withoutPrev, {
        onPut: () => undefined,
        onDelete: () => undefined,
      });
      return provider.fetch(cloneTokenRequest(request, bodyText), { ...this.env, OAUTH_KV: overlayKv }, execCtx);
    }

    // 2. Stolen-token reuse detection: presenting a refresh token that was retired once the client proved receipt of
    // its successor revokes the whole grant durably. A token whose successor has never been presented stays unretired
    // (so a lost refresh response retried after the 30s grace window still rotates cleanly), and unknown/forged tokens
    // do not revoke the grant (preventing unauthenticated DoS revocation).
    const isCurrent = typeof effectiveGrant.refreshTokenId === "string" &&
      constantTimeEqualStrings(tokenHash, effectiveGrant.refreshTokenId);
    const isUnretiredPrevious = typeof effectiveGrant.previousRefreshTokenId === "string" &&
      constantTimeEqualStrings(tokenHash, effectiveGrant.previousRefreshTokenId);
    if (!isCurrent) {
      const isRetiredRealToken =
        shadow?.retiredTokenHashes.some((retired) => constantTimeEqualStrings(tokenHash, retired)) ?? false;
      if (isRetiredRealToken) {
        try {
          await revokeAndRefuse(
            this.env.OAUTH_KV,
            userId,
            grantId,
            "This session has ended. Sign in again to use Refdesk.",
            "refresh_token_reuse_detected",
          );
        } catch (error) {
          if (error instanceof OAuthError) {
            if (error.statusCode !== 503) await this.clearState();
            return oauthErrorResponse(error);
          }
          throw error;
        }
      }
      if (!isUnretiredPrevious) {
        // Forged/unknown token: pass through with authoritative grant so the provider logs refresh_token_mismatch.
        const overlayKv = createGrantOverlayKv(this.env.OAUTH_KV, grantKey, effectiveGrant, {
          onPut: () => undefined,
          onDelete: () => undefined,
        });
        return provider.fetch(cloneTokenRequest(request, bodyText), { ...this.env, OAUTH_KV: overlayKv }, execCtx);
      }
    }

    // 3. Normal rotation of the current refresh token: clear any old grace entry (client has proven receipt of current).
    if (grace) {
      await this.ctx.storage.delete("grace");
      grace = undefined;
    }
    let writtenGrant: StoredGrantRecord | undefined;
    let grantDeleted = false;
    this.capturedRefreshProps = undefined;
    const overlayKv = createGrantOverlayKv(this.env.OAUTH_KV, grantKey, effectiveGrant, {
      onPut: (written) => {
        writtenGrant = written;
      },
      onDelete: () => {
        grantDeleted = true;
      },
    });
    let response: Response;
    let capturedProps: GrantProps | undefined;
    try {
      response = await provider.fetch(cloneTokenRequest(request, bodyText), { ...this.env, OAUTH_KV: overlayKv }, execCtx);
      capturedProps = this.capturedRefreshProps;
    } finally {
      this.capturedRefreshProps = undefined;
    }

    if (grantDeleted) {
      await this.clearState();
      return response;
    }

    if (response.status === 200 && writtenGrant?.refreshTokenId && writtenGrant.refreshTokenWrappedKey && writtenGrant.encryptedProps) {
      const priorRetired = shadow?.retiredTokenHashes ?? [];
      // Retire the previous token only once the client proves receipt of the current token (`isCurrent`), so a lost
      // refresh response retried after the 30-second grace window still rotates cleanly instead of signing the user out.
      const newlyRetired = isCurrent && typeof effectiveGrant.previousRefreshTokenId === "string"
        ? [effectiveGrant.previousRefreshTokenId]
        : [];
      const retiredTokenHashes = [
        ...newlyRetired,
        ...priorRetired.filter((h) => !newlyRetired.includes(h)),
      ].slice(0, MAX_RETIRED_TOKEN_HASHES);
      const nextShadow: RotationShadow = {
        refreshTokenId: writtenGrant.refreshTokenId,
        refreshTokenWrappedKey: writtenGrant.refreshTokenWrappedKey,
        previousRefreshTokenId: writtenGrant.previousRefreshTokenId,
        previousRefreshTokenWrappedKey: writtenGrant.previousRefreshTokenWrappedKey,
        encryptedProps: writtenGrant.encryptedProps,
        expiresAt: writtenGrant.expiresAt,
        resource: writtenGrant.resource,
        retiredTokenHashes,
      };
      await this.ctx.storage.put("shadow", nextShadow);

      let nextGrace: StoredGrace | undefined;
      if (bindingHash !== null && capturedProps) {
        try {
          const responseBody = (await response.clone().json()) as GraceTokenResponse;
          if (typeof responseBody.access_token === "string" && typeof responseBody.refresh_token === "string" && typeof responseBody.expires_in === "number") {
            const encrypted = await encryptGracePayload(refreshToken, { responseBody, grantProps: capturedProps });
            nextGrace = {
              consumedTokenHash: tokenHash,
              requestBindingHash: bindingHash,
              encrypted,
              graceExpiresAtMs: nowMs + IDEMPOTENT_REFRESH_WINDOW_SECONDS * 1000,
              accessTokenExpiresAtMs: nowMs + responseBody.expires_in * 1000,
            };
            await this.ctx.storage.put("grace", nextGrace);
          }
        } catch {
          // Best-effort grace cache: rotation itself already succeeded.
        }
      }
      await this.scheduleCleanup(nextShadow, nextGrace);
    }

    return response;
  }
}

// Settings are fixed for an isolate's lifetime, so parse and import them once per env.
const deployments = new WeakMap<Env, Promise<{ config: Config; provider: OAuthProvider<Env> }>>();
const warnedMissingCoordinator = new WeakSet<Env>();

export default {
  async fetch(request, env, ctx) {
    let deployment = deployments.get(env);
    if (!deployment) {
      deployment = loadConfig(env).then((config) => ({ config, provider: createProvider(config) }));
      deployments.set(env, deployment);
    }
    let config: Config;
    let provider: OAuthProvider<Env>;
    try {
      ({ config, provider } = await deployment);
    } catch (error) {
      if (!(error instanceof ConfigError)) throw error;
      // Fail closed on every route until the deployment is fixed.
      console.error("Refdesk OAuth Worker is misconfigured:", error.message);
      return Response.json({ error: "server_misconfigured" }, { status: 500, headers: NO_STORE });
    }

    const parsedRefresh = await parseRefreshRequest(request);
    if (parsedRefresh) {
      if (env.REFRESH_COORDINATOR) {
        let grantExists = false;
        try {
          grantExists = (await env.OAUTH_KV.get(`grant:${parsedRefresh.userId}:${parsedRefresh.grantId}`)) !== null;
        } catch {
          // Let the provider or coordinator surface the KV failure cleanly.
          grantExists = true;
        }
        if (grantExists) {
          const id = env.REFRESH_COORDINATOR.idFromName(`grant:${parsedRefresh.userId}:${parsedRefresh.grantId}`);
          return env.REFRESH_COORDINATOR.get(id).fetch(cloneTokenRequest(request, parsedRefresh.bodyText));
        }
        return provider.fetch(cloneTokenRequest(request, parsedRefresh.bodyText), env, ctx);
      }
      if (config.refreshTokenTtlSeconds > 0 && !warnedMissingCoordinator.has(env)) {
        warnedMissingCoordinator.add(env);
        console.warn("REFRESH_COORDINATOR Durable Object binding is not configured; concurrent refresh tokens may race.");
      }
    }

    return provider.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
