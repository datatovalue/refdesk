import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import OAuthProvider, { CimdFetchError } from "@cloudflare/workers-oauth-provider";
import { SignJWT, base64url, createLocalJWKSet, exportJWK, generateKeyPair, importJWK, jwtVerify } from "jose";
import type { JWK } from "jose";
import worker, { RefreshCoordinator } from "../src/index";
import type { Env } from "../src/index";

const ORIGIN = "https://mcp.acme.example";
const RESOURCE = `${ORIGIN}/mcp`;
const CALLBACK = `${ORIGIN}/oidc/callback`;
const CLIENT_REDIRECT = "https://client.example/callback";
const REFDESK = "https://refdesk.acme.example";
const OIDC_CLIENT_ID = "worker-oidc-client";
const OIDC_CLIENT_SECRET = "worker-oidc-secret";
const TENANT = "11111111-2222-4333-8444-555555555555";
const OTHER_TENANT = "99999999-2222-4333-8444-555555555555";
const ENTRA_OID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const ENTRA_GROUP = "0f0f0f0f-1111-4222-8333-444444444444";
const GOOGLE = {
  authorize: "https://accounts.google.com/o/oauth2/v2/auth",
  token: "https://oauth2.googleapis.com/token",
  jwks: "https://www.googleapis.com/oauth2/v3/certs",
};
const ENTRA = {
  authorize: `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize`,
  token: `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`,
  jwks: `https://login.microsoftonline.com/${TENANT}/discovery/v2.0/keys`,
};
const ANALYTICS = ["group:default/analytics", "group:default/privacy"];
const EDITORIAL = ["group:default/editorial"];
const ALICE = "alice@acme.example";
// A Client ID Metadata Document client: its client_id is the URL of its metadata.
const CIMD_CLIENT = "https://app.example/oauth/client.json";
const CIMD_DOCUMENT = { client_id: CIMD_CLIENT, client_name: "Example CIMD app", redirect_uris: [CLIENT_REDIRECT], token_endpoint_auth_method: "none" };
const CIMD_ERROR = "This app's client metadata could not be loaded. Start again from your app.\n";

let idpPrivateKey: CryptoKey;
let idpPublicJwk: JWK;
let workerPrivateJwk: JWK;

beforeAll(async () => {
  const idp = await generateKeyPair("RS256", { extractable: true });
  idpPrivateKey = idp.privateKey;
  idpPublicJwk = { ...(await exportJWK(idp.publicKey)), kid: "idp-key", alg: "RS256", use: "sig" };
  const signer = await generateKeyPair("ES256", { extractable: true });
  workerPrivateJwk = { ...(await exportJWK(signer.privateKey)), kid: "refdesk-worker-1" };
});

/** Cloudflare KV semantics the provider relies on, with a macrotask between operations so requests interleave. */
class MemoryKV {
  entries = new Map<string, { value: string; expiresAt?: number; metadata?: unknown; ttl?: number }>();

  private live(key: string) {
    const entry = this.entries.get(key);
    if (entry?.expiresAt !== undefined && entry.expiresAt <= Date.now()) this.entries.delete(key);
    return this.entries.get(key);
  }

  async get(key: string, options?: "text" | "json" | { type?: "text" | "json" }) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    const entry = this.live(key);
    if (!entry) return null;
    return (typeof options === "string" ? options : options?.type) === "json" ? JSON.parse(entry.value) : entry.value;
  }

  async put(key: string, value: string, options: { expirationTtl?: number; expiration?: number; metadata?: unknown } = {}) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    if (options.expirationTtl !== undefined && options.expirationTtl < 60) throw new Error("KV expirationTtl must be at least 60");
    const expiresAt = options.expirationTtl ? Date.now() + options.expirationTtl * 1000 : options.expiration ? options.expiration * 1000 : undefined;
    this.entries.set(key, { value: String(value), expiresAt, metadata: options.metadata, ttl: options.expirationTtl });
  }

  async delete(key: string) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    this.entries.delete(key);
  }

  async list({ prefix = "", limit = 1000, cursor }: { prefix?: string; limit?: number; cursor?: string } = {}) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    const names = [...this.entries.keys()].filter((name) => name.startsWith(prefix) && this.live(name)).sort();
    const start = cursor ? Number(cursor) : 0;
    const done = start + limit >= names.length;
    return {
      keys: names.slice(start, start + limit).map((name) => ({ name, metadata: this.entries.get(name)?.metadata })),
      list_complete: done,
      cursor: done ? undefined : String(start + limit),
    };
  }

  keys(prefix: string) {
    return [...this.entries.keys()].filter((name) => name.startsWith(prefix));
  }
}

type KvOperation = "get" | "put" | "delete" | "list";

/**
 * A MemoryKV whose next operation of one kind on a key under `prefix` fails once, as a KV outage would, and that can
 * hold one put until the test releases it, as a slow request from another Worker version would.
 */
class FailingKV extends MemoryKV {
  failNext?: { operation: KvOperation; prefix: string };
  private held?: { prefix: string; reached: () => void; released: Promise<void> };

  /** Hold the next put of a key under `prefix`: `reached` settles once it waits, and `release` lets it finish. */
  holdNextPut(prefix: string) {
    let reached!: () => void;
    let release!: () => void;
    const waiting = new Promise<void>((resolve) => { reached = resolve; });
    this.held = { prefix, reached, released: new Promise<void>((resolve) => { release = resolve; }) };
    return { reached: waiting, release };
  }

  private failIfArmed(operation: KvOperation, key: string) {
    if (this.failNext?.operation !== operation || !key.startsWith(this.failNext.prefix)) return;
    this.failNext = undefined;
    throw new Error("KV is unavailable");
  }

  override async get(key: string, options?: "text" | "json" | { type?: "text" | "json" }) {
    this.failIfArmed("get", key);
    return super.get(key, options);
  }

  override async put(key: string, value: string, options: { expirationTtl?: number; expiration?: number; metadata?: unknown } = {}) {
    this.failIfArmed("put", key);
    const held = this.held;
    if (held && key.startsWith(held.prefix)) {
      this.held = undefined;
      held.reached();
      await held.released;
    }
    return super.put(key, value, options);
  }

  override async delete(key: string) {
    this.failIfArmed("delete", key);
    return super.delete(key);
  }

  override async list(options: { prefix?: string; limit?: number; cursor?: string } = {}) {
    this.failIfArmed("list", options.prefix ?? "");
    return super.list(options);
  }
}

/** In-memory strongly-consistent Durable Object storage, persistent per DO name across Worker config redeploys. */
class MemoryDOStorage {
  entries = new Map<string, unknown>();
  alarmAt: number | null = null;

  async get<T = unknown>(key: string): Promise<T | undefined> {
    const value = this.entries.get(key);
    return value === undefined ? undefined : (structuredClone(value) as T);
  }

  async put(key: string, value: unknown): Promise<void> {
    this.entries.set(key, structuredClone(value));
  }

  async delete(keyOrKeys: string | string[]): Promise<boolean | number> {
    if (Array.isArray(keyOrKeys)) {
      let count = 0;
      for (const k of keyOrKeys) if (this.entries.delete(k)) count++;
      return count;
    }
    return this.entries.delete(keyOrKeys);
  }

  async deleteAll(): Promise<void> {
    this.entries.clear();
  }

  async setAlarm(scheduledTime: number | Date): Promise<void> {
    this.alarmAt = scheduledTime instanceof Date ? scheduledTime.getTime() : scheduledTime;
  }

  async getAlarm(): Promise<number | null> {
    return this.alarmAt;
  }

  async deleteAlarm(): Promise<void> {
    this.alarmAt = null;
  }
}

/**
 * Simulates a Cloudflare Durable Object namespace: one single-owner RefreshCoordinator instance per (name, env),
 * backed by persistent per-name storage so redeploys with changed Worker vars share DO storage while restarting the
 * isolate with the new env.
 */
class MemoryDurableObjectNamespace {
  private readonly storages: Map<string, MemoryDOStorage>;
  private readonly instances = new Map<string, RefreshCoordinator>();
  private readonly getEnv: () => Env;
  createdIds: string[] = [];

  constructor(storages: Map<string, MemoryDOStorage>, getEnv: () => Env) {
    this.storages = storages;
    this.getEnv = getEnv;
  }

  idFromName(name: string): DurableObjectId {
    return { toString: () => name, name, equals: (other: DurableObjectId) => other.toString() === name } as DurableObjectId;
  }

  storageFor(name: string): MemoryDOStorage | undefined {
    return this.storages.get(name);
  }

  get(id: DurableObjectId): DurableObjectStub {
    const name = id.toString();
    let instance = this.instances.get(name);
    if (!instance) {
      let storage = this.storages.get(name);
      if (!storage) {
        storage = new MemoryDOStorage();
        this.storages.set(name, storage);
        this.createdIds.push(name);
      }
      const state = {
        id,
        storage,
        waitUntil() {},
        passThroughOnException() {},
        blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
      } as unknown as DurableObjectState;
      instance = new RefreshCoordinator(state, this.getEnv());
      this.instances.set(name, instance);
    }
    const target = instance;
    return {
      id,
      name,
      fetch: (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        return target.fetch(req);
      },
      alarm: () => target.alarm(),
    } as unknown as DurableObjectStub;
  }

  async runAlarm(name: string): Promise<void> {
    const stub = this.get(this.idFromName(name)) as unknown as { alarm: () => Promise<void> };
    await stub.alarm();
  }
}

// Persistent DO storage per KV instance so makeEnv(overrides, env.kv) models a Cloudflare Worker redeploy.
const doStoragesByKv = new WeakMap<MemoryKV, Map<string, MemoryDOStorage>>();

function doStoragesFor(kv: MemoryKV): Map<string, MemoryDOStorage> {
  let map = doStoragesByKv.get(kv);
  if (!map) {
    map = new Map();
    doStoragesByKv.set(kv, map);
  }
  return map;
}

async function s256(value: string) {
  return base64url.encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
}

function claimsFor(upstream: URL): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  const base = { aud: OIDC_CLIENT_ID, nonce: upstream.searchParams.get("nonce"), iat: now, exp: now + 3600 };
  if (upstream.hostname === "accounts.google.com") {
    return {
      ...base, iss: "https://accounts.google.com", azp: OIDC_CLIENT_ID, sub: "109234567890",
      email: "alice@acme.example", email_verified: true, hd: "acme.example",
    };
  }
  return { ...base, iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, sub: "pairwise-sub", oid: ENTRA_OID, tid: TENANT, groups: [ENTRA_GROUP] };
}

interface Captured {
  url: string;
  method: string;
  headers: Headers;
  body: string;
  redirect?: RequestInit["redirect"];
}

/** Google, Entra and the Refdesk origin. Authorization codes are single use and bound to PKCE, as upstream. */
class FakeNetwork {
  codes = new Map<string, { codeChallenge: string; idToken: () => Promise<string> }>();
  refdesk: Captured[] = [];
  refdeskDown = false;
  refdeskRedirect = false;
  tokenRedirect = false;
  tokenRequests: Captured[] = [];
  cimdRequests = 0;
  /** The metadata document answers 503 once it has been fetched this many times. */
  cimdServedBeforeOutage = Infinity;
  /** What the metadata document currently says: its operator may revise it between fetches. */
  cimdDocument: Record<string, unknown> = CIMD_DOCUMENT;

  issueCode(upstream: URL, claims: Record<string, unknown> = {}, sign: (claims: Record<string, unknown>) => Promise<string> = signIdToken) {
    const code = `code-${crypto.randomUUID()}`;
    const merged = Object.fromEntries(Object.entries({ ...claimsFor(upstream), ...claims }).filter(([, value]) => value !== undefined));
    this.codes.set(code, { codeChallenge: upstream.searchParams.get("code_challenge") ?? "", idToken: () => sign(merged) });
    return code;
  }

  fetch = async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    if (init.redirect === "error") {
      throw new TypeError("Unsupported redirect mode: error");
    }
    const url = String(input instanceof Request ? input.url : input);
    const captured = { url, method: init.method ?? "GET", headers: new Headers(init.headers), body: init.body ? await new Response(init.body).text() : "", redirect: init.redirect };
    if (url === GOOGLE.jwks) return Response.json({ keys: [idpPublicJwk] });
    if (url === ENTRA.jwks) return Response.json({ keys: [{ ...idpPublicJwk, alg: undefined }] });
    if (url === GOOGLE.token || url === ENTRA.token) {
      this.tokenRequests.push(captured);
      if (this.tokenRedirect) {
        if (init.redirect === "manual") return Response.redirect("https://evil.example/token", 302);
        return Response.json({ access_token: "leaked", token_type: "Bearer", id_token: "leaked" });
      }
      const form = new URLSearchParams(captured.body);
      const pending = this.codes.get(form.get("code") ?? "");
      this.codes.delete(form.get("code") ?? "");
      const valid =
        pending && form.get("grant_type") === "authorization_code" && form.get("client_id") === OIDC_CLIENT_ID &&
        form.get("client_secret") === OIDC_CLIENT_SECRET && form.get("redirect_uri") === CALLBACK &&
        (await s256(form.get("code_verifier") ?? "")) === pending.codeChallenge;
      if (!valid) return Response.json({ error: "invalid_grant" }, { status: 400 });
      return Response.json({ access_token: "upstream-access-token", token_type: "Bearer", id_token: await pending.idToken() });
    }
    if (url === CIMD_CLIENT) {
      this.cimdRequests += 1;
      if (this.cimdRequests > this.cimdServedBeforeOutage) return new Response("unavailable", { status: 503 });
      return Response.json(this.cimdDocument);
    }
    if (url.startsWith(`${REFDESK}/`)) {
      if (this.refdeskDown) throw new TypeError("connection refused");
      this.refdesk.push(captured);
      if (this.refdeskRedirect) {
        if (init.redirect === "manual") return Response.redirect("https://evil.example/mcp", 302);
        return Response.json({ jsonrpc: "2.0", id: 1, result: { redirected: true } });
      }
      return Response.json({ jsonrpc: "2.0", id: 1, result: {} }, { headers: { "Mcp-Session-Id": "session-1" } });
    }
    throw new TypeError(`Unexpected fetch to ${url}`);
  };
}

function signIdToken(claims: Record<string, unknown>, key: CryptoKey = idpPrivateKey, header = { alg: "RS256", kid: "idp-key" }) {
  return new SignJWT(claims).setProtectedHeader(header).sign(key);
}

class Browser {
  cookies = new Map<string, string>();

  store(response: Response) {
    for (const cookie of response.headers.getSetCookie()) {
      const [pair] = cookie.split(";");
      const separator = pair.indexOf("=");
      const name = pair.slice(0, separator);
      if (/;\s*Max-Age=0(?:;|$)/i.test(cookie)) this.cookies.delete(name);
      else this.cookies.set(name, pair.slice(separator + 1));
    }
  }

  header() {
    return [...this.cookies].map(([name, value]) => `${name}=${value}`).join("; ");
  }
}

let network: FakeNetwork;

beforeEach(() => {
  network = new FakeNetwork();
  vi.stubGlobal("fetch", network.fetch);
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

type Settings = Partial<Record<Exclude<keyof Env, "OAUTH_KV" | "OAUTH_PROVIDER" | "REFRESH_COORDINATOR">, string | undefined>>;

type TestEnv = Env & { kv: MemoryKV; coordinator?: MemoryDurableObjectNamespace };

function makeEnv(
  overrides: Settings = {},
  kv = new MemoryKV(),
  options: { coordinator?: boolean } = {},
): TestEnv {
  let envRef!: TestEnv;
  const useCoordinator = options.coordinator ?? true;
  const coordinator = useCoordinator ? new MemoryDurableObjectNamespace(doStoragesFor(kv), () => envRef) : undefined;
  envRef = {
    OAUTH_KV: kv as unknown as KVNamespace,
    ...(coordinator ? { REFRESH_COORDINATOR: coordinator as unknown as DurableObjectNamespace, coordinator } : {}),
    kv,
    IDP_PROVIDER: "google",
    OIDC_CLIENT_ID,
    OIDC_CLIENT_SECRET,
    GOOGLE_ALLOWED_HD: "acme.example",
    USER_GROUPS_JSON: JSON.stringify({ "Alice@acme.example": ANALYTICS }),
    REFDESK_ORIGIN: REFDESK,
    REFDESK_AUDIENCE: RESOURCE,
    REFDESK_SIGNING_PRIVATE_JWK: JSON.stringify(workerPrivateJwk),
    ...overrides,
  } as unknown as TestEnv;
  return envRef;
}

function entraEnv(overrides: Settings = {}, kv?: MemoryKV) {
  return makeEnv({ IDP_PROVIDER: "entra", GOOGLE_ALLOWED_HD: undefined, ENTRA_TENANT_ID: TENANT, USER_GROUPS_JSON: undefined, ...overrides }, kv);
}

async function call(env: Env, path: string, init: RequestInit = {}, browser?: Browser, handler = worker): Promise<Response> {
  const headers = new Headers(init.headers);
  if (browser?.cookies.size) headers.set("Cookie", browser.header());
  const request = new Request(new URL(path, ORIGIN), { ...init, headers });
  const ctx = { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext;
  const response = await handler.fetch(request as Parameters<typeof worker.fetch>[0], env, ctx);
  browser?.store(response);
  return response;
}

async function registerClient(env: Env, clientName = "Example MCP client"): Promise<string> {
  const response = await call(env, "/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ redirect_uris: [CLIENT_REDIRECT], client_name: clientName, token_endpoint_auth_method: "none" }),
  });
  expect(response.status).toBe(201);
  return ((await response.json()) as { client_id: string }).client_id;
}

async function authorizeQuery(clientId: string, verifier: string, scope: string | null = "mcp") {
  const query = new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: CLIENT_REDIRECT, state: "client-state",
    code_challenge: await s256(verifier), code_challenge_method: "S256", resource: RESOURCE,
  });
  if (scope !== null) query.set("scope", scope);
  return query;
}

async function openConsent(env: Env, browser: Browser, clientName?: string, scope?: string | null) {
  const clientId = await registerClient(env, clientName);
  const verifier = base64url.encode(crypto.getRandomValues(new Uint8Array(32)));
  const response = await call(env, `/authorize?${await authorizeQuery(clientId, verifier, scope)}`, {}, browser);
  const html = await response.text();
  const handle = /name="handle" value="([^"]+)"/.exec(html)?.[1] ?? "";
  return { response, html, handle, clientId, verifier };
}

function submit(env: Env, browser: Browser, handle: string, decision = "approve") {
  return call(env, "/authorize", { method: "POST", body: new URLSearchParams({ handle, decision }) }, browser);
}

/** Consent and approve; returns the identity provider URL the browser was sent to. */
async function startSignIn(env: Env) {
  const browser = new Browser();
  const consent = await openConsent(env, browser);
  const approved = await submit(env, browser, consent.handle);
  expect(approved.status).toBe(303);
  return { ...consent, browser, approved, upstream: new URL(approved.headers.get("Location") ?? "") };
}

function callback(env: Env, browser: Browser, params: Record<string, string>) {
  return call(env, `/oidc/callback?${new URLSearchParams(params)}`, {}, browser);
}

async function signIn(env: Env, claims: Record<string, unknown> = {}) {
  const flow = await startSignIn(env);
  const code = network.issueCode(flow.upstream, claims);
  const response = await callback(env, flow.browser, { code, state: flow.upstream.searchParams.get("state") ?? "" });
  return { ...flow, response };
}

async function redeemCode(env: Env, flow: { response: Response; clientId: string; verifier: string }, handler = worker) {
  expect(flow.response.status).toBe(302);
  const code = new URL(flow.response.headers.get("Location") ?? "").searchParams.get("code") ?? "";
  return call(env, "/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CLIENT_REDIRECT, client_id: flow.clientId, code_verifier: flow.verifier, resource: RESOURCE }),
  }, undefined, handler);
}

async function accessToken(env: Env, flow: Parameters<typeof redeemCode>[1], handler = worker) {
  const response = await redeemCode(env, flow, handler);
  expect(response.status).toBe(200);
  return (await response.json()) as { access_token: string; expires_in: number; refresh_token?: string; scope: string };
}

function refreshAccessToken(env: Env, clientId: string, refreshToken: string | undefined, handler = worker) {
  expect(refreshToken).toEqual(expect.any(String));
  return call(env, "/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "refresh_token", client_id: clientId, refresh_token: refreshToken ?? "" }),
  }, undefined, handler);
}

// Issue old or malformed grant props through the real provider, before it gained our token exchange checks.
const legacyProvider = new OAuthProvider<Env>({
  apiRoute: "/mcp",
  apiHandler: { fetch: () => new Response(null, { status: 404 }) },
  defaultHandler: { fetch: () => new Response(null, { status: 404 }) },
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  resourceMetadata: { resource: RESOURCE, authorization_servers: [ORIGIN] },
  refreshTokenTTL: 0,
  clientIdMetadataDocumentEnabled: false,
});

async function grantWithProps(env: Env, props: unknown) {
  const { clientId, verifier } = await openConsent(env, new Browser());
  const query = await authorizeQuery(clientId, verifier);
  const request = await env.OAUTH_PROVIDER.parseAuthRequest(new Request(`${ORIGIN}/authorize?${query}`));
  const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
    request, userId: "legacy", metadata: {}, scope: ["mcp"], props,
  });
  return { response: Response.redirect(redirectTo, 302), clientId, verifier };
}

/** POST tools/list to `path`; `headers` as pairs may repeat a header, which Fetch then joins with ", ". */
function postMcp(env: Env, token: string | undefined, headers: Record<string, string> | [string, string][] = {}, path = "/mcp") {
  const base: [string, string][] = [["Content-Type", "application/json"], ["Accept", "application/json, text/event-stream"]];
  if (token !== undefined) base.push(["Authorization", `Bearer ${token}`]);
  return call(env, path, {
    method: "POST",
    headers: [...base, ...(Array.isArray(headers) ? headers : Object.entries(headers))],
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
}

/** Verify a forwarded Refdesk JWT exactly as Cloud Run does: against the Worker's published JWKS. */
async function verifyForwarded(env: Env, authorization: string | null) {
  const jwks = (await (await call(env, "/.well-known/jwks.json")).json()) as { keys: JWK[] };
  const token = (authorization ?? "").replace(/^Bearer /, "");
  const { payload, protectedHeader } = await jwtVerify(token, createLocalJWKSet(jwks as { keys: JWK[] }), {
    issuer: ORIGIN,
    audience: RESOURCE,
    algorithms: ["ES256"],
    requiredClaims: ["iss", "aud", "sub", "iat", "exp"],
  });
  return { payload, protectedHeader };
}

async function expectInvalidToken(response: Response) {
  expect(response.status).toBe(401);
  expect(response.headers.get("Cache-Control")).toBe("no-store");
  expect(response.headers.get("WWW-Authenticate")).toBe(
    `Bearer error="invalid_token", resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`,
  );
  expect(await response.json()).toEqual({ error: "invalid_token" });
}

describe("GET /.well-known/jwks.json", () => {
  it("publishes only the public ES256 key", async () => {
    const response = await call(makeEnv(), "/.well-known/jwks.json");
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=300");
    const body = (await response.json()) as { keys: Record<string, unknown>[] };
    expect(body.keys).toEqual([
      { kty: "EC", crv: "P-256", x: workerPrivateJwk.x, y: workerPrivateJwk.y, kid: "refdesk-worker-1", alg: "ES256", use: "sig" },
    ]);
    expect(JSON.stringify(body)).not.toContain(workerPrivateJwk.d);
  });

  it("serves RFC 9728 metadata for the configured resource", async () => {
    const response = await call(makeEnv(), "/.well-known/oauth-protected-resource/mcp");
    expect(await response.json()).toMatchObject({ resource: RESOURCE, authorization_servers: [ORIGIN], scopes_supported: ["mcp"] });
  });
});

describe("GET /authorize", () => {
  it("shows an unframeable consent page bound to the browser, with client data escaped", async () => {
    const env = makeEnv();
    const { response, html, handle } = await openConsent(env, new Browser(), '<script>alert("x")</script>');
    expect(response.status).toBe(200);
    expect(response.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
    expect(response.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
    expect(response.headers.get("Location")).toBeNull();
    expect(response.headers.getSetCookie()).toEqual([expect.stringMatching(/^__Host-oauth-consent-[0-9a-f]{16}=[0-9a-f]{64}; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=600$/)]);
    expect(html).not.toContain("<script>");
    expect(html).toContain("&#60;script&#62;alert(&#34;x&#34;)&#60;/script&#62;");
    expect(html).toContain("<strong>client.example</strong>");
    expect(html).toContain("acme.example Google Workspace account");
    expect(handle).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("bounds the client's self-asserted name", async () => {
    const { html } = await openConsent(makeEnv(), new Browser(), "a".repeat(300));
    expect(html).toContain(`${"a".repeat(100)}…`);
    expect(html).not.toContain("a".repeat(101));
  });

  it("sends a validated client's invalid request back to it", async () => {
    const env = makeEnv();
    const clientId = await registerClient(env);
    const query = await authorizeQuery(clientId, "verifier");
    query.delete("code_challenge");
    query.delete("code_challenge_method");
    const response = await call(env, `/authorize?${query}`);
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("Location") ?? "");
    expect(`${location.origin}${location.pathname}`).toBe(CLIENT_REDIRECT);
    expect(location.searchParams.get("error")).toBe("invalid_request");
    expect(location.searchParams.get("state")).toBe("client-state");
  });

  it("renders an invalid client locally instead of redirecting", async () => {
    const response = await call(makeEnv(), `/authorize?${new URLSearchParams({ response_type: "code", client_id: "unknown", redirect_uri: "https://evil.example/cb" })}`);
    expect(response.status).toBe(400);
    expect(response.headers.get("Location")).toBeNull();
  });
});

describe("POST /authorize", () => {
  it("after consent sets the state cookie, stores PKCE and nonce encrypted in KV, and redirects to Google with hd", async () => {
    const env = makeEnv();
    const { approved, upstream } = await startSignIn(env);
    expect(`${upstream.origin}${upstream.pathname}`).toBe(GOOGLE.authorize);
    const params = Object.fromEntries(upstream.searchParams);
    expect(params).toMatchObject({
      response_type: "code", client_id: OIDC_CLIENT_ID, redirect_uri: CALLBACK, scope: "openid email profile",
      code_challenge_method: "S256", hd: "acme.example",
    });
    expect(params.state).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(params.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(params.code_challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(params.response_mode).toBeUndefined();
    expect(approved.headers.getSetCookie()).toContainEqual(
      expect.stringMatching(/^__Host-oauth-upstream-[0-9a-f]{16}=[0-9a-f]{64}; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=600$/),
    );
    const [transaction] = env.kv.keys("transaction:");
    expect(env.kv.keys("transaction:")).toHaveLength(1); // The consent transaction was consumed.
    expect(env.kv.entries.get(transaction)?.ttl).toBe(600);
    expect(env.kv.entries.get(transaction)?.value).not.toContain(params.nonce);
  });

  it("redirects to the configured Entra tenant", async () => {
    const { upstream } = await startSignIn(entraEnv());
    expect(`${upstream.origin}${upstream.pathname}`).toBe(ENTRA.authorize);
    expect(upstream.searchParams.get("response_mode")).toBe("query");
    expect(upstream.searchParams.get("hd")).toBeNull();
    expect(upstream.searchParams.get("client_id")).toBe(OIDC_CLIENT_ID);
  });

  it("refuses a consent post from a browser without the consent cookie", async () => {
    const env = makeEnv();
    const { handle } = await openConsent(env, new Browser());
    const forged = await submit(env, new Browser(), handle);
    expect(forged.status).toBe(400);
    expect(forged.headers.get("Location")).toBeNull();
  });

  it.each([
    ["no scope", null],
    ["extra scopes", "mcp admin"],
  ])("grants exactly the mcp scope when the client asks for %s", async (_, scope) => {
    const env = makeEnv();
    const browser = new Browser();
    const consent = await openConsent(env, browser, undefined, scope);
    const approved = await submit(env, browser, consent.handle);
    const upstream = new URL(approved.headers.get("Location") ?? "");
    const response = await callback(env, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
    const token = await accessToken(env, { response, clientId: consent.clientId, verifier: consent.verifier });
    expect(token.scope).toBe("mcp");
    expect((await postMcp(env, token.access_token)).status).toBe(200);
  });

  it("returns access_denied to the client when the user cancels", async () => {
    const env = makeEnv();
    const browser = new Browser();
    const { handle } = await openConsent(env, browser);
    const denied = await submit(env, browser, handle, "deny");
    expect(denied.status).toBe(302);
    const location = new URL(denied.headers.get("Location") ?? "");
    expect(`${location.origin}${location.pathname}`).toBe(CLIENT_REDIRECT);
    expect(location.searchParams.get("error")).toBe("access_denied");
    expect(location.searchParams.get("state")).toBe("client-state");
  });
});

describe("GET /oidc/callback", () => {
  it("rejects a callback without the state cookie", async () => {
    const env = makeEnv();
    const { upstream } = await startSignIn(env);
    const response = await callback(env, new Browser(), { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
    expect(response.status).toBe(400);
    expect(network.tokenRequests).toHaveLength(0);
  });

  it("rejects a callback whose state cookie belongs to another sign-in", async () => {
    const env = makeEnv();
    const { browser, upstream } = await startSignIn(env);
    const [name] = [...browser.cookies.keys()].filter((cookie) => cookie.startsWith("__Host-oauth-upstream-"));
    browser.cookies.set(name, "0".repeat(64));
    const response = await callback(env, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
    expect(response.status).toBe(400);
    expect(network.tokenRequests).toHaveLength(0);
  });

  it("rejects a replayed state even with the original cookie", async () => {
    const env = makeEnv();
    const { browser, upstream } = await startSignIn(env);
    const saved = new Map(browser.cookies);
    const state = upstream.searchParams.get("state") ?? "";
    const first = await callback(env, browser, { code: network.issueCode(upstream), state });
    expect(first.status).toBe(302);
    expect(first.headers.getSetCookie()).toContainEqual(expect.stringMatching(/^__Host-oauth-upstream-[0-9a-f]{16}=; .*Max-Age=0$/));
    browser.cookies = saved;
    const replay = await callback(env, browser, { code: network.issueCode(upstream), state });
    expect(replay.status).toBe(400);
    expect(network.tokenRequests).toHaveLength(1);
  });

  it("issues at most one grant when the same callback arrives twice at once", async () => {
    const env = makeEnv();
    const { browser, upstream } = await startSignIn(env);
    const params = { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" };
    const twin = new Browser();
    twin.cookies = new Map(browser.cookies);
    const responses = await Promise.all([callback(env, browser, params), callback(env, twin, params)]);
    const statuses = responses.map((response) => response.status).sort();
    expect(statuses[0]).toBe(302);
    expect([400, 502]).toContain(statuses[1]);
    expect(env.kv.keys("grant:")).toHaveLength(1);
  });

  it("returns access_denied to the client when the user cancels at the identity provider", async () => {
    const env = makeEnv();
    const { browser, upstream } = await startSignIn(env);
    const response = await callback(env, browser, { error: "access_denied", state: upstream.searchParams.get("state") ?? "" });
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("Location") ?? "");
    expect(location.searchParams.get("error")).toBe("access_denied");
    expect(location.searchParams.get("state")).toBe("client-state");
    expect(network.tokenRequests).toHaveLength(0);
  });

  it("rejects a callback without an authorization code", async () => {
    const env = makeEnv();
    const { browser, upstream } = await startSignIn(env);
    const response = await callback(env, browser, { state: upstream.searchParams.get("state") ?? "" });
    expect(response.status).toBe(400);
    expect(network.tokenRequests).toHaveLength(0);
  });

  it("fails closed on an upstream transaction without its nonce and PKCE verifier", async () => {
    const env = makeEnv();
    const browser = new Browser();
    const { clientId, verifier } = await openConsent(env, browser);
    const authRequest = await env.OAUTH_PROVIDER.parseAuthRequest(new Request(`${ORIGIN}/authorize?${await authorizeQuery(clientId, verifier)}`));
    const { state, headers } = await env.OAUTH_PROVIDER.beginUpstream(authRequest, { data: { nonce: "only-a-nonce" } });
    browser.store(new Response(null, { headers }));
    const response = await callback(env, browser, { code: "code", state });
    expect(response.status).toBe(400);
    expect(network.tokenRequests).toHaveLength(0);
  });

  it("reports a refused code exchange as an identity provider failure", async () => {
    const env = makeEnv();
    const { browser, upstream } = await startSignIn(env);
    const response = await callback(env, browser, { code: "never-issued", state: upstream.searchParams.get("state") ?? "" });
    expect(response.status).toBe(502);
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it.each([
    ["a wrong nonce", { nonce: "attacker-nonce" }],
    ["another audience", { aud: "another-client" }],
    ["several audiences", { aud: [OIDC_CLIENT_ID, "another-client"] }],
    ["another authorized party", { azp: "another-client" }],
    ["another issuer", { iss: "https://accounts.example" }],
    ["an expired token", { exp: Math.floor(Date.now() / 1000) - 600 }],
  ])("rejects an ID token with %s", async (_, claims) => {
    const env = makeEnv();
    const { response } = await signIn(env, claims);
    expect(response.status).toBe(401);
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it("rejects an ID token signed with another key or algorithm", async () => {
    const env = makeEnv();
    const forger = await generateKeyPair("RS256");
    const hmac = (await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign"])) as CryptoKey;
    for (const sign of [
      (claims: Record<string, unknown>) => signIdToken(claims, forger.privateKey),
      (claims: Record<string, unknown>) => signIdToken(claims, hmac, { alg: "HS256", kid: "idp-key" }),
    ]) {
      const flow = await startSignIn(env);
      const code = network.issueCode(flow.upstream, {}, sign);
      const response = await callback(env, flow.browser, { code, state: flow.upstream.searchParams.get("state") ?? "" });
      expect(response.status).toBe(401);
    }
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it("rejects an Entra ID token signed with the tenant's key under another algorithm", async () => {
    const env = entraEnv();
    const pss = (await importJWK({ ...(await exportJWK(idpPrivateKey)), alg: "PS256" }, "PS256")) as CryptoKey;
    const flow = await startSignIn(env);
    const code = network.issueCode(flow.upstream, {}, (claims) => signIdToken(claims, pss, { alg: "PS256", kid: "idp-key" }));
    const response = await callback(env, flow.browser, { code, state: flow.upstream.searchParams.get("state") ?? "" });
    expect(response.status).toBe(401);
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it.each([
    ["a consumer Gmail account", { email: "alice@gmail.com", hd: undefined }],
    ["another Workspace domain", { hd: "evil.example" }],
    ["an unverified email", { email_verified: false }],
    ["a user with no groups", { email: "bob@acme.example" }],
    ["a Google subject that exceeds 255 characters after prefixing", { sub: "a".repeat(250) }],
  ])("refuses %s", async (_, claims) => {
    const env = makeEnv();
    const { response } = await signIn(env, claims);
    expect(response.status).toBe(403);
    expect(await response.text()).toContain("not allowed");
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it("refuses a redirect from the upstream token endpoint", async () => {
    const env = makeEnv();
    network.tokenRedirect = true;
    const { response } = await signIn(env);
    expect(response.status).toBe(502);
    expect(network.tokenRequests).toHaveLength(1);
    expect(network.tokenRequests[0].redirect).toBe("manual");
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it("refuses an Entra token from another tenant", async () => {
    const env = entraEnv();
    expect((await signIn(env, { tid: OTHER_TENANT })).response.status).toBe(403);
    expect((await signIn(env, { iss: `https://login.microsoftonline.com/${OTHER_TENANT}/v2.0`, tid: OTHER_TENANT })).response.status).toBe(401);
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it("refuses an Entra user without groups", async () => {
    const env = entraEnv();
    expect((await signIn(env, { groups: undefined })).response.status).toBe(403);
    expect((await signIn(env, { groups: ["has space"] })).response.status).toBe(403);
    expect(env.kv.keys("grant:")).toHaveLength(0);
  });

  it("completes the authorization for an allowed Google Workspace user", async () => {
    const env = makeEnv();
    const flow = await signIn(env);
    expect(flow.response.status).toBe(302);
    const location = new URL(flow.response.headers.get("Location") ?? "");
    expect(`${location.origin}${location.pathname}`).toBe(CLIENT_REDIRECT);
    expect(location.searchParams.get("state")).toBe("client-state");
    expect(location.searchParams.get("iss")).toBe(ORIGIN);
    expect(location.searchParams.get("code")).toBeTruthy();
    expect(env.kv.keys("grant:google%3A109234567890:")).toHaveLength(1);
    expect(network.tokenRequests).toHaveLength(1);
    const token = await accessToken(env, flow);
    expect(token).toMatchObject({ expires_in: 900, scope: "mcp" });
  });
});

// The pre-change Worker's token lifetimes (one-hour access, seven-day refresh), for grants issued before an upgrade.
const previousReleaseProvider = new OAuthProvider<Env>({
  apiRoute: "/mcp",
  apiHandler: { fetch: () => new Response(null, { status: 404 }) },
  defaultHandler: { fetch: () => new Response(null, { status: 404 }) },
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  resourceMetadata: { resource: RESOURCE, authorization_servers: [ORIGIN] },
  accessTokenTTL: 3600,
  refreshTokenTTL: 604800,
  clientIdMetadataDocumentEnabled: false,
});

const realNow = Date.now.bind(Date);
let clockOffsetMs = 0;

/** Move the clock forward, cumulatively within a test; KV entries and token expiry follow Date.now. */
function advanceClock(seconds: number) {
  clockOffsetMs += seconds * 1000;
  vi.spyOn(Date, "now").mockImplementation(() => realNow() + clockOffsetMs);
}

/** The provider's own answer to an access token it no longer holds or that expired. */
async function expectTokenRejected(response: Response) {
  expect(response.status).toBe(401);
  expect(response.headers.get("WWW-Authenticate")).toContain('error="invalid_token"');
  expect(await response.json()).toMatchObject({ error: "invalid_token" });
}

function grantExpiresAt(env: Env & { kv: MemoryKV }) {
  const [grantKey] = env.kv.keys("grant:");
  return env.kv.entries.get(grantKey)?.expiresAt;
}

describe("POST /token", () => {
  beforeEach(() => {
    clockOffsetMs = 0;
  });

  it.each([
    ["unset", undefined],
    ["empty", ""],
    ["explicitly disabled", "0"],
  ] as const)("issues a 15-minute access token and no refresh token (%s)", async (_, setting) => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: setting });
    const flow = await signIn(env);
    const before = Math.floor(Date.now() / 1000);
    const token = await accessToken(env, flow);
    const after = Math.floor(Date.now() / 1000);
    expect(token).toMatchObject({ expires_in: 900, scope: "mcp" });
    expect(token.refresh_token).toBeUndefined();
    // Without a refresh token the grant ends with its access token.
    expect(grantExpiresAt(env)).toBeGreaterThanOrEqual((before + 900) * 1000);
    expect(grantExpiresAt(env)).toBeLessThanOrEqual((after + 900) * 1000);
    expect(env.kv.entries.get(env.kv.keys("token:")[0])?.ttl).toBe(900);

    advanceClock(901);
    await expectTokenRejected(await postMcp(env, token.access_token));
    expect(await env.kv.get(env.kv.keys("grant:")[0])).toBeNull(); // KV expired the grant with its token
  });

  it.each([
    ["minimum", "960", 960],
    ["one day", "86400", 86400],
    ["seven days", "604800", 604800],
    ["maximum", "2592000", 2592000],
  ] as const)("issues a refresh token with an explicitly configured grant lifetime (%s)", async (_, setting, ttl) => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: setting });
    const flow = await signIn(env);
    const before = Math.floor(Date.now() / 1000);
    const token = await accessToken(env, flow);
    const after = Math.floor(Date.now() / 1000);
    expect(token).toMatchObject({ expires_in: 900, refresh_token: expect.any(String) });
    expect(grantExpiresAt(env)).toBeGreaterThanOrEqual((before + ttl) * 1000);
    expect(grantExpiresAt(env)).toBeLessThanOrEqual((after + ttl) * 1000);
  });

  it("refreshes with current groups and keeps the original grant expiry when refresh is opted in", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const [grantKey] = env.kv.keys("grant:");
    const expiry = env.kv.entries.get(grantKey)?.expiresAt;
    advanceClock(901);
    const changed = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800", USER_GROUPS_JSON: JSON.stringify({ [ALICE]: EDITORIAL }) }, env.kv);

    expect((await postMcp(changed, original.access_token)).status).toBe(401);
    const wrongClient = await refreshAccessToken(changed, await registerClient(changed), original.refresh_token);
    expect(wrongClient.status).toBe(400);
    expect(await wrongClient.json()).toMatchObject({ error: "invalid_grant" });
    const response = await refreshAccessToken(changed, flow.clientId, original.refresh_token);
    expect(response.status).toBe(200);
    const refreshed = await response.json() as typeof original;
    expect(refreshed).toMatchObject({ expires_in: 900, scope: "mcp", refresh_token: expect.any(String) });
    expect(refreshed.access_token).not.toBe(original.access_token);
    expect(refreshed.refresh_token).not.toBe(original.refresh_token);
    expect(env.kv.entries.get(grantKey)?.expiresAt).toBe(expiry);
    const token = await env.OAUTH_PROVIDER.unwrapToken(refreshed.access_token);
    expect(token?.grant.props).toMatchObject({ userKey: ALICE, groups: EDITORIAL });
    expect((await postMcp(changed, refreshed.access_token)).status).toBe(200);
    expect((await verifyForwarded(changed, network.refdesk[0].headers.get("Authorization"))).payload.groups).toEqual(EDITORIAL);
    expect(network.tokenRequests).toHaveLength(1);
  });

  it("keeps an existing grant's original refresh window when a positive refresh lifetime is lowered (as documented)", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const expiry = grantExpiresAt(env);
    const lowered = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "960" }, env.kv);

    advanceClock(2000); // past the new 960-second window, well inside the original seven days
    const response = await refreshAccessToken(lowered, flow.clientId, original.refresh_token);
    expect(response.status).toBe(200);
    expect(grantExpiresAt(env)).toBe(expiry);
  });

  it("caps a refreshed access token at the opted-in grant lifetime left", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "960" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    advanceClock(300);
    const response = await refreshAccessToken(env, flow.clientId, original.refresh_token);
    expect(response.status).toBe(200);
    const { expires_in } = await response.json() as typeof original;
    expect(expires_in).toBeGreaterThanOrEqual(659);
    expect(expires_in).toBeLessThanOrEqual(660);
  });

  it("reproduces the KV concurrent-refresh race deterministically when REFRESH_COORDINATOR is unbound and logs refresh_token_mismatch", async () => {
    const warn = vi.spyOn(console, "warn");
    const kv = new FailingKV();
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv, { coordinator: false });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);

    // Hold the second writer's grant put until the first finishes so the second writer deterministically wins last write.
    const first = (await (await refreshAccessToken(env, flow.clientId, original.refresh_token)).json()) as typeof original;
    expect(first.refresh_token).not.toBe(original.refresh_token);
    // Reset to deterministic interleaved race: hold first writer, let second write and finish, then release first.
    const flow2 = await signIn(env);
    const orig2 = await accessToken(env, flow2);
    const hold = kv.holdNextPut("grant:");
    const secondWriter = refreshAccessToken(env, flow2.clientId, orig2.refresh_token);
    await hold.reached;
    const firstWriterResponse = await refreshAccessToken(env, flow2.clientId, orig2.refresh_token);
    hold.release();
    const secondWriterResponse = await secondWriter;

    expect(firstWriterResponse.status).toBe(200);
    expect(secondWriterResponse.status).toBe(200);
    const overwritten = (await firstWriterResponse.json()) as typeof orig2;
    const winner = (await secondWriterResponse.json()) as typeof orig2;
    expect(overwritten.refresh_token).not.toBe(winner.refresh_token);

    // Last write wins in KV: `overwritten` is lost, leaving the grant alive with no revocation marker.
    const fromLost = await refreshAccessToken(env, flow2.clientId, overwritten.refresh_token);
    expect(fromLost.status).toBe(400);
    expect(await fromLost.json()).toMatchObject({ error: "invalid_grant" });
    expect(kv.keys("grant:")).toHaveLength(2);
    expect(kv.keys("revoked_grant:")).toHaveLength(0);

    const fromWinner = await refreshAccessToken(env, flow2.clientId, winner.refresh_token);
    expect(fromWinner.status).toBe(200);

    const logs = warn.mock.calls.map((args) => String(args[0]));
    expect(logs.some((line) => line.includes('"reason":"refresh_token_mismatch"'))).toBe(true);
    expect(logs.some((line) => line.includes("REFRESH_COORDINATOR"))).toBe(true);
    for (const line of logs) {
      expect(line).not.toContain(overwritten.refresh_token ?? "");
      expect(line).not.toContain(orig2.refresh_token ?? "");
      expect(line.toLowerCase()).not.toContain(ALICE);
    }
  });

  it("handles two concurrent refreshes with the same token without invalidating the first caller's refresh token", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);

    const [firstResponse, secondResponse] = await Promise.all([
      refreshAccessToken(env, flow.clientId, original.refresh_token),
      refreshAccessToken(env, flow.clientId, original.refresh_token),
    ]);
    expect(firstResponse.status).toBe(200);
    expect(secondResponse.status).toBe(200);
    const first = (await firstResponse.json()) as typeof original;
    const second = (await secondResponse.json()) as typeof original;

    // Both concurrent callers receive the exact same rotated token pair, so whichever one the client persists works.
    expect(first.refresh_token).toBe(second.refresh_token);
    expect(first.access_token).toBe(second.access_token);
    expect(first.refresh_token).not.toBe(original.refresh_token);
    expect((await postMcp(env, first.access_token)).status).toBe(200);

    // Next refresh with the rotated token succeeds cleanly.
    const next = await refreshAccessToken(env, flow.clientId, first.refresh_token);
    expect(next.status).toBe(200);
    const rotated = (await next.json()) as typeof original;
    expect(rotated.refresh_token).not.toBe(first.refresh_token);
    expect((await postMcp(env, rotated.access_token)).status).toBe(200);
  });

  it("handles a dashboard burst of eight simultaneous refreshes with one KV rotation", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const putSpy = vi.spyOn(env.kv, "put");

    const responses = await Promise.all(
      Array.from({ length: 8 }, () => refreshAccessToken(env, flow.clientId, original.refresh_token)),
    );
    const bodies = await Promise.all(responses.map(async (r) => {
      expect(r.status).toBe(200);
      return (await r.json()) as typeof original;
    }));
    for (const body of bodies) {
      expect(body.refresh_token).toBe(bodies[0]!.refresh_token);
      expect(body.access_token).toBe(bodies[0]!.access_token);
    }
    const grantPuts = putSpy.mock.calls.filter(([key]) => key.startsWith("grant:"));
    expect(grantPuts).toHaveLength(1);
  });

  it("replays the rotated pair with decremented expires_in on a retry within 30 seconds, keeps tokens out of DO storage, and wipes DO storage on expiry alarm", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);

    const first = (await (await refreshAccessToken(env, flow.clientId, original.refresh_token)).json()) as typeof original;
    const [grantKey] = env.kv.keys("grant:");
    const doStorage = env.coordinator?.storageFor(grantKey!);
    expect(doStorage).toBeDefined();
    const serializedStorage = JSON.stringify([...doStorage!.entries.entries()]);
    expect(serializedStorage).not.toContain(first.access_token);
    expect(serializedStorage).not.toContain(first.refresh_token ?? "");
    expect(serializedStorage).not.toContain(original.refresh_token ?? "");
    expect(serializedStorage.toLowerCase()).not.toContain(ALICE);
    expect(doStorage!.entries.has("grant")).toBe(true);

    advanceClock(12);
    const retryResponse = await refreshAccessToken(env, flow.clientId, original.refresh_token);
    expect(retryResponse.status).toBe(200);
    const retry = (await retryResponse.json()) as typeof original;
    expect(retry.refresh_token).toBe(first.refresh_token);
    expect(retry.access_token).toBe(first.access_token);
    expect(retry.expires_in).toBeLessThanOrEqual(888);
    expect(retry.expires_in).toBeGreaterThanOrEqual(887);

    // Alarm calls deleteAll() once the grant expires, leaving zero keys in Durable Object storage.
    advanceClock(604_900);
    await env.coordinator!.runAlarm(grantKey!);
    expect(doStorage!.entries.size).toBe(0);
  });

  it("survives stale KV edge reads immediately after rotation via the strongly-consistent DO shadow", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const [grantKey] = env.kv.keys("grant:");
    const preRotationGrant = env.kv.entries.get(grantKey!)!.value;

    const first = (await (await refreshAccessToken(env, flow.clientId, original.refresh_token)).json()) as typeof original;
    // Simulate a different edge location whose KV cache still holds the pre-rotation grant record.
    env.kv.entries.set(grantKey!, { ...env.kv.entries.get(grantKey!)!, value: preRotationGrant });

    const secondResponse = await refreshAccessToken(env, flow.clientId, first.refresh_token);
    expect(secondResponse.status).toBe(200);
    const second = (await secondResponse.json()) as typeof original;
    expect(second.refresh_token).not.toBe(first.refresh_token);
    expect((await postMcp(env, second.access_token)).status).toBe(200);
  });

  it("survives a lost refresh response when the client retries the old token after 31 seconds and after 20 minutes", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const tokenA = await accessToken(env, flow);

    // Rotate A -> B, simulate the client never receiving B (never present B).
    const firstResponse = await refreshAccessToken(env, flow.clientId, tokenA.refresh_token);
    expect(firstResponse.status).toBe(200);
    const tokenB = (await firstResponse.json()) as typeof tokenA;
    expect(tokenB.refresh_token).not.toBe(tokenA.refresh_token);

    // Retry A after 31 seconds (past the 30-second grace window): rotates cleanly to C, session survives.
    advanceClock(31);
    const retry31 = await refreshAccessToken(env, flow.clientId, tokenA.refresh_token);
    expect(retry31.status).toBe(200);
    const tokenC = (await retry31.json()) as typeof tokenA;
    expect(tokenC.refresh_token).not.toBe(tokenB.refresh_token);
    expect((await postMcp(env, tokenC.access_token)).status).toBe(200);

    // Simulate C also lost (never present C); retry A after 20 minutes: still rotates cleanly to D, session survives.
    advanceClock(20 * 60);
    const retry20m = await refreshAccessToken(env, flow.clientId, tokenA.refresh_token);
    expect(retry20m.status).toBe(200);
    const tokenD = (await retry20m.json()) as typeof tokenA;
    expect((await postMcp(env, tokenD.access_token)).status).toBe(200);
    expect(env.kv.keys("grant:")).toHaveLength(1);
    expect(env.kv.keys("revoked_grant:")).toHaveLength(0);

    // Once the client presents D (proving it received D), D -> E works cleanly.
    const next = await refreshAccessToken(env, flow.clientId, tokenD.refresh_token);
    expect(next.status).toBe(200);
    const tokenE = (await next.json()) as typeof tokenA;
    expect((await postMcp(env, tokenE.access_token)).status).toBe(200);
  });

  it("closes the grace window and detects stolen-token reuse once the rotated token is presented", async () => {
    const warn = vi.spyOn(console, "warn");
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const tokenA = await accessToken(env, flow);

    const tokenB = (await (await refreshAccessToken(env, flow.clientId, tokenA.refresh_token)).json()) as typeof tokenA;
    // Client presents B (proving it received B): A is now retired permanently and B's grace window replaces A's.
    const tokenC = (await (await refreshAccessToken(env, flow.clientId, tokenB.refresh_token)).json()) as typeof tokenA;
    expect(tokenC.refresh_token).not.toBe(tokenB.refresh_token);
    expect((await postMcp(env, tokenC.access_token)).status).toBe(200);

    // Replaying A after B was used signals stolen-token reuse and revokes the whole grant durably.
    const reuse = await refreshAccessToken(env, flow.clientId, tokenA.refresh_token);
    expect(reuse.status).toBe(400);
    expect(await reuse.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("token:")).toHaveLength(0);
    expect(env.kv.keys("revoked_grant:")).toHaveLength(1);
    expect((await postMcp(env, tokenC.access_token)).status).toBe(401);
    expect((await refreshAccessToken(env, flow.clientId, tokenC.refresh_token)).status).toBe(400);

    const logs = warn.mock.calls.map((args) => String(args[0]));
    expect(logs.some((line) => line.includes('"reason":"refresh_token_reuse_detected"'))).toBe(true);
    for (const line of logs) {
      expect(line).not.toContain(tokenA.refresh_token ?? "");
      expect(line).not.toContain(tokenB.refresh_token ?? "");
      expect(line).not.toContain(tokenC.refresh_token ?? "");
      expect(line.toLowerCase()).not.toContain(ALICE);
    }
  });

  it("does not revoke a live grant when a forged refresh token is presented, and never instantiates a DO for unknown grants", async () => {
    const warn = vi.spyOn(console, "warn");
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const [userId, grantId] = original.refresh_token!.split(":");

    // Nonexistent grant never wakes a Durable Object.
    const unknown = await refreshAccessToken(env, flow.clientId, "ghost-user:ghost-grant:not-real");
    expect(unknown.status).toBe(400);
    expect(env.coordinator!.createdIds).toEqual([]);

    const rotated = (await (await refreshAccessToken(env, flow.clientId, original.refresh_token)).json()) as typeof original;
    // Forged secret against the real grant fails with refresh_token_mismatch WITHOUT revoking the legitimate session.
    const forged = await refreshAccessToken(env, flow.clientId, `${userId}:${grantId}:forged-secret-guess`);
    expect(forged.status).toBe(400);
    expect(await forged.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(1);
    expect(env.kv.keys("revoked_grant:")).toHaveLength(0);

    // Legitimate client holding the rotated token still refreshes cleanly.
    const next = await refreshAccessToken(env, flow.clientId, rotated.refresh_token);
    expect(next.status).toBe(200);

    const logs = warn.mock.calls.map((args) => String(args[0]));
    expect(logs.some((line) => line.includes('"reason":"grant_not_found"'))).toBe(true);
    expect(logs.some((line) => line.includes('"reason":"refresh_token_mismatch"'))).toBe(true);
    for (const line of logs) {
      expect(line).not.toContain("forged-secret-guess");
      expect(line.toLowerCase()).not.toContain(ALICE);
    }
  });

  it("refuses grace replay when client credentials differ or user groups were removed during the 30-second window", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const otherClient = await registerClient(env, "Other client");
    const original = await accessToken(env, flow);

    const rotated = (await (await refreshAccessToken(env, flow.clientId, original.refresh_token)).json()) as typeof original;
    // Different client presenting A within 30s is refused and does NOT clobber the rotated token.
    const wrongClient = await refreshAccessToken(env, otherClient, original.refresh_token);
    expect(wrongClient.status).toBe(400);
    expect(await wrongClient.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(1);

    // Removing the user's groups during the 30s grace window immediately refuses and revokes on replay.
    const removed = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800", USER_GROUPS_JSON: "{}" }, env.kv);
    const replayAfterRemoval = await refreshAccessToken(removed, flow.clientId, original.refresh_token);
    expect(replayAfterRemoval.status).toBe(400);
    expect(await replayAfterRemoval.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect((await postMcp(removed, rotated.access_token)).status).toBe(401);
  });

  it("handles KV 429 rate-limit on access-token write with HTTP 429 and preserves reuse history on retry", async () => {
    const kv = new FailingKV();
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    const flow = await signIn(env);
    const tokenA = await accessToken(env, flow);

    // Rotate A -> B -> C so A is retired.
    const tokenB = (await (await refreshAccessToken(env, flow.clientId, tokenA.refresh_token)).json()) as typeof tokenA;
    const tokenC = (await (await refreshAccessToken(env, flow.clientId, tokenB.refresh_token)).json()) as typeof tokenA;

    // Next rotation C -> D succeeds writing grant:, then hits KV 429 rate limit writing token:.
    const origPut = kv.put.bind(kv);
    let failTokenOnce = true;
    kv.put = async (key, value, options) => {
      if (failTokenOnce && key.startsWith("token:")) {
        failTokenOnce = false;
        throw new Error("KV PUT failed: 429 Too Many Requests");
      }
      return origPut(key, value, options);
    };
    const rateLimited = await refreshAccessToken(env, flow.clientId, tokenC.refresh_token);
    expect(rateLimited.status).toBe(429);
    expect(rateLimited.headers.get("Retry-After")).toBeTruthy();

    // Client retries C and succeeds.
    const retry = await refreshAccessToken(env, flow.clientId, tokenC.refresh_token);
    expect(retry.status).toBe(200);
    const tokenE = (await retry.json()) as typeof tokenA;
    expect((await postMcp(env, tokenE.access_token)).status).toBe(200);

    // Prior reuse history (A retired) was preserved across the failed token write.
    const reuseA = await refreshAccessToken(env, flow.clientId, tokenA.refresh_token);
    expect(reuseA.status).toBe(400);
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("revoked_grant:")).toHaveLength(1);
  });

  it("preserves browser CORS and cache headers on initial, replayed, reuse-refused and DO-failure responses", async () => {
    const browserOrigin = "https://app.acme.example";
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const tokenA = await accessToken(env, flow);

    const refreshWithOrigin = (rt: string) => call(env, "/token", {
      method: "POST",
      headers: { Origin: browserOrigin },
      body: new URLSearchParams({ grant_type: "refresh_token", client_id: flow.clientId, refresh_token: rt }),
    });

    const first = await refreshWithOrigin(tokenA.refresh_token!);
    expect(first.status).toBe(200);
    expect(first.headers.get("Access-Control-Allow-Origin")).toBe(browserOrigin);
    expect(first.headers.get("Vary")).toContain("Origin");
    expect(first.headers.get("Pragma")).toBe("no-cache");
    const body1 = (await first.json()) as typeof tokenA;

    // Replayed response within 30s keeps identical CORS and cache headers.
    const replayed = await refreshWithOrigin(tokenA.refresh_token!);
    expect(replayed.status).toBe(200);
    expect(replayed.headers.get("Access-Control-Allow-Origin")).toBe(browserOrigin);
    expect(replayed.headers.get("Vary")).toContain("Origin");
    expect(replayed.headers.get("Pragma")).toBe("no-cache");
    expect(((await replayed.json()) as typeof tokenA).refresh_token).toBe(body1.refresh_token);

    // Advance B -> C so A is retired, then check reuse refusal carries CORS headers too.
    expect((await refreshWithOrigin(body1.refresh_token!)).status).toBe(200);
    const refused = await refreshWithOrigin(tokenA.refresh_token!);
    expect(refused.status).toBe(400);
    expect(refused.headers.get("Access-Control-Allow-Origin")).toBe(browserOrigin);
    expect(refused.headers.get("Vary")).toContain("Origin");

    // Coordinator reset / failure returns retryable 503 with CORS and Retry-After exposed.
    const env2 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow2 = await signIn(env2);
    const tok2 = await accessToken(env2, flow2);
    const brokenDo = {
      ...env2,
      REFRESH_COORDINATOR: {
        idFromName: (n: string) => n as unknown as DurableObjectId,
        get: () => ({ fetch: () => Promise.reject(new Error("Durable Object reset")) }),
      } as unknown as DurableObjectNamespace,
    };
    const doFail = await call(brokenDo, "/token", {
      method: "POST",
      headers: { Origin: browserOrigin },
      body: new URLSearchParams({ grant_type: "refresh_token", client_id: flow2.clientId, refresh_token: tok2.refresh_token! }),
    });
    expect(doFail.status).toBe(503);
    expect(doFail.headers.get("Retry-After")).toBe("5");
    expect(doFail.headers.get("Access-Control-Allow-Origin")).toBe(browserOrigin);
    expect(doFail.headers.get("Access-Control-Expose-Headers")).toContain("Retry-After");
  });

  it("handles two simultaneous private_key_jwt refreshes with fresh assertions and returns the same pair", async () => {
    vi.stubGlobal("Cloudflare", { compatibilityFlags: { global_fetch_strictly_public: true } });
    const clientKeys = await generateKeyPair("ES256", { extractable: true });
    const clientPub = { ...(await exportJWK(clientKeys.publicKey)), kid: "cimd-jwt-1", alg: "ES256", use: "sig" };
    const jwtClientId = CIMD_CLIENT;
    network.cimdDocument = {
      client_id: jwtClientId,
      client_name: "JWT CIMD app",
      redirect_uris: [CLIENT_REDIRECT],
      token_endpoint_auth_method: "private_key_jwt",
      jwks: { keys: [clientPub] },
    };
    const makeAssertion = async (jti: string) => new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: "cimd-jwt-1", typ: "JWT" })
      .setIssuer(jwtClientId)
      .setSubject(jwtClientId)
      .setAudience(`${ORIGIN}/token`)
      .setJti(jti)
      .setIssuedAt(Math.floor(Date.now() / 1000))
      .setExpirationTime(Math.floor(Date.now() / 1000) + 60)
      .sign(clientKeys.privateKey);

    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const browser = new Browser();
    const verifier = "verifier-for-private-key-jwt-client-1234567890";
    const query = await authorizeQuery(jwtClientId, verifier);
    const consent = await call(env, `/authorize?${query}`, {}, browser);
    const handle = /name="handle" value="([^"]+)"/.exec(await consent.text())?.[1] ?? "";
    const upstreamRedirect = await call(env, "/authorize", {
      method: "POST",
      body: new URLSearchParams({ handle, decision: "approve" }),
    }, browser);
    const upstream = new URL(upstreamRedirect.headers.get("Location") ?? "");
    const code = network.issueCode(upstream);
    const cb = await callback(env, browser, { code, state: upstream.searchParams.get("state") ?? "" });
    const oauthCode = new URL(cb.headers.get("Location") ?? "").searchParams.get("code") ?? "";

    const tokenResp = await call(env, "/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: oauthCode,
        redirect_uri: CLIENT_REDIRECT,
        client_id: jwtClientId,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: await makeAssertion("jti-code"),
        code_verifier: verifier,
        resource: RESOURCE,
      }),
    });
    expect(tokenResp.status).toBe(200);
    const initial = (await tokenResp.json()) as { access_token: string; refresh_token: string };

    const refreshJwt = async (rt: string, jti: string) => call(env, "/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: jwtClientId,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: await makeAssertion(jti),
        refresh_token: rt,
      }),
    });

    const [r1, r2] = await Promise.all([
      refreshJwt(initial.refresh_token, "jti-refresh-1"),
      refreshJwt(initial.refresh_token, "jti-refresh-2"),
    ]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    const b1 = (await r1.json()) as typeof initial;
    const b2 = (await r2.json()) as typeof initial;
    expect(b1.refresh_token).toBe(b2.refresh_token);
    expect(b1.access_token).toBe(b2.access_token);

    // Invalid assertion on replay is rejected (401) and does not leak cached pair.
    const bad = await call(env, "/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: jwtClientId,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: "not.a.jwt",
        refresh_token: initial.refresh_token,
      }),
    });
    expect(bad.status).toBe(401);
  });

  it("adopts KV after temporary rollback with 0, 1, 2 or 3 rotations without coordinator and rejects superseded tokens", async () => {
    for (const rollbackRotations of [0, 1, 2, 3]) {
      const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
      const flow = await signIn(env);
      const tokenA = await accessToken(env, flow);
      // Rotate once under RefreshCoordinator (A -> B).
      const tokenB = (await (await refreshAccessToken(env, flow.clientId, tokenA.refresh_token)).json()) as typeof tokenA;
      let latest = tokenB.refresh_token!;

      // Roll back to uncoordinated KV worker and rotate N times.
      const rolledBack = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, env.kv, { coordinator: false });
      for (let i = 0; i < rollbackRotations; i++) {
        advanceClock(1000);
        const resp = await refreshAccessToken(rolledBack, flow.clientId, latest);
        expect(resp.status).toBe(200);
        latest = ((await resp.json()) as typeof tokenA).refresh_token!;
      }

      // Return to coordinated Worker with same KV and persisted DO storage.
      advanceClock(1000);
      const returned = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, env.kv);
      // Latest token must succeed cleanly after 0, 1, 2 or 3 rollback rotations.
      const next = await refreshAccessToken(returned, flow.clientId, latest);
      expect(next.status).toBe(200);
      if (rollbackRotations >= 2) {
        // Superseded pre-rollback token B must be rejected and revoke the grant (never revived).
        expect((await refreshAccessToken(returned, flow.clientId, tokenB.refresh_token)).status).toBe(400);
        expect(env.kv.keys("grant:")).toHaveLength(0);
      }
    }

    // Even if a superseded pre-rollback token is presented BEFORE the latest token, it is refused and never revived.
    const envPre = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flowPre = await signIn(envPre);
    const tA = await accessToken(envPre, flowPre);
    const tB = (await (await refreshAccessToken(envPre, flowPre.clientId, tA.refresh_token)).json()) as typeof tA;
    const oldWorker = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, envPre.kv, { coordinator: false });
    advanceClock(1000);
    const tC = (await (await refreshAccessToken(oldWorker, flowPre.clientId, tB.refresh_token)).json()) as typeof tA;
    advanceClock(1000);
    await refreshAccessToken(oldWorker, flowPre.clientId, tC.refresh_token);
    advanceClock(1000);
    const returnedPre = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, envPre.kv);
    expect((await refreshAccessToken(returnedPre, flowPre.clientId, tB.refresh_token)).status).toBe(400);
    expect(envPre.kv.keys("grant:")).toHaveLength(0);
  });

  it("catches thief-before-client divergence, detects reuse past 16 rotations, and finishes cleanup after 503", async () => {
    // 1. Thief-before-client: A -> B, thief rotates A -> C after 31s, then legitimate client presenting B triggers revocation.
    const env1 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow1 = await signIn(env1);
    const tA = await accessToken(env1, flow1);
    const tB = (await (await refreshAccessToken(env1, flow1.clientId, tA.refresh_token)).json()) as typeof tA;
    advanceClock(31);
    const tC = (await (await refreshAccessToken(env1, flow1.clientId, tA.refresh_token)).json()) as typeof tA;
    expect(tC.refresh_token).not.toBe(tB.refresh_token);
    const victimUsesB = await refreshAccessToken(env1, flow1.clientId, tB.refresh_token);
    expect(victimUsesB.status).toBe(400);
    expect(env1.kv.keys("grant:")).toHaveLength(0);
    expect(env1.kv.keys("revoked_grant:")).toHaveLength(1);
    expect((await refreshAccessToken(env1, flow1.clientId, tC.refresh_token)).status).toBe(400);

    // 2. Reuse detection survives beyond 16 rotations (18 rotations).
    const env2 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow2 = await signIn(env2);
    const first = await accessToken(env2, flow2);
    let current = first.refresh_token!;
    for (let i = 0; i < 18; i++) {
      const resp = await refreshAccessToken(env2, flow2.clientId, current);
      expect(resp.status).toBe(200);
      current = ((await resp.json()) as typeof first).refresh_token!;
    }
    const oldReuse = await refreshAccessToken(env2, flow2.clientId, first.refresh_token);
    expect(oldReuse.status).toBe(400);
    expect(env2.kv.keys("grant:")).toHaveLength(0);
    expect(env2.kv.keys("revoked_grant:")).toHaveLength(1);

    // 3. KV list failure during reuse revocation returns 503, and retry finishes deleting tokens + grant.
    const kv3 = new FailingKV();
    const env3 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv3);
    const flow3 = await signIn(env3);
    const a3 = await accessToken(env3, flow3);
    const b3 = (await (await refreshAccessToken(env3, flow3.clientId, a3.refresh_token)).json()) as typeof a3;
    const c3 = (await (await refreshAccessToken(env3, flow3.clientId, b3.refresh_token)).json()) as typeof a3;
    kv3.failNext = { operation: "list", prefix: "token:" };
    const fail503 = await refreshAccessToken(env3, flow3.clientId, a3.refresh_token);
    expect(fail503.status).toBe(503);
    // Retry with A finishes deleting every access token and the grant.
    const retryFinish = await refreshAccessToken(env3, flow3.clientId, a3.refresh_token);
    expect(retryFinish.status).toBe(400);
    expect(kv3.keys("grant:")).toHaveLength(0);
    expect(kv3.keys("token:")).toHaveLength(0);
    expect((await postMcp(env3, c3.access_token)).status).toBe(401);

    // 4. Explicit vs omitted `resource` on concurrent refreshes returns the same rotated pair.
    const env4 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow4 = await signIn(env4);
    const a4 = await accessToken(env4, flow4);
    const [withoutRes, withRes] = await Promise.all([
      call(env4, "/token", {
        method: "POST",
        body: new URLSearchParams({ grant_type: "refresh_token", client_id: flow4.clientId, refresh_token: a4.refresh_token! }),
      }),
      call(env4, "/token", {
        method: "POST",
        body: new URLSearchParams({ grant_type: "refresh_token", client_id: flow4.clientId, refresh_token: a4.refresh_token!, resource: RESOURCE }),
      }),
    ]);
    expect(withoutRes.status).toBe(200);
    expect(withRes.status).toBe(200);
    expect(((await withoutRes.json()) as typeof a4).refresh_token).toBe(((await withRes.json()) as typeof a4).refresh_token);
  });

  it("schedules a 30s keep-alive timer on rotation and clears it on successor advance", async () => {
    const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
    const clearTimeoutSpy = vi.spyOn(globalThis, "clearTimeout");
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const a = await accessToken(env, flow);
    const beforeTimers = setTimeoutSpy.mock.calls.filter(([, ms]) => ms === 30_000).length;
    const b = (await (await refreshAccessToken(env, flow.clientId, a.refresh_token)).json()) as typeof a;
    expect(setTimeoutSpy.mock.calls.filter(([, ms]) => ms === 30_000).length).toBe(beforeTimers + 1);
    const beforeClears = clearTimeoutSpy.mock.calls.length;
    expect((await refreshAccessToken(env, flow.clientId, b.refresh_token)).status).toBe(200);
    expect(clearTimeoutSpy.mock.calls.length).toBeGreaterThan(beforeClears);
  });

  it("recovers a single client after an isolate restart inside the 30s grace window", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const a = await accessToken(env, flow);
    const b = (await (await refreshAccessToken(env, flow.clientId, a.refresh_token)).json()) as typeof a;
    advanceClock(10);
    const restarted = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, env.kv);
    const retryAfterRestart = await refreshAccessToken(restarted, flow.clientId, a.refresh_token);
    expect(retryAfterRestart.status).toBe(200);
    const c = (await retryAfterRestart.json()) as typeof a;
    expect(c.refresh_token).not.toBe(b.refresh_token);
    expect((await refreshAccessToken(restarted, flow.clientId, c.refresh_token)).status).toBe(200);
  });

  it("stops replaying inside the 30s window once the grant crosses the provider's 60s expiry floor", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "960" });
    const flow = await signIn(env);
    const a = await accessToken(env, flow);
    advanceClock(895);
    expect((await refreshAccessToken(env, flow.clientId, a.refresh_token)).status).toBe(200);
    advanceClock(10);
    const pastCutoff = await refreshAccessToken(env, flow.clientId, a.refresh_token);
    expect(pastCutoff.status).toBe(400);
    expect(await pastCutoff.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("serializes RFC 7009 client revocation with overlapping refresh, blocks stale KV, and retries marker failure", async () => {
    const kv = new FailingKV();
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    const flow = await signIn(env);
    const a = await accessToken(env, flow);
    const holdGrant = kv.holdNextPut("grant:");
    const inFlightRefresh = refreshAccessToken(env, flow.clientId, a.refresh_token);
    await holdGrant.reached;
    const revokeRespPromise = call(env, "/token", {
      method: "POST",
      body: new URLSearchParams({ token: a.refresh_token!, token_type_hint: "refresh_token", client_id: flow.clientId }),
    });
    holdGrant.release();
    const [refreshResp, revokeResp] = await Promise.all([inFlightRefresh, revokeRespPromise]);
    expect(refreshResp.status).toBe(200);
    expect(revokeResp.status).toBe(200);
    const b = (await refreshResp.json()) as typeof a;
    expect(kv.keys("grant:")).toHaveLength(0);
    expect(kv.keys("revoked_grant:")).toHaveLength(1);
    expect((await refreshAccessToken(env, flow.clientId, b.refresh_token)).status).toBe(400);

    // Even if a stale KV copy reappears without the revoked_grant: marker, the DO's own revoked flag refuses it.
    const envStale = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flowStale = await signIn(envStale);
    const aStale = await accessToken(envStale, flowStale);
    const grantKey = envStale.kv.keys("grant:")[0]!;
    const staleGrant = envStale.kv.entries.get(grantKey)!;
    expect((await call(envStale, "/token", {
      method: "POST",
      body: new URLSearchParams({ token: aStale.refresh_token!, client_id: flowStale.clientId }),
    })).status).toBe(200);
    for (const marker of envStale.kv.keys("revoked_grant:")) await envStale.kv.delete(marker);
    envStale.kv.entries.set(grantKey, staleGrant);
    expect((await refreshAccessToken(envStale, flowStale.clientId, aStale.refresh_token)).status).toBe(400);

    // KV failure writing the marker during client revocation leaves access tokens removed and grant intact until retry.
    const kvRetry = new FailingKV();
    const envRetry = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kvRetry);
    const flowRetry = await signIn(envRetry);
    const aRetry = await accessToken(envRetry, flowRetry);
    kvRetry.failNext = { operation: "put", prefix: "revoked_grant:" };
    const revFail = await call(envRetry, "/token", {
      method: "POST",
      body: new URLSearchParams({ token: aRetry.refresh_token!, token_type_hint: "refresh_token", client_id: flowRetry.clientId }),
    });
    expect(revFail.status).toBe(503);
    expect(kvRetry.keys("token:")).toHaveLength(0);
    expect(kvRetry.keys("grant:")).toHaveLength(1);
    const revRetry = await call(envRetry, "/token", {
      method: "POST",
      body: new URLSearchParams({ token: aRetry.refresh_token!, token_type_hint: "refresh_token", client_id: flowRetry.clientId }),
    });
    expect(revRetry.status).toBe(200);
    expect(kvRetry.keys("grant:")).toHaveLength(0);
    expect(kvRetry.keys("revoked_grant:")).toHaveLength(1);
  });

  it("preserves the cached reply when revoking an older access token and clears it only for the cached access token", async () => {
    // 1. Revoking the older replaced access token must keep the cached reply intact (only one rotation written).
    const envOld = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flowOld = await signIn(envOld);
    const aOld = await accessToken(envOld, flowOld);
    const putSpy = vi.spyOn(envOld.kv, "put");
    const bOld = (await (await refreshAccessToken(envOld, flowOld.clientId, aOld.refresh_token)).json()) as typeof aOld;
    const grantWritesAfterFirst = putSpy.mock.calls.filter(([k]) => k.startsWith("grant:")).length;
    expect((await call(envOld, "/token", {
      method: "POST",
      body: new URLSearchParams({ token: aOld.access_token, token_type_hint: "access_token", client_id: flowOld.clientId }),
    })).status).toBe(200);
    const replayOld = await refreshAccessToken(envOld, flowOld.clientId, aOld.refresh_token);
    expect(replayOld.status).toBe(200);
    const replayOldBody = (await replayOld.json()) as typeof aOld;
    expect(replayOldBody.refresh_token).toBe(bOld.refresh_token);
    expect(replayOldBody.access_token).toBe(bOld.access_token);
    expect(putSpy.mock.calls.filter(([k]) => k.startsWith("grant:")).length).toBe(grantWritesAfterFirst);

    // 2. Revoking the cached access token itself clears the in-memory reply without revoking the grant.
    const envCur = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flowCur = await signIn(envCur);
    const aCur = await accessToken(envCur, flowCur);
    const bCur = (await (await refreshAccessToken(envCur, flowCur.clientId, aCur.refresh_token)).json()) as typeof aCur;
    expect((await call(envCur, "/token", {
      method: "POST",
      body: new URLSearchParams({ token: bCur.access_token, token_type_hint: "access_token", client_id: flowCur.clientId }),
    })).status).toBe(200);
    expect((await postMcp(envCur, bCur.access_token)).status).toBe(401);
    const afterCurRevoke = await refreshAccessToken(envCur, flowCur.clientId, aCur.refresh_token);
    expect(afterCurRevoke.status).toBe(200);
    expect(((await afterCurRevoke.json()) as typeof aCur).access_token).not.toBe(bCur.access_token);
  });

  it("distinguishes coordinator_unavailable from kv_unavailable and omits error messages from logs", async () => {
    // 1. Coordinator stub failure logs coordinator_unavailable and omits error.message.
    const warn = vi.spyOn(console, "warn");
    const envDo = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flowDo = await signIn(envDo);
    const aDo = await accessToken(envDo, flowDo);
    const brokenDo = {
      ...envDo,
      REFRESH_COORDINATOR: {
        idFromName: (n: string) => n as unknown as DurableObjectId,
        get: () => ({ fetch: () => Promise.reject(new RangeError("sensitive-caller-detail")) }),
      } as unknown as DurableObjectNamespace,
    };
    const failDo = await refreshAccessToken(brokenDo, flowDo.clientId, aDo.refresh_token);
    expect(failDo.status).toBe(503);
    const doLogs = warn.mock.calls
      .map((args) => String(args[0]))
      .filter((line) => line.startsWith("{"))
      .map((line) => JSON.parse(line) as { event?: string; reason?: string });
    expect(doLogs.some((e) => e.event === "oauth_error" && e.reason === "coordinator_unavailable")).toBe(true);
    for (const args of warn.mock.calls) {
      expect(args.join(" ")).not.toContain("sensitive-caller-detail");
    }

    // 2. Plain (non-429) KV write failure inside coordinator logs kv_unavailable (not coordinator_unavailable) and retries cleanly.
    warn.mockClear();
    const kv = new FailingKV();
    const envKv = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    const flowKv = await signIn(envKv);
    const aKv = await accessToken(envKv, flowKv);
    kv.failNext = { operation: "put", prefix: "token:" };
    const failKv = await refreshAccessToken(envKv, flowKv.clientId, aKv.refresh_token);
    expect(failKv.status).toBe(503);
    expect(failKv.headers.get("Retry-After")).toBe("5");
    const kvLogs = warn.mock.calls
      .map((args) => String(args[0]))
      .filter((line) => line.startsWith("{"))
      .map((line) => JSON.parse(line) as { event?: string; reason?: string });
    expect(kvLogs.some((e) => e.event === "oauth_error" && e.reason === "kv_unavailable")).toBe(true);
    expect(kvLogs.some((e) => e.reason === "coordinator_unavailable")).toBe(false);
    expect((await refreshAccessToken(envKv, flowKv.clientId, aKv.refresh_token)).status).toBe(200);
  });

  it("stops replaying during the 30-second grace window when the grant is deleted in KV or refresh is disabled", async () => {
    // Manual KV deletion takes effect immediately during the grace window.
    const env1 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow1 = await signIn(env1);
    const orig1 = await accessToken(env1, flow1);
    expect((await refreshAccessToken(env1, flow1.clientId, orig1.refresh_token)).status).toBe(200);
    await env1.kv.delete(env1.kv.keys("grant:")[0]!);
    const afterDelete = await refreshAccessToken(env1, flow1.clientId, orig1.refresh_token);
    expect(afterDelete.status).toBe(400);
    expect(await afterDelete.json()).toMatchObject({ error: "invalid_grant" });

    // Turning REFRESH_TOKEN_TTL_SECONDS off during the grace window revokes immediately instead of replaying.
    const warn = vi.spyOn(console, "warn");
    const env2 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow2 = await signIn(env2);
    const orig2 = await accessToken(env2, flow2);
    expect((await refreshAccessToken(env2, flow2.clientId, orig2.refresh_token)).status).toBe(200);
    const disabled = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "0" }, env2.kv);
    const afterDisable = await refreshAccessToken(disabled, flow2.clientId, orig2.refresh_token);
    expect(afterDisable.status).toBe(400);
    expect(env2.kv.keys("grant:")).toHaveLength(0);
    expect(env2.kv.keys("revoked_grant:")).toHaveLength(1);
    const logs = warn.mock.calls.map((args) => String(args[0]));
    expect(logs.some((line) => line.includes('"reason":"refresh_disabled"'))).toBe(true);
  });

  it("refuses wrong client_secret during the 30-second grace window without clobbering the rotated token", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const reg = await call(env, "/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Confidential client",
        redirect_uris: [CLIENT_REDIRECT],
        token_endpoint_auth_method: "client_secret_post",
      }),
    });
    expect(reg.status).toBe(201);
    const { client_id: clientId, client_secret: clientSecret } = (await reg.json()) as {
      client_id: string;
      client_secret: string;
    };
    const browser = new Browser();
    const verifier = "verifier-for-confidential-client-1234567890";
    const query = await authorizeQuery(clientId, verifier);
    const consent = await call(env, `/authorize?${query}`, {}, browser);
    const handle = /name="handle" value="([^"]+)"/.exec(await consent.text())?.[1] ?? "";
    const upstreamRedirect = await call(env, "/authorize", {
      method: "POST",
      body: new URLSearchParams({ handle, decision: "approve" }),
    }, browser);
    const upstream = new URL(upstreamRedirect.headers.get("Location") ?? "");
    const code = network.issueCode(upstream);
    const cb = await callback(env, browser, { code, state: upstream.searchParams.get("state") ?? "" });
    const oauthCode = new URL(cb.headers.get("Location") ?? "").searchParams.get("code") ?? "";
    const tokenResp = await call(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: oauthCode,
        redirect_uri: CLIENT_REDIRECT,
        client_id: clientId,
        client_secret: clientSecret,
        code_verifier: verifier,
        resource: RESOURCE,
      }),
    });
    expect(tokenResp.status).toBe(200);
    const initial = (await tokenResp.json()) as { access_token: string; refresh_token: string };

    const refreshWith = (secret: string, rt: string) => call(env, "/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        client_secret: secret,
        refresh_token: rt,
      }),
    });

    const first = (await (await refreshWith(clientSecret, initial.refresh_token)).json()) as typeof initial;
    // Wrong client_secret within 30s must be refused and must NOT rotate or overwrite `first.refresh_token`.
    const badSecret = await refreshWith("wrong-client-secret", initial.refresh_token);
    expect(badSecret.status).toBe(401);
    // Same valid secret within 30s still replays `first`.
    const validRetry = await refreshWith(clientSecret, initial.refresh_token);
    expect(validRetry.status).toBe(200);
    expect(((await validRetry.json()) as typeof initial).refresh_token).toBe(first.refresh_token);
    // Rotating forward with `first.refresh_token` still works.
    expect((await refreshWith(clientSecret, first.refresh_token)).status).toBe(200);
  });

  it("logs structured refusal reasons without tokens or emails across refresh error classes", async () => {
    const warn = vi.spyOn(console, "warn");
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "960" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);

    // Inside the final 60s before KV TTL expiry, the grant is still in KV and logs refresh_token_expired.
    advanceClock(905);
    const expired = await refreshAccessToken(env, flow.clientId, original.refresh_token);
    expect(expired.status).toBe(400);

    // Past KV TTL expiry, the grant is gone and logs grant_not_found.
    advanceClock(60);
    expect((await refreshAccessToken(env, flow.clientId, original.refresh_token)).status).toBe(400);

    // Group removal logs no_groups.
    const env2 = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow2 = await signIn(env2);
    const original2 = await accessToken(env2, flow2);
    const removed = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800", USER_GROUPS_JSON: "{}" }, env2.kv);
    expect((await refreshAccessToken(removed, flow2.clientId, original2.refresh_token)).status).toBe(400);

    const parsedLogs = warn.mock.calls
      .map((args) => String(args[0]))
      .filter((line) => line.startsWith("{"))
      .map((line) => JSON.parse(line) as { event?: string; reason?: string; status?: number; code?: string });
    const reasons = parsedLogs.filter((entry) => entry.event === "oauth_error").map((entry) => entry.reason);
    expect(reasons).toContain("refresh_token_expired");
    expect(reasons).toContain("grant_not_found");
    expect(reasons).toContain("no_groups");

    for (const args of warn.mock.calls) {
      const line = String(args[0]);
      expect(line).not.toContain(original.refresh_token ?? "");
      expect(line).not.toContain(original2.refresh_token ?? "");
      expect(line).not.toContain(original.access_token);
      expect(line.toLowerCase()).not.toContain(ALICE);
    }
  });

  it("revokes the grant and its access token when groups are removed before refresh", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const removed = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800", USER_GROUPS_JSON: undefined }, env.kv);

    const response = await refreshAccessToken(removed, flow.clientId, original.refresh_token);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("token:")).toHaveLength(0);
    const rejectedAccess = await postMcp(env, original.access_token);
    expect(rejectedAccess.status).toBe(401);
    expect(rejectedAccess.headers.get("WWW-Authenticate")).toContain('error="invalid_token"');
    const replay = await refreshAccessToken(env, flow.clientId, original.refresh_token);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: "invalid_grant" });
    expect(network.refdesk).toHaveLength(0);
  });

  it.each([
    ["the new default", {}],
    ["an explicit 0", { REFRESH_TOKEN_TTL_SECONDS: "0" }],
  ] as const)("revokes a refresh token presented once refresh is off (%s), so turning it back on cannot revive it", async (_, disabledSettings) => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const disabled = makeEnv(disabledSettings, env.kv);

    const response = await refreshAccessToken(disabled, flow.clientId, original.refresh_token);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    // The grant goes with its tokens, so its access token stops too.
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("token:")).toHaveLength(0);
    await expectTokenRejected(await postMcp(disabled, original.access_token));
    // Its revocation marker outlives any grant: the 30-day maximum refresh window plus a day.
    const [marker] = env.kv.keys("revoked_grant:");
    expect(env.kv.entries.get(marker)?.ttl).toBe(2_678_400);

    const reenabled = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, env.kv);
    const revived = await refreshAccessToken(reenabled, flow.clientId, original.refresh_token);
    expect(revived.status).toBe(400);
    expect(await revived.json()).toMatchObject({ error: "invalid_grant" });
    await expectTokenRejected(await postMcp(reenabled, original.access_token));
    expect(network.refdesk).toHaveLength(0);
  });

  it.each([
    ["the previous release", previousReleaseProvider],
    ["this release with refresh on", worker],
  ] as const)("keeps a grant revoked after a refresh that %s had already accepted writes it back, even once refresh is back on", async (_, olderVersion) => {
    const kv = new FailingKV();
    const enabled = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    const flow = await signIn(enabled);
    const original = await accessToken(enabled, flow, olderVersion);
    const disabled = makeEnv({}, kv);

    // During the rollout, the older version has read the grant and is about to write it back when the new one revokes it.
    const staleWrite = kv.holdNextPut("grant:");
    const inFlight = refreshAccessToken(enabled, flow.clientId, original.refresh_token, olderVersion);
    await staleWrite.reached;
    const refused = await refreshAccessToken(disabled, flow.clientId, original.refresh_token);
    expect(refused.status).toBe(400);
    expect(await refused.json()).toMatchObject({ error: "invalid_grant" });
    expect(kv.keys("grant:")).toHaveLength(0);

    staleWrite.release();
    const stale = await inFlight;
    expect(stale.status).toBe(200);
    const revived = await stale.json() as typeof original;
    expect(kv.keys("grant:")).toHaveLength(1); // the revoked grant is back in KV, with a new access token

    const reenabled = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    for (const refreshToken of [revived.refresh_token, original.refresh_token]) {
      const response = await refreshAccessToken(reenabled, flow.clientId, refreshToken);
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    }
    expect(kv.keys("grant:")).toHaveLength(0);
    expect(kv.keys("token:")).toHaveLength(0);
    await expectTokenRejected(await postMcp(reenabled, revived.access_token));
    expect(network.refdesk).toHaveLength(0);
  });

  it.each([
    ["writing the revocation marker", { operation: "put", prefix: "revoked_grant:" }, true],
    ["listing the access tokens", { operation: "list", prefix: "token:" }, true],
    ["deleting an access token", { operation: "delete", prefix: "token:" }, true],
    ["deleting the grant", { operation: "delete", prefix: "grant:" }, false],
  ] as const)("answers a retryable 503 when KV fails %s, and the retry finishes the revocation", async (_, failure, accessTokenSurvives) => {
    const kv = new FailingKV();
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    const disabled = makeEnv({}, kv);

    kv.failNext = failure;
    const failed = await refreshAccessToken(disabled, flow.clientId, original.refresh_token);
    expect(failed.status).toBe(503);
    expect(failed.headers.get("Retry-After")).toBe("5");
    expect(await failed.json()).toMatchObject({ error: "temporarily_unavailable" });
    // The grant goes last, so the provider still hands the retry to the Worker instead of answering invalid_grant itself.
    expect(kv.keys("grant:")).toHaveLength(1);
    const access = await postMcp(disabled, original.access_token);
    if (accessTokenSurvives) expect(access.status).toBe(200);
    else await expectTokenRejected(access);

    const retried = await refreshAccessToken(disabled, flow.clientId, original.refresh_token);
    expect(retried.status).toBe(400);
    expect(await retried.json()).toMatchObject({ error: "invalid_grant" });
    expect(kv.keys("revoked_grant:")).toHaveLength(1);
    expect(kv.keys("grant:")).toHaveLength(0);
    expect(kv.keys("token:")).toHaveLength(0);
    await expectTokenRejected(await postMcp(disabled, original.access_token));

    const reenabled = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    const revived = await refreshAccessToken(reenabled, flow.clientId, original.refresh_token);
    expect(revived.status).toBe(400);
    expect(await revived.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("answers a retryable 503, not a refresh, when KV cannot say whether a grant was revoked", async () => {
    const kv = new FailingKV();
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, kv);
    const flow = await signIn(env);
    const original = await accessToken(env, flow);

    kv.failNext = { operation: "get", prefix: "revoked_grant:" };
    const failed = await refreshAccessToken(env, flow.clientId, original.refresh_token);
    expect(failed.status).toBe(503);
    expect(failed.headers.get("Retry-After")).toBe("5");
    expect(await failed.json()).toMatchObject({ error: "temporarily_unavailable" });
    // Nothing was revoked, so the retry refreshes.
    expect(kv.keys("grant:")).toHaveLength(1);
    expect((await refreshAccessToken(env, flow.clientId, original.refresh_token)).status).toBe(200);
  });

  it("leaves a previous release's access token valid only until its own one-hour expiry, and refuses its refresh token", async () => {
    const env = makeEnv();
    const flow = await signIn(env);
    // Issued by the Worker before the upgrade: one-hour access token, seven-day refresh token.
    const previous = await accessToken(env, flow, previousReleaseProvider);
    expect(previous).toMatchObject({ expires_in: 3600, refresh_token: expect.any(String) });

    advanceClock(1000); // past the new 900-second lifetime: the old token keeps its own
    expect((await postMcp(env, previous.access_token)).status).toBe(200);
    advanceClock(2601); // 3601 seconds after issue
    await expectTokenRejected(await postMcp(env, previous.access_token));

    const response = await refreshAccessToken(env, flow.clientId, previous.refresh_token);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    const reenabled = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, env.kv);
    expect((await refreshAccessToken(reenabled, flow.clientId, previous.refresh_token)).status).toBe(400);
    expect(network.refdesk).toHaveLength(1);
  });

  it("redeems an outstanding code from before the upgrade under the new lifetimes", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env); // the code was issued while seven-day refresh was on
    const upgraded = makeEnv({}, env.kv);
    const before = Math.floor(Date.now() / 1000);
    const token = await accessToken(upgraded, flow);
    const after = Math.floor(Date.now() / 1000);
    expect(token).toMatchObject({ expires_in: 900, scope: "mcp" });
    expect(token.refresh_token).toBeUndefined();
    expect(grantExpiresAt(env)).toBeGreaterThanOrEqual((before + 900) * 1000);
    expect(grantExpiresAt(env)).toBeLessThanOrEqual((after + 900) * 1000);
  });

  it("keeps a grant never presented while refresh was off until its original expiry, unless the operator deletes its KV keys", async () => {
    const env = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" });
    const flow = await signIn(env);
    const original = await accessToken(env, flow);
    // While refresh is off, the client uses its access token but never refreshes: nothing revokes the grant.
    expect((await postMcp(makeEnv({}, env.kv), original.access_token)).status).toBe(200);
    const reenabled = makeEnv({ REFRESH_TOKEN_TTL_SECONDS: "604800" }, env.kv);
    const response = await refreshAccessToken(reenabled, flow.clientId, original.refresh_token);
    expect(response.status).toBe(200);
    const refreshed = await response.json() as typeof original;

    // The documented revocation: delete the user's grant: and token: keys.
    for (const key of [...env.kv.keys("grant:google%3A109234567890:"), ...env.kv.keys("token:google%3A109234567890:")]) {
      await env.kv.delete(key);
    }
    await expectTokenRejected(await postMcp(reenabled, refreshed.access_token));
    const afterRevocation = await refreshAccessToken(reenabled, flow.clientId, refreshed.refresh_token);
    expect(afterRevocation.status).toBe(400);
    expect(await afterRevocation.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("uses the current groups when redeeming an outstanding authorization code", async () => {
    const env = makeEnv();
    const flow = await signIn(env, { email: ALICE.toUpperCase() });
    const changed = makeEnv({ USER_GROUPS_JSON: JSON.stringify({ [ALICE]: EDITORIAL }) }, env.kv);
    const { access_token } = await accessToken(changed, flow);
    const token = await env.OAUTH_PROVIDER.unwrapToken(access_token);
    expect(token?.grant.props).toMatchObject({ sub: "google:109234567890", userKey: ALICE, groups: EDITORIAL });
    expect(network.tokenRequests).toHaveLength(1);
  });

  it("rejects and revokes an outstanding authorization code after access is removed", async () => {
    const env = makeEnv();
    const flow = await signIn(env);
    expect(env.kv.keys("grant:")).toHaveLength(1);
    const removed = makeEnv({ USER_GROUPS_JSON: undefined }, env.kv);
    const response = await redeemCode(removed, flow);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("token:")).toHaveLength(0);
    const replay = await redeemCode(env, flow);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("rejects and revokes an outstanding grant without a user key", async () => {
    const env = makeEnv();
    const flow = await grantWithProps(env, { sub: "google:109234567890", groups: ANALYTICS });
    const response = await redeemCode(env, flow);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("token:")).toHaveLength(0);
  });

  it("rejects a code even if the provider cannot revoke its grant", async () => {
    const env = makeEnv();
    const flow = await signIn(env);
    const removed = makeEnv({ USER_GROUPS_JSON: undefined }, env.kv);
    vi.spyOn(env.kv, "delete").mockRejectedValueOnce(new Error("KV delete failed"));
    const response = await redeemCode(removed, flow);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(1);
    expect(env.kv.keys("token:")).toHaveLength(0);
    expect(console.warn).toHaveBeenCalled();
  });
});

describe.each([
  ["Google hosted domain", makeEnv, { GOOGLE_ALLOWED_HD: "other.example" }],
  ["Entra tenant", entraEnv, { ENTRA_TENANT_ID: OTHER_TENANT }],
] as const)("%s changes on shared KV", (_, createEnv, tenantSettings) => {
  const updatedSettings = {
    ...tenantSettings,
    USER_GROUPS_JSON: undefined,
    DEFAULT_DOMAIN_GROUPS: EDITORIAL[0],
  };

  it("rejects and revokes an outstanding code from the previous tenant at /token", async () => {
    const env = createEnv();
    const flow = await signIn(env);
    const updated = createEnv(updatedSettings, env.kv);

    const response = await redeemCode(updated, flow);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("token:")).toHaveLength(0);
  });

  it("rejects an access token from the previous tenant at /mcp", async () => {
    const env = createEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    const updated = createEnv(updatedSettings, env.kv);

    await expectInvalidToken(await postMcp(updated, access_token));
    expect(network.refdesk).toHaveLength(0);
  });
});

describe.each([
  ["invalid group list", ["has space"]],
  ["non-array group claim", ENTRA_GROUP],
] as const)("Entra %s under an override", (_, groups) => {
  const defaults = { DEFAULT_DOMAIN_GROUPS: ANALYTICS[0] };
  const override = { ...defaults, USER_GROUPS_JSON: JSON.stringify({ [ENTRA_OID]: EDITORIAL }) };

  it("cannot fall back to domain groups at /token after the override is removed", async () => {
    const env = entraEnv(override);
    const flow = await signIn(env, { groups });
    const fallback = entraEnv(defaults, env.kv);

    const response = await redeemCode(fallback, flow);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(0);
    expect(env.kv.keys("token:")).toHaveLength(0);
  });

  it("cannot fall back to domain groups at /mcp after the override is removed", async () => {
    const env = entraEnv(override);
    const { access_token } = await accessToken(env, await signIn(env, { groups }));
    expect((await postMcp(env, access_token)).status).toBe(200);
    const { payload } = await verifyForwarded(env, network.refdesk[0].headers.get("authorization"));
    expect(payload.groups).toEqual(EDITORIAL);

    const fallback = entraEnv(defaults, env.kv);
    await expectInvalidToken(await postMcp(fallback, access_token));
    expect(network.refdesk).toHaveLength(1);
  });
});

describe("POST /mcp", () => {
  it("forwards only allowlisted headers and a fresh 60-second ES256 JWT that verifies against the Worker JWKS", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    const response = await postMcp(env, access_token, {
      "Mcp-Protocol-Version": "2025-11-25",
      "Mcp-Session-Id": "session-1",
      Cookie: "session=secret",
      "X-Forwarded-For": "203.0.113.7",
      "X-Serverless-Authorization": "Bearer spoofed",
    });
    expect(response.status).toBe(200);
    expect(network.refdesk).toHaveLength(1);
    const [forwarded] = network.refdesk;
    expect(forwarded.url).toBe(`${REFDESK}/mcp`);
    expect(forwarded.method).toBe("POST");
    expect(forwarded.body).toBe(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }));
    expect([...forwarded.headers.keys()].sort()).toEqual(["accept", "authorization", "content-type", "mcp-protocol-version", "mcp-session-id"]);
    expect(forwarded.headers.get("authorization")).not.toContain(access_token);

    const { payload, protectedHeader } = await verifyForwarded(env, forwarded.headers.get("authorization"));
    expect(protectedHeader).toEqual({ alg: "ES256", kid: "refdesk-worker-1", typ: "JWT" });
    expect(Object.keys(payload).sort()).toEqual(["aud", "exp", "groups", "iat", "iss", "sub"]);
    expect(payload).toMatchObject({ iss: ORIGIN, aud: RESOURCE, sub: "google:109234567890", groups: ANALYTICS });
    expect((payload.exp ?? 0) - (payload.iat ?? 0)).toBe(60);
    expect(Math.abs((payload.iat ?? 0) - Date.now() / 1000)).toBeLessThan(5);
  });

  it("mints a new JWT for every request", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const env = makeEnv();
      const { access_token } = await accessToken(env, await signIn(env));
      await postMcp(env, access_token);
      vi.setSystemTime(Date.now() + 30_000);
      await postMcp(env, access_token);
      const [first, second] = await Promise.all(network.refdesk.map((request) => verifyForwarded(env, request.headers.get("authorization"))));
      expect((second.payload.iat ?? 0) - (first.payload.iat ?? 0)).toBe(30);
    } finally {
      vi.useRealTimers();
    }
  });

  it("uses default groups for a verified domain user without a mapping", async () => {
    const env = makeEnv({ DEFAULT_DOMAIN_GROUPS: "group:default/editorial, group:default/analytics" });
    const { access_token } = await accessToken(env, await signIn(env, { email: "bob@acme.example" }));
    await postMcp(env, access_token);
    const { payload } = await verifyForwarded(env, network.refdesk[0].headers.get("authorization"));
    expect(payload.groups).toEqual(["group:default/editorial", "group:default/analytics"]);
  });

  it("passes Entra group IDs through, unless USER_GROUPS_JSON overrides them by object ID", async () => {
    const env = entraEnv();
    await postMcp(env, (await accessToken(env, await signIn(env))).access_token);
    const passThrough = await verifyForwarded(env, network.refdesk[0].headers.get("authorization"));
    expect(passThrough.payload).toMatchObject({ sub: `entra:${ENTRA_OID}`, groups: [ENTRA_GROUP] });

    const overridden = entraEnv({ USER_GROUPS_JSON: JSON.stringify({ [ENTRA_OID.toUpperCase()]: ["group:default/privacy"] }) });
    await postMcp(overridden, (await accessToken(overridden, await signIn(overridden))).access_token);
    const override = await verifyForwarded(overridden, network.refdesk[1].headers.get("authorization"));
    expect(override.payload.groups).toEqual(["group:default/privacy"]);
  });

  it("downgrades and upgrades an existing token using the current per-user groups", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env, { email: ALICE.toUpperCase() }));
    for (const groups of [ANALYTICS.slice(0, 1), [...ANALYTICS, ...EDITORIAL]]) {
      // A settings update creates a new deployment, but the client token and KV persist.
      const changed = makeEnv({ USER_GROUPS_JSON: JSON.stringify({ [ALICE]: groups }) }, env.kv);
      expect((await postMcp(changed, access_token)).status).toBe(200);
      const { payload } = await verifyForwarded(changed, network.refdesk.at(-1)!.headers.get("authorization"));
      expect(payload.groups).toEqual(groups);
    }
    expect(network.tokenRequests).toHaveLength(1);
  });

  it("falls back to the current domain groups when a per-user mapping is removed", async () => {
    const env = makeEnv({ DEFAULT_DOMAIN_GROUPS: ANALYTICS[0] });
    const { access_token } = await accessToken(env, await signIn(env));
    const fallback = makeEnv({ USER_GROUPS_JSON: undefined, DEFAULT_DOMAIN_GROUPS: EDITORIAL[0] }, env.kv);
    expect((await postMcp(fallback, access_token)).status).toBe(200);
    const { payload } = await verifyForwarded(fallback, network.refdesk[0].headers.get("authorization"));
    expect(payload.groups).toEqual(EDITORIAL);
    const changed = makeEnv({ USER_GROUPS_JSON: undefined, DEFAULT_DOMAIN_GROUPS: ANALYTICS[1] }, env.kv);
    expect((await postMcp(changed, access_token)).status).toBe(200);
    const updated = await verifyForwarded(changed, network.refdesk[1].headers.get("authorization"));
    expect(updated.payload.groups).toEqual([ANALYTICS[1]]);
  });

  it("revokes all of the denied Google user's grants without affecting another user's token", async () => {
    const env = makeEnv({ USER_GROUPS_JSON: JSON.stringify({ [ALICE]: ANALYTICS, "bob@acme.example": EDITORIAL }) });
    const alice = (await accessToken(env, await signIn(env))).access_token;
    const secondAlice = (await accessToken(env, await signIn(env))).access_token;
    const bob = (await accessToken(env, await signIn(env, { email: "bob@acme.example", sub: "987654321" }))).access_token;
    expect(env.kv.keys("grant:")).toHaveLength(3);
    const removed = makeEnv({ USER_GROUPS_JSON: JSON.stringify({ "bob@acme.example": EDITORIAL }) }, env.kv);
    // Force paginated listings so revocation must visit both grants.
    const list = env.kv.list.bind(env.kv);
    vi.spyOn(env.kv, "list").mockImplementation((options) => list({ ...options, limit: 1 }));
    await expectInvalidToken(await postMcp(removed, alice));
    expect(env.kv.keys("grant:")).toHaveLength(1);
    expect(env.kv.keys("token:")).toHaveLength(1);
    expect((await postMcp(env, alice)).status).toBe(401);
    expect((await postMcp(env, secondAlice)).status).toBe(401);
    expect(network.refdesk).toHaveLength(0);
    expect((await postMcp(removed, bob)).status).toBe(200);
    const freshAlice = (await accessToken(env, await signIn(env))).access_token;
    expect((await postMcp(env, freshAlice)).status).toBe(200);
  });

  it("falls back to the Entra groups captured under a per-user override", async () => {
    const env = entraEnv({ USER_GROUPS_JSON: JSON.stringify({ [ENTRA_OID]: EDITORIAL }) });
    const { access_token } = await accessToken(env, await signIn(env, { oid: ENTRA_OID.toUpperCase() }));
    const fallback = entraEnv({ DEFAULT_DOMAIN_GROUPS: ANALYTICS[0] }, env.kv);
    expect((await postMcp(fallback, access_token)).status).toBe(200);
    const { payload } = await verifyForwarded(fallback, network.refdesk[0].headers.get("authorization"));
    expect(payload.groups).toEqual([ENTRA_GROUP]);
  });

  it.each([["absent", undefined], ["malformed", ["has space"]]] as const)(
    "denies access when an Entra user's override is removed and their token groups were %s",
    async (_, groups) => {
      const env = entraEnv({ USER_GROUPS_JSON: JSON.stringify({ [ENTRA_OID]: EDITORIAL }) });
      const { access_token } = await accessToken(env, await signIn(env, { groups }));
      await expectInvalidToken(await postMcp(entraEnv({}, env.kv), access_token));
      expect(env.kv.keys("grant:")).toHaveLength(1);
      expect(env.kv.keys("token:")).toHaveLength(1);
      expect(network.refdesk).toHaveLength(0);
    },
  );

  it("leaves a separately authorized Entra session usable after denying another session for the same user", async () => {
    const env = entraEnv({ USER_GROUPS_JSON: JSON.stringify({ [ENTRA_OID]: EDITORIAL }) });
    const denied = await accessToken(env, await signIn(env, { groups: undefined }));
    const allowed = await accessToken(env, await signIn(env));
    const outstanding = await signIn(env, { groups: undefined });
    const removed = entraEnv({}, env.kv);

    await expectInvalidToken(await postMcp(removed, denied.access_token));
    expect(network.refdesk).toHaveLength(0);
    expect((await postMcp(removed, allowed.access_token)).status).toBe(200);
    expect(env.kv.keys("grant:")).toHaveLength(3);

    const response = await redeemCode(removed, outstanding);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    expect(env.kv.keys("grant:")).toHaveLength(2);
    expect((await postMcp(removed, allowed.access_token)).status).toBe(200);
    for (const forwarded of network.refdesk) {
      const { payload } = await verifyForwarded(removed, forwarded.headers.get("authorization"));
      expect(payload.groups).toEqual([ENTRA_GROUP]);
    }
  });

  it("denies access and still revokes other grants when one KV delete fails", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    await accessToken(env, await signIn(env));
    const removed = makeEnv({ USER_GROUPS_JSON: undefined }, env.kv);
    vi.spyOn(env.kv, "delete").mockRejectedValueOnce(new Error("KV delete failed"));
    await expectInvalidToken(await postMcp(removed, access_token));
    expect(env.kv.keys("grant:")).toHaveLength(1);
    expect(env.kv.keys("token:")).toHaveLength(1);
    expect(network.refdesk).toHaveLength(0);
    expect(console.warn).toHaveBeenCalled();
  });

  it("challenges a request without a token", async () => {
    const response = await call(makeEnv(), "/mcp", { method: "POST", body: "{}" });
    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toContain(`resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`);
    expect(network.refdesk).toHaveLength(0);
  });

  it("allows only POST", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    const response = await call(env, "/mcp", { headers: { Authorization: `Bearer ${access_token}` } });
    expect(response.status).toBe(405);
    expect(network.refdesk).toHaveLength(0);
  });

  it("makes a grant without Refdesk identity props sign in again", async () => {
    const env = makeEnv();
    const flow = await grantWithProps(env, { refdeskJwt: "stale" });
    const { access_token } = await accessToken(env, flow, legacyProvider);
    await expectInvalidToken(await postMcp(env, access_token));
    expect(network.refdesk).toHaveLength(0);
  });

  it.each([
    ["a legacy grant without userKey", "google", {}],
    ["a legacy grant without a tenant", "google", { userKey: ALICE, tenant: undefined }],
    ["an Entra key in a Google grant", "google", { userKey: ENTRA_OID }],
    ["a non-normalized Google key", "google", { userKey: ALICE.toUpperCase() }],
    ["IdP groups in a Google grant", "google", { userKey: ALICE, idpGroups: [ENTRA_GROUP] }],
    ["an invalid-claim marker in a Google grant", "google", { userKey: ALICE, idpGroupsInvalid: true }],
    ["a Google key in an Entra grant", "entra", { userKey: ALICE }],
    ["empty Entra IdP groups", "entra", { userKey: ENTRA_OID, idpGroups: [] }],
    ["an invalid Entra IdP group", "entra", { userKey: ENTRA_OID, idpGroups: ["has space"] }],
    ["too many Entra IdP groups", "entra", { userKey: ENTRA_OID, idpGroups: Array.from({ length: 201 }, (_, i) => String(i)) }],
    ["a non-true invalid-claim marker", "entra", { userKey: ENTRA_OID, idpGroupsInvalid: false }],
    ["both Entra IdP groups and an invalid-claim marker", "entra", { userKey: ENTRA_OID, idpGroups: [ENTRA_GROUP], idpGroupsInvalid: true }],
  ] as const)("rejects %s even with domain defaults", async (_, idp, props) => {
    const overrides = { DEFAULT_DOMAIN_GROUPS: EDITORIAL[0] };
    const env = idp === "entra" ? entraEnv(overrides) : makeEnv(overrides);
    const sub = idp === "entra" ? `entra:${ENTRA_OID}` : "google:109234567890";
    const tenant = idp === "entra" ? TENANT : env.GOOGLE_ALLOWED_HD;
    const flow = await grantWithProps(env, { sub, tenant, groups: ANALYTICS, ...props });
    const { access_token } = await accessToken(env, flow, legacyProvider);
    await expectInvalidToken(await postMcp(env, access_token));
    expect(network.refdesk).toHaveLength(0);
  });

  it("answers 502 when Refdesk is unreachable", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    network.refdeskDown = true;
    const response = await postMcp(env, access_token);
    expect(response.status).toBe(502);
    expect(await response.json()).toEqual({ error: "upstream_unavailable" });
  });

  it("answers 502 without following a redirect from Refdesk", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    network.refdeskRedirect = true;
    const response = await postMcp(env, access_token);
    expect(response.status).toBe(502);
    expect(network.refdesk).toHaveLength(1);
    expect(network.refdesk[0].redirect).toBe("manual");
    expect(await response.json()).toEqual({ error: "upstream_unavailable" });
  });

  it("refuses to forward to a non-HTTPS Refdesk origin", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    const plain = makeEnv({ REFDESK_ORIGIN: "http://refdesk.acme.example" }, env.kv);
    const response = await postMcp(plain, access_token);
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: "server_misconfigured" });
    expect(network.refdesk).toHaveLength(0);
  });
});

describe("POST /mcp tool selectors and 2026-07-28 routing", () => {
  const INVALID_SELECTOR = {
    error: "invalid_selector",
    allowed: { read_only: ["true", "false"], toolsets: ["catalog", "metrics", "concepts", "query", "metric_query", "feedback", "questions"] },
  };

  async function signedIn() {
    const env = makeEnv();
    return { env, token: (await accessToken(env, await signIn(env))).access_token };
  }

  async function expectInvalidSelector(response: Response) {
    expect(response.status).toBe(400);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.json()).toEqual(INVALID_SELECTOR);
  }

  it("forwards the 2026-07-28 routing headers Mcp-Method and Mcp-Name", async () => {
    const { env, token } = await signedIn();
    const response = await postMcp(env, token, {
      "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "run_query",
    });
    expect(response.status).toBe(200);
    const [forwarded] = network.refdesk;
    expect(forwarded.headers.get("mcp-method")).toBe("tools/call");
    expect(forwarded.headers.get("mcp-name")).toBe("run_query");
    expect(forwarded.headers.get("mcp-protocol-version")).toBe("2026-07-28");
  });

  it("forwards the selector headers whatever their case", async () => {
    const { env, token } = await signedIn();
    expect((await postMcp(env, token, { "X-MCP-Readonly": "true", "x-mcp-toolsets": "metrics,query" })).status).toBe(200);
    expect((await postMcp(env, token, { "x-Mcp-ReadOnly": "false", "X-MCP-TOOLSETS": "catalog" })).status).toBe(200);
    const [first, second] = network.refdesk;
    expect([...first.headers.keys()].sort()).toEqual([
      "accept", "authorization", "content-type", "x-mcp-readonly", "x-mcp-toolsets",
    ]);
    expect([first.headers.get("x-mcp-readonly"), first.headers.get("x-mcp-toolsets")]).toEqual(["true", "metrics,query"]);
    expect([second.headers.get("x-mcp-readonly"), second.headers.get("x-mcp-toolsets")]).toEqual(["false", "catalog"]);
  });

  it("forwards the query string to a fresh Refdesk URL, without a fragment and without changing the next request", async () => {
    const { env, token } = await signedIn();
    expect((await postMcp(env, token, {}, "/mcp?toolsets=metrics,query&read_only=true#fragment")).status).toBe(200);
    expect((await postMcp(env, token)).status).toBe(200);
    expect((await postMcp(env, token, {}, "/mcp?read_only=false")).status).toBe(200);
    expect(network.refdesk.map((request) => request.url)).toEqual([
      `${REFDESK}/mcp?toolsets=metrics,query&read_only=true`,
      `${REFDESK}/mcp`,
      `${REFDESK}/mcp?read_only=false`,
    ]);
    // The minted JWT's audience stays the canonical resource, whatever the query.
    const { payload } = await verifyForwarded(env, network.refdesk[0].headers.get("authorization"));
    expect(payload.aud).toBe(RESOURCE);
  });

  it.each([
    ["an unknown x-mcp header", { "X-MCP-Exclude-Tools": "run_query" }],
    ["a misspelled selector", { "X-MCP-Read-Only": "true" }],
    ["any other x-mcp header", { "x-mcp-anything": "1" }],
    ["a comma in X-MCP-Readonly", { "X-MCP-Readonly": "true,false" }],
  ])("refuses %s with Refdesk's 400 after authentication, forwarding nothing", async (_, headers) => {
    const { env, token } = await signedIn();
    await expectInvalidSelector(await postMcp(env, token, headers));
    expect(network.refdesk).toHaveLength(0);
  });

  it("refuses a repeated X-MCP-Readonly, which Fetch joins with a comma", async () => {
    const { env, token } = await signedIn();
    await expectInvalidSelector(await postMcp(env, token, [["X-MCP-Readonly", "true"], ["X-MCP-Readonly", "true"]]));
    await expectInvalidSelector(await postMcp(env, token, [["X-MCP-Readonly", "true"], ["x-mcp-readonly", "false"]]));
    expect(network.refdesk).toHaveLength(0);
  });

  it("forwards a repeated X-MCP-Toolsets joined, for Refdesk to refuse", async () => {
    const { env, token } = await signedIn();
    expect((await postMcp(env, token, [["X-MCP-Toolsets", "catalog"], ["X-MCP-Toolsets", "query"]])).status).toBe(200);
    // Refdesk's list grammar allows neither spaces nor duplicates, so it answers this joined value with the same 400.
    expect(network.refdesk[0].headers.get("x-mcp-toolsets")).toBe("catalog, query");
  });

  it("answers an unauthenticated request 401 before judging its selectors", async () => {
    const env = makeEnv();
    for (const token of [undefined, "not-a-token"]) {
      const headers = { "X-MCP-Exclude-Tools": "run_query", "X-MCP-Readonly": "yes,no" };
      const response = await postMcp(env, token, headers, "/mcp?bogus=1");
      expect(response.status).toBe(401);
      expect(response.headers.get("WWW-Authenticate")).toContain("resource_metadata=");
    }
    expect(network.refdesk).toHaveLength(0);
  });

  it("answers a revoked grant 401 before judging its selectors", async () => {
    const { env, token } = await signedIn();
    const removed = makeEnv({ USER_GROUPS_JSON: JSON.stringify({}) }, env.kv);
    await expectInvalidToken(await postMcp(removed, token, { "X-MCP-Exclude-Tools": "run_query" }));
    expect(network.refdesk).toHaveLength(0);
  });
});

describe("FORWARD_REQUESTER_EMAIL", () => {
  const BASE_CLAIMS = ["aud", "exp", "groups", "iat", "iss", "sub"];

  async function forwardedPayload(env: Env, claims: Record<string, unknown> = {}) {
    const before = network.refdesk.length;
    expect((await postMcp(env, (await accessToken(env, await signIn(env, claims))).access_token)).status).toBe(200);
    expect(network.refdesk).toHaveLength(before + 1);
    return (await verifyForwarded(env, network.refdesk[before].headers.get("authorization"))).payload;
  }

  it.each([undefined, "", "false"])("forwards no email claim when set to %j", async (value) => {
    const payload = await forwardedPayload(makeEnv({ FORWARD_REQUESTER_EMAIL: value }));
    expect(Object.keys(payload).sort()).toEqual(BASE_CLAIMS);
  });

  it("adds the email Google verified at sign-in, lowercased, with a Boolean email_verified", async () => {
    const payload = await forwardedPayload(makeEnv({ FORWARD_REQUESTER_EMAIL: "true" }), { email: ALICE.toUpperCase() });
    expect(Object.keys(payload).sort()).toEqual([...BASE_CLAIMS, "email", "email_verified"].sort());
    expect(payload).toMatchObject({ sub: "google:109234567890", groups: ANALYTICS, email: ALICE, email_verified: true });
  });

  it("never forwards an email for Entra, whose email claims are not verified", async () => {
    const env = entraEnv({ FORWARD_REQUESTER_EMAIL: "true" });
    const payload = await forwardedPayload(env, { email: ALICE, email_verified: true, preferred_username: ALICE });
    expect(Object.keys(payload).sort()).toEqual(BASE_CLAIMS);
    expect(JSON.stringify(payload)).not.toContain(ALICE);
  });

  it("applies to an existing grant from its next request, without a new sign-in", async () => {
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    for (const [value, email] of [["true", ALICE], ["false", undefined]] as const) {
      // A settings update creates a new deployment; the client token and KV persist.
      const changed = makeEnv({ FORWARD_REQUESTER_EMAIL: value }, env.kv);
      expect((await postMcp(changed, access_token)).status).toBe(200);
      const { payload } = await verifyForwarded(changed, network.refdesk.at(-1)!.headers.get("authorization"));
      expect(payload.email).toBe(email);
      expect(payload.email_verified).toBe(email ? true : undefined);
    }
    expect(network.tokenRequests).toHaveLength(1);
  });

  it("tells the user on the consent page only when the email is forwarded", async () => {
    const notice = "Refdesk receives your account ID, access groups and verified email address. Your email may be recorded with feedback you choose to send.";
    const on = await openConsent(makeEnv({ FORWARD_REQUESTER_EMAIL: "true" }), new Browser());
    expect(on.html).toContain(notice);
    for (const env of [makeEnv(), makeEnv({ FORWARD_REQUESTER_EMAIL: "false" }), entraEnv({ FORWARD_REQUESTER_EMAIL: "true" })]) {
      const { html } = await openConsent(env, new Browser());
      expect(html).toContain("Refdesk receives your account ID and access groups.</p>");
      expect(html).not.toContain("email");
    }
  });
});

describe("configuration", () => {
  const otherKey = async () => exportJWK((await generateKeyPair("ES256", { extractable: true })).privateKey);

  it.each(["-1", "abc", "2592001", "3.5", "1", "59", "60", "900", "959", " 86400", "86400 ", "86400\n", "86400s", "1e5", "true", true, false, 604800])(
    "fails closed on invalid REFRESH_TOKEN_TTL_SECONDS %j", async (setting) => {
      const env = Object.assign(makeEnv(), { REFRESH_TOKEN_TTL_SECONDS: setting });
      const response = await call(env, "/.well-known/oauth-authorization-server");
      expect(response.status).toBe(500);
      expect(await response.json()).toEqual({ error: "server_misconfigured" });
      expect(console.error).toHaveBeenCalledWith(
        "Refdesk OAuth Worker is misconfigured:", expect.stringContaining("REFRESH_TOKEN_TTL_SECONDS"),
      );
    },
  );

  it.each<[string, () => Promise<Settings>]>([
    ["a missing IDP_PROVIDER", async () => ({ IDP_PROVIDER: undefined })],
    ["an unknown IDP_PROVIDER", async () => ({ IDP_PROVIDER: "github" })],
    ["Google without GOOGLE_ALLOWED_HD", async () => ({ GOOGLE_ALLOWED_HD: "" })],
    ["Entra with the common tenant", async () => ({ IDP_PROVIDER: "entra", ENTRA_TENANT_ID: "common", USER_GROUPS_JSON: undefined })],
    ["Entra with the organizations tenant", async () => ({ IDP_PROVIDER: "entra", ENTRA_TENANT_ID: "organizations", USER_GROUPS_JSON: undefined })],
    ["Entra with the consumer tenant", async () => ({ IDP_PROVIDER: "entra", ENTRA_TENANT_ID: "9188040d-6c67-4c5b-b112-36a304b66dad", USER_GROUPS_JSON: undefined })],
    ["a missing client secret", async () => ({ OIDC_CLIENT_SECRET: undefined })],
    ["a non-canonical REFDESK_AUDIENCE", async () => ({ REFDESK_AUDIENCE: "https://MCP.acme.example/mcp" })],
    ["a REFDESK_AUDIENCE outside /mcp", async () => ({ REFDESK_AUDIENCE: `${ORIGIN}/other` })],
    ["a REFDESK_ORIGIN with a path", async () => ({ REFDESK_ORIGIN: `${REFDESK}/api` })],
    ["malformed USER_GROUPS_JSON", async () => ({ USER_GROUPS_JSON: "{" })],
    ["USER_GROUPS_JSON with an empty group list", async () => ({ USER_GROUPS_JSON: JSON.stringify({ "alice@acme.example": [] }) })],
    ["USER_GROUPS_JSON listing a user twice", async () => ({ USER_GROUPS_JSON: JSON.stringify({ "alice@acme.example": ANALYTICS, "ALICE@acme.example": ANALYTICS }) })],
    ["Entra USER_GROUPS_JSON keyed by email", async () => ({ IDP_PROVIDER: "entra", ENTRA_TENANT_ID: TENANT })],
    ["DEFAULT_DOMAIN_GROUPS with an empty entry", async () => ({ DEFAULT_DOMAIN_GROUPS: "group:default/a,,group:default/b" })],
    ["FORWARD_REQUESTER_EMAIL in another case", async () => ({ FORWARD_REQUESTER_EMAIL: "TRUE" })],
    ["FORWARD_REQUESTER_EMAIL set to yes", async () => ({ FORWARD_REQUESTER_EMAIL: "yes" })],
    ["DISABLE_DCR in another case", async () => ({ DISABLE_DCR: "TRUE" })],
    ["DISABLE_DCR set to 1", async () => ({ DISABLE_DCR: "1" })],
    ["ALLOWED_REDIRECT_HOSTS with a scheme", async () => ({ ALLOWED_REDIRECT_HOSTS: "https://client.example" })],
    ["ALLOWED_REDIRECT_HOSTS with a port", async () => ({ ALLOWED_REDIRECT_HOSTS: "client.example:443" })],
    ["ALLOWED_REDIRECT_HOSTS with a path", async () => ({ ALLOWED_REDIRECT_HOSTS: "client.example/callback" })],
    ["ALLOWED_REDIRECT_HOSTS with a wildcard", async () => ({ ALLOWED_REDIRECT_HOSTS: "*.client.example" })],
    ["ALLOWED_REDIRECT_HOSTS with an empty entry", async () => ({ ALLOWED_REDIRECT_HOSTS: "client.example,,app.example" })],
    ["a public signing JWK", async () => ({ REFDESK_SIGNING_PRIVATE_JWK: JSON.stringify({ ...workerPrivateJwk, d: undefined }) })],
    ["a signing JWK without kid", async () => ({ REFDESK_SIGNING_PRIVATE_JWK: JSON.stringify({ ...workerPrivateJwk, kid: undefined }) })],
    ["a signing JWK whose public half does not match", async () => ({ REFDESK_SIGNING_PRIVATE_JWK: JSON.stringify({ ...(await otherKey()), x: workerPrivateJwk.x, y: workerPrivateJwk.y, kid: "k" }) })],
    ["an RS256 signing JWK", async () => ({ REFDESK_SIGNING_PRIVATE_JWK: JSON.stringify({ ...idpPublicJwk, kid: "k" }) })],
  ])("fails closed on %s", async (_, overrides) => {
    const env = makeEnv(await overrides());
    for (const path of ["/.well-known/jwks.json", "/authorize", "/.well-known/oauth-authorization-server"]) {
      const response = await call(env, path);
      expect(response.status).toBe(500);
      const body = await response.text();
      expect(body).toBe(JSON.stringify({ error: "server_misconfigured" }));
    }
    expect(console.error).toHaveBeenCalledWith("Refdesk OAuth Worker is misconfigured:", expect.any(String));
    const logged = JSON.stringify(vi.mocked(console.error).mock.calls);
    expect(logged).not.toContain(OIDC_CLIENT_SECRET);
    expect(logged).not.toContain(String(workerPrivateJwk.d));
  });
});

describe("Client ID Metadata Documents", () => {
  const strictlyPublic = () => vi.stubGlobal("Cloudflare", { compatibilityFlags: { global_fetch_strictly_public: true } });

  async function openCimdConsent(env: Env, browser: Browser) {
    const verifier = base64url.encode(crypto.getRandomValues(new Uint8Array(32)));
    const response = await call(env, `/authorize?${await authorizeQuery(CIMD_CLIENT, verifier)}`, {}, browser);
    const html = await response.text();
    return { response, html, handle: /name="handle" value="([^"]+)"/.exec(html)?.[1] ?? "", clientId: CIMD_CLIENT, verifier };
  }

  async function expectCimdError(response: Response, body?: string) {
    expect(response.status).toBe(400);
    expect(response.headers.get("Location")).toBeNull();
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(body ?? await response.text()).toBe(CIMD_ERROR);
  }

  it("is advertised beside dynamic registration when the strictly-public fetch flag is set", async () => {
    strictlyPublic();
    const metadata = await (await call(makeEnv(), "/.well-known/oauth-authorization-server")).json();
    expect(metadata).toMatchObject({ client_id_metadata_document_supported: true, registration_endpoint: `${ORIGIN}/register` });
  });

  it("shows the document's domain at consent and signs the user in, keeping no copy in KV", async () => {
    strictlyPublic();
    const env = makeEnv();
    const browser = new Browser();
    const consent = await openCimdConsent(env, browser);
    expect(consent.response.status).toBe(200);
    expect(consent.html).toContain("<h1>Allow Example CIMD app to use Refdesk as you?</h1>");
    expect(consent.html).toContain(
      "<p>Its name is not verified. Its details come from <strong>app.example</strong>. Access will be sent to <strong>client.example</strong>.</p>",
    );
    const approved = await submit(env, browser, consent.handle);
    expect(approved.status).toBe(303);
    const upstream = new URL(approved.headers.get("Location") ?? "");
    const response = await callback(env, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
    const { access_token } = await accessToken(env, { ...consent, response });
    expect((await postMcp(env, access_token)).status).toBe(200);
    expect(network.cimdRequests).toBeGreaterThan(0);
    expect(env.kv.keys("cimd:")).toEqual([]);
  });

  it("answers a document that cannot be fetched with the clean error page at parseAuthRequest", async () => {
    strictlyPublic();
    network.cimdServedBeforeOutage = 0;
    const { response, html } = await openCimdConsent(makeEnv(), new Browser());
    expect(network.cimdRequests).toBe(1);
    await expectCimdError(response, html);
  });

  it("answers a document that fails when describeConsent fetches it again with the clean error page", async () => {
    strictlyPublic();
    network.cimdServedBeforeOutage = 1; // parseAuthRequest gets it; Node has no Cache API, so describeConsent refetches
    const { response, html } = await openCimdConsent(makeEnv(), new Browser());
    expect(network.cimdRequests).toBe(2);
    await expectCimdError(response, html);
  });

  it("answers a CimdFetchError from approveConsent with the clean error page", async () => {
    strictlyPublic();
    const env = makeEnv();
    const browser = new Browser();
    const { handle } = await openCimdConsent(env, browser);
    vi.spyOn(env.OAUTH_PROVIDER, "approveConsent").mockRejectedValueOnce(new CimdFetchError(CIMD_CLIENT, new Error("HTTP 503")));
    await expectCimdError(await submit(env, browser, handle));
  });

  it("answers a document that fails at completeAuthorization with the clean error page and issues no grant", async () => {
    strictlyPublic();
    const env = makeEnv();
    const browser = new Browser();
    const { handle } = await openCimdConsent(env, browser);
    const upstream = new URL((await submit(env, browser, handle)).headers.get("Location") ?? "");
    network.cimdServedBeforeOutage = network.cimdRequests;
    const response = await callback(env, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
    await expectCimdError(response);
    expect(response.headers.getSetCookie()).toEqual([expect.stringMatching(/^__Host-oauth-upstream-[0-9a-f]{16}=;.*Max-Age=0/)]);
    expect(env.kv.keys("grant:")).toEqual([]);
  });

  /** Consent and approve as the CIMD client; returns the browser and the identity provider URL it was sent to. */
  async function startCimdSignIn(env: Env) {
    const browser = new Browser();
    const { handle } = await openCimdConsent(env, browser);
    return { browser, upstream: new URL((await submit(env, browser, handle)).headers.get("Location") ?? "") };
  }

  it("answers redirect URIs rotated during sign-in with a restart page, clears the sign-in cookie and issues no grant", async () => {
    strictlyPublic();
    const env = makeEnv();
    const { browser, upstream } = await startCimdSignIn(env);
    const fetched = network.cimdRequests;
    // The operator rotates the redirect URI while the user is at the identity provider; the document still validates.
    network.cimdDocument = { ...CIMD_DOCUMENT, redirect_uris: ["https://client.example/rotated-callback"] };
    const response = await callback(env, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
    expect(network.cimdRequests).toBeGreaterThan(fetched); // completeAuthorization read the revised document
    expect(response.status).toBe(400);
    expect(response.headers.get("Location")).toBeNull();
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.text()).toBe("This app's registration changed while you were signing in. Start again from your app.\n");
    expect(response.headers.getSetCookie()).toEqual([expect.stringMatching(/^__Host-oauth-upstream-[0-9a-f]{16}=;.*Max-Age=0/)]);
    expect(browser.cookies.size).toBe(0);
    expect(env.kv.keys("grant:")).toEqual([]);
    expect(console.warn).toHaveBeenCalledWith("OAuth client registration changed during sign-in:", expect.stringContaining("Invalid redirect URI"));
  });

  it("rethrows any other completeAuthorization failure, so it stays a distinct Worker error", async () => {
    strictlyPublic();
    const env = makeEnv();
    const { browser, upstream } = await startCimdSignIn(env);
    vi.spyOn(env.OAUTH_PROVIDER, "completeAuthorization").mockRejectedValueOnce(new Error("KV unavailable"));
    await expect(
      callback(env, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" }),
    ).rejects.toThrow("KV unavailable");
    expect(console.warn).not.toHaveBeenCalledWith("OAuth client registration changed during sign-in:", expect.anything());
    expect(env.kv.keys("grant:")).toEqual([]);
  });

  it("is off without the flag: metadata says so and a URL client_id is an unknown client", async () => {
    const env = makeEnv();
    const metadata = await (await call(env, "/.well-known/oauth-authorization-server")).json();
    expect(metadata).toMatchObject({ client_id_metadata_document_supported: false, registration_endpoint: `${ORIGIN}/register` });
    const consent = await call(env, `/authorize?${await authorizeQuery(CIMD_CLIENT, "verifier")}`);
    expect(consent.status).toBe(400);
    expect(await consent.text()).toBe("This authorization request is invalid.\n");
    const token = await call(env, "/token", {
      method: "POST",
      body: new URLSearchParams({ grant_type: "authorization_code", code: "x", redirect_uri: CLIENT_REDIRECT, client_id: CIMD_CLIENT, code_verifier: "v" }),
    });
    expect(token.status).toBe(401);
    expect(await token.json()).toMatchObject({ error: "invalid_client" });
    expect(network.cimdRequests).toBe(0);
  });

  it("leaves dynamic registration unchanged with the flag set", async () => {
    strictlyPublic();
    const env = makeEnv();
    const { access_token } = await accessToken(env, await signIn(env));
    expect((await postMcp(env, access_token)).status).toBe(200);
    expect(network.cimdRequests).toBe(0);
  });
});

const REDIRECT_REFUSED = "This app's redirect address is not allowed on this Refdesk server. Ask your administrator.\n";
const cimdOn = () => vi.stubGlobal("Cloudflare", { compatibilityFlags: { global_fetch_strictly_public: true } });

function register(env: Env, redirectUris: string[]) {
  return call(env, "/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ redirect_uris: redirectUris, client_name: "Example MCP client", token_endpoint_auth_method: "none" }),
  });
}

/** Sign in as an existing client: consent, approve and finish at the callback. */
async function signInAs(env: Env, clientId: string) {
  const browser = new Browser();
  const verifier = base64url.encode(crypto.getRandomValues(new Uint8Array(32)));
  const consent = await call(env, `/authorize?${await authorizeQuery(clientId, verifier)}`, {}, browser);
  expect(consent.status).toBe(200);
  const handle = /name="handle" value="([^"]+)"/.exec(await consent.text())?.[1] ?? "";
  const approved = await submit(env, browser, handle);
  expect(approved.status).toBe(303);
  const upstream = new URL(approved.headers.get("Location") ?? "");
  const response = await callback(env, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
  return { response, clientId, verifier };
}

async function expectRedirectRefused(response: Response) {
  expect(response.status).toBe(400);
  expect(response.headers.get("Location")).toBeNull();
  expect(response.headers.get("Cache-Control")).toBe("no-store");
  expect(await response.text()).toBe(REDIRECT_REFUSED);
}

describe("consent page details", () => {
  it("shows a registered client's full escaped redirect URI and ID, with an unverified-app warning", async () => {
    const env = makeEnv();
    const redirect = `${CLIENT_REDIRECT}?tenant=acme&step=1`;
    const registered = await register(env, [redirect]);
    expect(registered.status).toBe(201);
    const { client_id: clientId } = (await registered.json()) as { client_id: string };
    const query = await authorizeQuery(clientId, "verifier");
    query.set("redirect_uri", redirect);
    const html = await (await call(env, `/authorize?${query}`, {}, new Browser())).text();
    expect(html).toContain(
      `<dt>Full address that receives access</dt><dd><code>${CLIENT_REDIRECT}?tenant=acme&#38;step=1</code></dd>`,
    );
    expect(html).toContain(`<dt>App ID</dt><dd><code>${clientId}</code></dd>`);
    expect(html).toContain(
      "<p><strong>This app is not verified.</strong> Any app can register itself here under any name. Continue only if you just started connecting from it and recognize the address below.</p>",
    );
    expect(html).toContain("Access will be sent to <strong>client.example</strong>.");
  });

  it("shows a CIMD client's URL as its ID, without the unverified-app warning", async () => {
    cimdOn();
    const html = await (await call(makeEnv(), `/authorize?${await authorizeQuery(CIMD_CLIENT, "verifier")}`, {}, new Browser())).text();
    expect(html).toContain(`<dt>App ID</dt><dd><code>${CIMD_CLIENT}</code></dd>`);
    expect(html).toContain(`<dd><code>${CLIENT_REDIRECT}</code></dd>`);
    expect(html).not.toContain("This app is not verified.");
  });

  /** The consent page for a client registered with `redirect` alone, signing in with it. */
  async function consentFor(env: Env, redirect: string, clientId?: string) {
    if (clientId === undefined) {
      const registered = await register(env, [redirect]);
      expect(registered.status).toBe(201);
      clientId = ((await registered.json()) as { client_id: string }).client_id;
    }
    const query = await authorizeQuery(clientId, "verifier");
    query.set("redirect_uri", redirect);
    const response = await call(env, `/authorize?${query}`, {}, new Browser());
    expect(response.status).toBe(200);
    return response.text();
  }

  it.each([
    ["a bidi override in the path and query", "https://client.example/‮moc.elgoog.stnuocca//:sptth?next=‮evil",
      "https://client.example/%E2%80%AEmoc.elgoog.stnuocca//:sptth?next=%E2%80%AEevil"],
    ["a Cyrillic look-alike letter in the path", "https://client.example/аcme-bucket/cb",
      "https://client.example/%D0%B0cme-bucket/cb"],
  ])("prints the redirect URI as percent-encoded ASCII with %s", async (_, redirect, printed) => {
    const html = await consentFor(makeEnv(), redirect);
    expect(html).toContain(`<dt>Full address that receives access</dt><dd><code>${printed}</code></dd>`);
    expect(html).not.toMatch(/[\u0080-￿]/u);
  });

  it("registers a redirect URI of 2,048 characters and refuses a longer one", async () => {
    const env = makeEnv();
    const exactly = `${CLIENT_REDIRECT}?pad=${"a".repeat(2048 - CLIENT_REDIRECT.length - 5)}`;
    expect(exactly).toHaveLength(2048);
    expect((await register(env, [exactly])).status).toBe(201);
    const response = await register(env, [CLIENT_REDIRECT, `${exactly}a`]);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_redirect_uri" });
    expect(env.kv.keys("client:")).toHaveLength(1);
  });

  /** A redirect URI with a Cyrillic path whose percent-encoded form (`а` is `%D0%B0`) is exactly 2,048 characters. */
  function unicodeRedirectOf2048() {
    const base = `${CLIENT_REDIRECT}/`;
    const letters = Math.floor((2048 - base.length) / 6);
    const redirect = `${base}${"x".repeat(2048 - base.length - 6 * letters)}${"а".repeat(letters)}`;
    expect(new URL(redirect).href).toHaveLength(2048);
    return redirect;
  }

  it("registers a Unicode redirect URI of 2,048 percent-encoded characters and prints it whole", async () => {
    const redirect = unicodeRedirectOf2048();
    const html = await consentFor(makeEnv(), redirect);
    const printed = /<dt>Full address that receives access<\/dt><dd><code>([^<]*)<\/code><\/dd>/.exec(html)?.[1] ?? "";
    expect(printed).toBe(new URL(redirect).href);
    expect(printed).not.toContain("…");
  });

  it("refuses a Unicode redirect URI under 2,048 characters as written but longer percent-encoded", async () => {
    const env = makeEnv();
    const redirect = `${unicodeRedirectOf2048()}а`;
    expect(redirect.length).toBeLessThan(2048);
    expect(new URL(redirect).href).toHaveLength(2054);
    const response = await register(env, [redirect]);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_redirect_uri" });
    expect(env.kv.keys("client:")).toHaveLength(0);
  });

  it("refuses a loopback redirect URI that a port at /authorize pushes past 2,048 characters", async () => {
    const env = makeEnv();
    const base = "http://127.0.0.1/callback?pad=";
    const registered = `${base}${"a".repeat(2048 - base.length)}`;
    expect(registered).toHaveLength(2048);
    const response = await register(env, [registered]);
    expect(response.status).toBe(201);
    const { client_id: clientId } = (await response.json()) as { client_id: string };
    // As registered, the consent page prints it whole.
    const html = await consentFor(env, registered, clientId);
    expect(html).toContain(`<dd><code>${registered}</code></dd>`);
    // RFC 8252 lets a loopback client pick any port, which the provider accepts: 2,054 characters is refused.
    const withPort = registered.replace("http://127.0.0.1/", "http://127.0.0.1:54321/");
    const query = await authorizeQuery(clientId, "verifier");
    query.set("redirect_uri", withPort);
    const refused = await call(env, `/authorize?${query}`, {}, new Browser());
    await expectRedirectRefused(refused);
    // A port that keeps it within 2,048 characters still signs in.
    const shorter = `${base}${"a".repeat(2048 - base.length - 6)}`;
    const { client_id: shortId } = (await (await register(env, [shorter])).json()) as { client_id: string };
    const shortHtml = await consentFor(env, shorter.replace("http://127.0.0.1/", "http://127.0.0.1:54321/"), shortId);
    expect(shortHtml).toContain(`<dd><code>${shorter.replace("http://127.0.0.1/", "http://127.0.0.1:54321/")}</code></dd>`);
  });

  it("refuses a longer redirect URI that a client registered another way, never printing it cut", async () => {
    const env = makeEnv();
    await call(env, "/.well-known/jwks.json"); // a Worker route: the provider attaches OAUTH_PROVIDER to the env
    const long = `${CLIENT_REDIRECT}?pad=${"a".repeat(20_000)}`;
    const { clientId } = await env.OAUTH_PROVIDER.createClient({
      redirectUris: [long], clientName: "Administrator-registered app", tokenEndpointAuthMethod: "none",
    });
    const query = await authorizeQuery(clientId, "verifier");
    query.set("redirect_uri", long);
    await expectRedirectRefused(await call(env, `/authorize?${query}`, {}, new Browser()));
  });

  it("refuses an overlong callback on authorization errors without redirecting, while allowing a 2,048-character one", async () => {
    const env = makeEnv();
    const base = "http://127.0.0.1/callback?pad=";
    const boundary = `${base}${"a".repeat(2048 - base.length)}`;
    expect(boundary).toHaveLength(2048);
    const { client_id: clientId } = (await (await register(env, [boundary])).json()) as { client_id: string };

    // A dynamic port pushes the requested callback over 2,048 chars; even with missing PKCE, answer 400 locally.
    const overlong = await authorizeQuery(clientId, "verifier");
    overlong.set("redirect_uri", boundary.replace("http://127.0.0.1/", "http://127.0.0.1:54321/"));
    overlong.delete("code_challenge");
    overlong.delete("code_challenge_method");
    await expectRedirectRefused(await call(env, `/authorize?${overlong}`, {}, new Browser()));

    // A valid 2,048-char callback still receives the 302 OAuth error redirect, even though error params make Location longer.
    const validBoundary = await authorizeQuery(clientId, "verifier");
    validBoundary.set("redirect_uri", boundary);
    validBoundary.delete("code_challenge");
    validBoundary.delete("code_challenge_method");
    const response = await call(env, `/authorize?${validBoundary}`, {}, new Browser());
    expect(response.status).toBe(302);
    const location = response.headers.get("Location") ?? "";
    expect(location.length).toBeGreaterThan(2048);
    expect(new URL(location).searchParams.get("error")).toBe("invalid_request");
  });

  it("says a registered client's name was never checked once DCR is off", async () => {
    const env = makeEnv();
    const clientId = await registerClient(env);
    const off = makeEnv({ DISABLE_DCR: "true" }, env.kv);
    const html = await (await call(off, `/authorize?${await authorizeQuery(clientId, "verifier")}`, {}, new Browser())).text();
    expect(html).toContain(
      "<p><strong>This app is not verified.</strong> Its name was chosen when it was registered and was never checked.",
    );
    expect(html).not.toContain("Any app can register itself");
  });
});

describe("DISABLE_DCR", () => {
  it.each([undefined, "", "false"])("keeps Dynamic Client Registration when set to %j", async (value) => {
    const env = makeEnv({ DISABLE_DCR: value });
    const metadata = await (await call(env, "/.well-known/oauth-authorization-server")).json();
    expect(metadata).toMatchObject({ registration_endpoint: `${ORIGIN}/register` });
    await registerClient(env);
  });

  it('"true" stops advertising and serving /register', async () => {
    const env = makeEnv({ DISABLE_DCR: "true" });
    const metadata = (await (await call(env, "/.well-known/oauth-authorization-server")).json()) as Record<string, unknown>;
    expect(metadata).not.toHaveProperty("registration_endpoint");
    expect((await register(env, [CLIENT_REDIRECT])).status).toBe(404);
    expect((await call(env, "/register")).status).toBe(404);
    expect(env.kv.keys("client:")).toEqual([]);
  });

  it("keeps clients registered before it, pre-registered clients and CIMD clients signing in", async () => {
    cimdOn();
    const env = makeEnv();
    const earlier = await registerClient(env);
    const off = makeEnv({ DISABLE_DCR: "true" }, env.kv);
    await call(off, "/.well-known/jwks.json"); // a Worker route: the provider attaches OAUTH_PROVIDER to the env
    const preRegistered = await off.OAUTH_PROVIDER.createClient({
      redirectUris: [CLIENT_REDIRECT], clientName: "Administrator-registered app", tokenEndpointAuthMethod: "none",
    });
    for (const clientId of [earlier, preRegistered.clientId, CIMD_CLIENT]) {
      const { access_token } = await accessToken(off, await signInAs(off, clientId));
      expect((await postMcp(off, access_token)).status).toBe(200);
    }
  });
});

describe("ALLOWED_REDIRECT_HOSTS", () => {
  it.each([undefined, "", " "])("allows any redirect host when set to %j", async (value) => {
    expect((await register(makeEnv({ ALLOWED_REDIRECT_HOSTS: value }), ["https://anywhere.example/callback"])).status).toBe(201);
  });

  it.each([
    ["another host", ["https://evil.example/callback"]],
    ["a subdomain of an allowed host", ["https://sub.client.example/callback"]],
    ["a host that only starts with an allowed one", ["https://client.example.evil.example/callback"]],
    ["one disallowed URI beside an allowed one", [CLIENT_REDIRECT, "https://evil.example/callback"]],
    ["a loopback host it does not list", ["http://127.0.0.1:33418/callback"]],
    ["plain http to an allowed host beside https", [CLIENT_REDIRECT, "http://client.example/callback"]],
  ])("refuses to register %s", async (_, uris) => {
    const env = makeEnv({ ALLOWED_REDIRECT_HOSTS: "client.example, localhost" });
    const response = await register(env, uris);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_redirect_uri" });
    expect(env.kv.keys("client:")).toEqual([]);
  });

  it.each([
    ["a custom scheme on an allowed host alone", ["myapp://client.example/cb"]],
    ["only a private-use redirect URI", ["cursor://anysphere.cursor-mcp/oauth/callback"]],
  ])("refuses to register %s, which could never receive a code", async (_, uris) => {
    // The provider refuses a client without an https or loopback http redirect URI before the allowlist is asked.
    const env = makeEnv({ ALLOWED_REDIRECT_HOSTS: "client.example, localhost" });
    const response = await register(env, uris);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_client_metadata" });
    expect(env.kv.keys("client:")).toEqual([]);
  });

  it("registers a Cursor-style client whose private-use callback sits beside an allowed https one", async () => {
    const env = makeEnv({ ALLOWED_REDIRECT_HOSTS: "client.example, localhost" });
    const response = await register(env, [CLIENT_REDIRECT, "cursor://anysphere.cursor-mcp/oauth/callback"]);
    expect(response.status).toBe(201);
    const { client_id: clientId } = (await response.json()) as { client_id: string };
    const { access_token } = await accessToken(env, await signInAs(env, clientId));
    expect((await postMcp(env, access_token)).status).toBe(200);
  });

  it("never shows consent for a custom-scheme redirect on an allowed host", async () => {
    const env = makeEnv({ ALLOWED_REDIRECT_HOSTS: "client.example" });
    const registered = await register(env, [CLIENT_REDIRECT, "myapp://client.example/cb"]);
    expect(registered.status).toBe(201);
    const { client_id: clientId } = (await registered.json()) as { client_id: string };
    const query = await authorizeQuery(clientId, "verifier");
    query.set("redirect_uri", "myapp://client.example/cb");
    const response = await call(env, `/authorize?${query}`, {}, new Browser());
    expect(response.status).toBe(400);
    expect(response.headers.get("Location")).toBeNull();
    expect(await response.text()).not.toContain('name="handle"');
  });

  it("registers listed hosts, matched without case, and signs in a client on one", async () => {
    const env = makeEnv({ ALLOWED_REDIRECT_HOSTS: "Client.Example,localhost,127.0.0.1" });
    expect((await register(env, ["http://localhost:33418/callback", "http://127.0.0.1:33418/callback"])).status).toBe(201);
    const { access_token } = await accessToken(env, await signIn(env));
    expect((await postMcp(env, access_token)).status).toBe(200);
  });

  it("refuses at /authorize a client registered before the restriction, and never redirects to it", async () => {
    const env = makeEnv();
    const clientId = await registerClient(env);
    const restricted = makeEnv({ ALLOWED_REDIRECT_HOSTS: "other.example" }, env.kv);
    const response = await call(restricted, `/authorize?${await authorizeQuery(clientId, "verifier")}`, {}, new Browser());
    expect(response.headers.getSetCookie()).toEqual([]);
    await expectRedirectRefused(response);
    // An invalid request from it, which an allowed client gets back at its redirect URI, is answered here instead.
    const invalid = await authorizeQuery(clientId, "verifier");
    invalid.delete("code_challenge");
    invalid.delete("code_challenge_method");
    await expectRedirectRefused(await call(restricted, `/authorize?${invalid}`));
  });

  it("refuses a CIMD client whose document lists a redirect on another host", async () => {
    cimdOn();
    const env = makeEnv({ ALLOWED_REDIRECT_HOSTS: "other.example" });
    await expectRedirectRefused(await call(env, `/authorize?${await authorizeQuery(CIMD_CLIENT, "verifier")}`));
  });

  it.each(["approve", "deny"])("refuses a consent %s once the host is no longer allowed", async (decision) => {
    const env = makeEnv();
    const browser = new Browser();
    const { handle } = await openConsent(env, browser);
    const restricted = makeEnv({ ALLOWED_REDIRECT_HOSTS: "other.example" }, env.kv);
    await expectRedirectRefused(await submit(restricted, browser, handle, decision));
  });

  it("refuses the callback, before any code exchange or grant, once the host is no longer allowed", async () => {
    const env = makeEnv();
    const { browser, upstream } = await startSignIn(env);
    const restricted = makeEnv({ ALLOWED_REDIRECT_HOSTS: "other.example" }, env.kv);
    const response = await callback(restricted, browser, { code: network.issueCode(upstream), state: upstream.searchParams.get("state") ?? "" });
    await expectRedirectRefused(response);
    expect(network.tokenRequests).toHaveLength(0);
    expect(env.kv.keys("grant:")).toEqual([]);
  });
});
