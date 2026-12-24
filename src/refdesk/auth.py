"""Static Bearer-key and optional OIDC JWT authentication for refdesk.

`REFDESK_KEYS` (Secret Manager JSON) maps each connector name to its key, optionally with groups:
    Simple:         {"claude_ai": "<token>"}
    Differentiated: {"claude_editorial": {"key": "<token>", "groups": ["group:default/editorial"]},
                     "claude_privacy":   {"key": "<token>", "groups": ["group:default/analytics", "group:default/privacy"]}}

Static keys identify connectors. OAuth identifies individual users by a salted hash of the issuer and the configured
subject claim (`sub`, or Entra's `oid`). OAuth discovery and challenges are enabled only when OAuth is configured.
With OAuth configured, only OAuth tokens are accepted unless `auth.allow_static_keys_with_oauth: true` also enables
the static keys.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import jwt
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import URL
from starlette.responses import JSONResponse

from refdesk import __version__
from refdesk.config import GatewayConfig
from refdesk.feedback import is_valid_requester_email
from refdesk.mcp_common import SelectorError, invalid_selector_body, parse_selectors
from refdesk.telemetry import (
    current_actor_groups,
    current_actor_id,
    current_client,
    current_requester_email,
    current_visible_tools,
)

MCP_PATH = "/mcp"
_METADATA_PATH = "/.well-known/oauth-protected-resource"
_DEFAULT_ALGORITHMS = ("RS256", "ES256")
_ASYMMETRIC_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"})
_CEDAR_GROUP = re.compile(r"group:[a-z0-9_-]+/[a-z0-9_.-]+")
_URL_AUTHORITY = re.compile(r"(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:.]+\])(?::[0-9]+)?")
MAX_CLIENT_NAME_CHARS = 64  # telemetry `client` and the feedback envelope cap it at 64
MAX_GROUP_CHARS = 128       # telemetry `actor_groups` and the feedback envelope cap each group at 128
_ENTRY_FIELDS = frozenset({"key", "groups"})
_BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")  # RFC 6750 b64token grammar for HTTP Authorization: Bearer
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")  # RFC 6749 scope-token: printable ASCII except space, " and \
_JWKS_TIMEOUT_S = 10
# `sub` is the OIDC default. Entra's `oid` names the user (or a service principal) across every app in one tenant.
_SUBJECT_CLAIMS = frozenset({"sub", "oid"})
_TENANT_ID = re.compile(r"[\x21-\x7e]{1,128}")  # compared exactly to a verified `tid`; no whitespace to mistype
_KNOWN_OAUTH_ENV_VARS = frozenset(
    f"REFDESK_OAUTH_{name}"
    for name in (
        "ISSUER", "AUDIENCE", "JWKS_URI", "AUTH_SERVERS", "RESOURCE", "GROUPS_CLAIM", "GROUP_MAP", "CLIENT_NAME",
        "ALGORITHMS", "SCOPES", "REQUIRED_SCOPES", "SUBJECT_CLAIM", "TENANT_ID", "REQUIRE_GROUP_MAP",
    )
)
_log = logging.getLogger("refdesk.auth")


@dataclass(frozen=True)
class ClientEntry:
    name: str
    key: str = field(repr=False)
    groups: tuple[str, ...]


def _reject_duplicate_fields(pairs: list[tuple[str, Any]], setting: str = "REFDESK_KEYS") -> dict[str, Any]:
    names = [name for name, _ in pairs]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        # json.loads would otherwise keep the last value silently.
        raise ValueError(f"{setting} repeats the name {duplicates[0]!r}.")
    return dict(pairs)


def parse_keys_json(raw_json: str, default_groups: tuple[str, ...]) -> list[ClientEntry]:
    """Parse and validate REFDESK_KEYS; any entry refdesk could not enforce exactly raises ValueError."""
    try:
        data = json.loads(raw_json or "{}", object_pairs_hook=_reject_duplicate_fields)
    except json.JSONDecodeError as exc:
        raise ValueError(f"REFDESK_KEYS is not valid JSON ({exc.msg} at position {exc.pos}).") from None
    if not isinstance(data, dict):
        raise ValueError("REFDESK_KEYS must be a JSON object mapping client names to keys.")

    entries: list[ClientEntry] = []
    for name, val in data.items():
        if not name.strip() or len(name) > MAX_CLIENT_NAME_CHARS:
            raise ValueError(f"REFDESK_KEYS client names must be 1-{MAX_CLIENT_NAME_CHARS} characters (got {name!r}).")
        if isinstance(val, str):
            key, groups = val, default_groups
        elif isinstance(val, dict):
            unknown = set(val) - _ENTRY_FIELDS
            if unknown:
                raise ValueError(f"REFDESK_KEYS client {name!r} has unknown fields {sorted(unknown)}; allowed: key, groups.")
            key = val.get("key")
            if "groups" in val:
                raw_groups = val["groups"]
                if not isinstance(raw_groups, list) or not raw_groups or not all(
                    isinstance(g, str) and g.strip() and len(g.strip()) <= MAX_GROUP_CHARS for g in raw_groups
                ):
                    raise ValueError(
                        f"REFDESK_KEYS client {name!r}: `groups` must be a non-empty list of non-empty strings "
                        f"of at most {MAX_GROUP_CHARS} characters; omit it to use auth.default_groups."
                    )
                groups = tuple(g.strip() for g in raw_groups)
            else:
                groups = default_groups
        else:
            raise ValueError(f"REFDESK_KEYS client {name!r} must map to a key string or an object with `key`.")
        if not isinstance(key, str) or not key.strip() or key != key.strip():
            # Bearer tokens are compared after stripping, so a padded key could never match.
            raise ValueError(f"REFDESK_KEYS client {name!r} has an empty, non-string or whitespace-padded key.")
        if not _BEARER_TOKEN.fullmatch(key):
            # Enforce RFC 6750 b64token so every conforming HTTP Bearer parser accepts the key. Never echo the key.
            raise ValueError(
                f"REFDESK_KEYS client {name!r} has an invalid Bearer token; "
                "use RFC 6750 token characters ([A-Za-z0-9._~+/-]+=*)."
            )
        entries.append(ClientEntry(name=name, key=key, groups=groups))

    keys = [e.key for e in entries]
    if len(set(keys)) != len(keys):
        raise ValueError("REFDESK_KEYS assigns the same key to more than one client; every client needs its own key.")
    return entries


def verify_bearer(header_value: str | None, entries: list[ClientEntry]) -> ClientEntry | None:
    """Constant-time match against every entry: SHA-256 digests hide length, no early exit hides position."""
    if not header_value or not header_value.startswith("Bearer "):
        return None
    token = hashlib.sha256(header_value[len("Bearer ") :].strip().encode("utf-8")).digest()
    matched: ClientEntry | None = None
    for entry in entries:
        if hmac.compare_digest(token, hashlib.sha256(entry.key.encode("utf-8")).digest()):
            matched = entry
    return matched


def authenticate_headers(headers: dict[str, str], entries: list[ClientEntry]) -> ClientEntry | None:
    return verify_bearer(headers.get("authorization"), entries)


def _require_https_url(value: str, field_name: str) -> None:
    if isinstance(value, str) and value.startswith("https://") and all(32 < ord(c) < 127 for c in value):
        try:
            parts = urlsplit(value)
            if _URL_AUTHORITY.fullmatch(parts.netloc) and parts.port != 0 and not parts.fragment and "\\" not in value:
                return
        except ValueError:
            pass
    raise ValueError(f"OAuth {field_name} must be a valid https:// URL.")


@dataclass(frozen=True)
class OAuthConfig:
    issuer: str
    audience: str
    jwks_uri: str
    authorization_servers: tuple[str, ...] = ()
    resource: str = ""
    groups_claim: str = "groups"
    group_map: dict[str, str] = field(default_factory=dict)
    client_name: str = "oauth"
    algorithms: tuple[str, ...] = _DEFAULT_ALGORITHMS
    leeway_s: int = 30
    # What a client requests: advertised in metadata and in an insufficient_scope challenge, never enforced.
    scopes_supported: tuple[str, ...] = ()
    # Every one must be granted by the token's `scope` (or `scp`) claim. A token value can differ from the scope a
    # client requests (Entra grants `scp: mcp.access` for `https://<resource>/mcp.access`), so set both.
    required_scopes: tuple[str, ...] = ()
    # New fields go after these, so positional construction from 0.2.1 keeps its meaning.
    subject_claim: str = "sub"           # "oid" requires a nonblank `oid`, never falling back to `sub`
    tenant_id: str = ""                  # when set, a verified `tid` must equal it exactly
    require_group_map: bool = False      # direct-IdP profiles: a nonempty map of Cedar groups, no claim pass-through

    def __post_init__(self):
        _require_https_url(self.issuer, "issuer")
        _require_https_url(self.jwks_uri, "jwks_uri")
        if self.resource:
            _require_https_url(self.resource, "resource")
        for server in self.authorization_servers:
            _require_https_url(server, "authorization_servers")
        if not isinstance(self.audience, str) or not self.audience.strip():
            raise ValueError("OAuth audience must be a non-empty string.")
        if not isinstance(self.groups_claim, str) or not self.groups_claim.strip():
            raise ValueError("OAuth groups_claim must be a non-empty string.")
        if not isinstance(self.client_name, str) or not self.client_name.strip() or len(self.client_name) > MAX_CLIENT_NAME_CHARS:
            raise ValueError(f"OAuth client_name must contain 1-{MAX_CLIENT_NAME_CHARS} characters.")
        if not isinstance(self.group_map, dict) or not all(
            isinstance(key, str) and key.strip() and isinstance(value, str) and value.strip() and len(value) <= MAX_GROUP_CHARS
            for key, value in self.group_map.items()
        ):
            raise ValueError("OAuth group_map must map non-empty group strings to non-empty Refdesk groups.")
        if not self.algorithms or any(
            not isinstance(algorithm, str) or algorithm not in _ASYMMETRIC_ALGORITHMS for algorithm in self.algorithms
        ):
            raise ValueError("OAuth algorithms must contain only supported asymmetric signing algorithms.")
        if type(self.leeway_s) is not int or not 0 <= self.leeway_s <= 120:
            raise ValueError("OAuth leeway_s must be an integer from 0 to 120.")
        if not isinstance(self.scopes_supported, tuple) or not all(
            isinstance(scope, str) and _SCOPE_TOKEN.fullmatch(scope) for scope in self.scopes_supported
        ):
            raise ValueError("OAuth scopes_supported must be non-empty printable ASCII scope tokens without spaces.")
        if not isinstance(self.required_scopes, tuple) or not all(
            isinstance(scope, str) and _SCOPE_TOKEN.fullmatch(scope) for scope in self.required_scopes
        ):
            raise ValueError("OAuth required_scopes must be non-empty printable ASCII scope tokens without spaces.")
        if not isinstance(self.subject_claim, str) or self.subject_claim not in _SUBJECT_CLAIMS:
            raise ValueError('OAuth subject_claim must be "sub" or "oid".')
        if self.subject_claim == "oid" and not self.required_scopes:
            # Entra issues `oid` to service principals too: only a delegated scope proves a user's grant.
            raise ValueError('OAuth subject_claim "oid" needs required_scopes (the delegated scope, such as mcp.access).')
        if not isinstance(self.tenant_id, str) or (self.tenant_id and not _TENANT_ID.fullmatch(self.tenant_id)):
            raise ValueError("OAuth tenant_id must be 1-128 printable ASCII characters without spaces, or empty.")
        if type(self.require_group_map) is not bool:
            raise ValueError("OAuth require_group_map must be a Boolean.")
        if self.require_group_map:
            if not self.group_map:
                raise ValueError("OAuth require_group_map needs a non-empty group_map (REFDESK_OAUTH_GROUP_MAP).")
            if not all(len(value) <= MAX_GROUP_CHARS and _CEDAR_GROUP.fullmatch(value) for value in self.group_map.values()):
                raise ValueError("OAuth require_group_map needs every group_map value to be a Refdesk group: group:<ns>/<name>.")


def load_oauth_config_from_env() -> OAuthConfig | None:
    names = sorted(name for name in os.environ if name.startswith("REFDESK_OAUTH_"))
    if not names:
        return None
    if unknown := [name for name in names if name not in _KNOWN_OAUTH_ENV_VARS]:
        # A misspelled setting (REFDESK_OAUTH_GROUPS_MAP) would otherwise silently fall back to its default.
        raise ValueError(
            f"Unknown OAuth environment variable(s): {', '.join(unknown)}; "
            f"supported: {', '.join(sorted(_KNOWN_OAUTH_ENV_VARS))}."
        )
    env = {name.removeprefix("REFDESK_OAUTH_"): os.environ[name] for name in names}

    group_map = json.loads(
        env.get("GROUP_MAP", "{}"), object_pairs_hook=lambda pairs: _reject_duplicate_fields(pairs, "REFDESK_OAUTH_GROUP_MAP")
    )
    if env.get("REQUIRE_GROUP_MAP", "false") not in ("true", "false"):
        raise ValueError('REFDESK_OAUTH_REQUIRE_GROUP_MAP must be "true" or "false".')
    if "TENANT_ID" in env and not env["TENANT_ID"]:
        # Set but empty would otherwise switch the tenant check off.
        raise ValueError("REFDESK_OAUTH_TENANT_ID is empty; unset it to skip the tenant check.")
    return OAuthConfig(
        issuer=env.get("ISSUER", ""),
        audience=env.get("AUDIENCE", ""),
        jwks_uri=env.get("JWKS_URI", ""),
        authorization_servers=tuple(server.strip() for server in env["AUTH_SERVERS"].split(",")) if "AUTH_SERVERS" in env else (),
        resource=env.get("RESOURCE", ""),
        groups_claim=env.get("GROUPS_CLAIM", "groups"),
        group_map=group_map,
        client_name=env.get("CLIENT_NAME", "oauth"),
        algorithms=tuple(alg.strip() for alg in env["ALGORITHMS"].split(",")) if "ALGORITHMS" in env else _DEFAULT_ALGORITHMS,
        scopes_supported=tuple(scope.strip() for scope in env["SCOPES"].split(",")) if "SCOPES" in env else (),
        required_scopes=(
            tuple(scope.strip() for scope in env["REQUIRED_SCOPES"].split(",")) if "REQUIRED_SCOPES" in env else ()
        ),
        subject_claim=env.get("SUBJECT_CLAIM", "sub"),
        tenant_id=env.get("TENANT_ID", ""),
        require_group_map=env.get("REQUIRE_GROUP_MAP") == "true",
    )


def transport_allowed_hosts(hosts: Iterable[str]) -> list[str]:
    """The Host allowlist both the outer AuthMiddleware and the inner MCP transport check: every configured host as
    written plus the same host on the default HTTPS port."""
    hosts = list(hosts)
    return hosts + [f"{host}:443" for host in hosts]


def host_allowed(value: str, allowlist: list[str]) -> bool:
    """The MCP SDK transport's Host rule, so a Host admitted by one layer is admitted by the other: a
    case-insensitive exact match, or an entry `<host>:*` for that host on any numeric port."""
    value = value.lower()
    entries = {entry.lower() for entry in allowlist}
    if value in entries:
        return True
    base, colon, port = value.rpartition(":")
    return bool(colon and port.isascii() and port.isdigit() and f"{base}:*" in entries)


def granted_scopes(claims: dict[str, Any]) -> frozenset[str] | None:
    """The scopes a verified token grants: the space-delimited `scope` claim when present, otherwise `scp` (a
    space-delimited string or a list of strings), never a union of both. No claim grants nothing; None marks a
    malformed claim, which grants nothing either."""
    name = "scope" if "scope" in claims else "scp" if "scp" in claims else ""
    if not name:
        return frozenset()
    value = claims[name]
    if isinstance(value, str):
        tokens: Any = value.split(" ") if value else []
    elif name == "scp" and isinstance(value, list):
        tokens = value
    else:
        return None
    if not all(isinstance(token, str) and _SCOPE_TOKEN.fullmatch(token) for token in tokens):
        return None
    return frozenset(tokens)


class _InsufficientScope(Exception):
    """A valid token that lacks a required scope: 403, never retried as another credential."""


class AuthMiddleware:
    """Apply HTTP discovery and authentication, with identity and tool selectors scoped to each ASGI request.

    `tools` maps each tool the MCP app registered to its readOnlyHint: what an authenticated request's selectors
    (`refdesk.mcp_common.parse_selectors`) may narrow. Without it every selector is refused.
    """

    def __init__(
        self, app, config: GatewayConfig, keys_json: str | None = None, oauth: OAuthConfig | None = None, jwks_client: Any = None,
        *, tools: dict[str, bool] | None = None,
    ):
        self.app = app
        self.config = config
        self.tools = dict(tools or {})
        self._allowed_hosts = transport_allowed_hosts(config.allowed_hosts)
        raw_keys = keys_json if keys_json is not None else os.environ.get("REFDESK_KEYS", "{}")
        self.oauth = oauth if oauth is not None else load_oauth_config_from_env()
        if self.oauth is None:
            self.entries = parse_keys_json(raw_keys, config.default_groups)
            if not self.entries:
                raise ValueError("Configure at least one REFDESK_KEYS client key or OAuth.")
            return
        if config.allow_static_keys_with_oauth:
            self.entries = parse_keys_json(raw_keys, config.default_groups)
        else:
            # Deployments mount the key secret whether or not OAuth is on: ignore it unparsed, and say so without
            # naming a client or a key.
            self.entries = []
            if raw_keys.strip() not in ("", "{}"):
                _log.warning(
                    "REFDESK_KEYS is set but ignored: OAuth is configured and auth.allow_static_keys_with_oauth is "
                    "false, so only OAuth tokens are accepted."
                )

        actor_hash_salt = os.environ.get("REFDESK_ACTOR_HASH_SALT", "")
        if not actor_hash_salt.strip() or actor_hash_salt == "refdesk-default":
            raise ValueError("REFDESK_ACTOR_HASH_SALT must be a non-default secret when OAuth is configured.")
        self._actor_hash_salt = actor_hash_salt.encode("utf-8")
        self._group_map = self.oauth.group_map.copy()
        self._jwks_client = jwks_client if jwks_client is not None else jwt.PyJWKClient(
            self.oauth.jwks_uri,
            cache_jwk_set=True,
            lifespan=300,
            timeout=_JWKS_TIMEOUT_S,
            headers={"User-Agent": f"refdesk/{__version__}"},
        )

    def _verify_jwt(self, token: str, oauth: OAuthConfig) -> dict[str, Any]:
        # Reject disallowed algorithms before a key lookup can trigger a network request.
        algorithm = jwt.get_unverified_header(token).get("alg")
        if algorithm not in oauth.algorithms:
            raise jwt.InvalidAlgorithmError()
        signing_key = self._jwks_client.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=list(oauth.algorithms),
            audience=oauth.audience,
            issuer=oauth.issuer,
            leeway=oauth.leeway_s,
            options={"require": ["exp", oauth.subject_claim, "iss", "aud"]},
        )
        # PyJWT 2.10.0 can accept a partial match when issuer is passed as a string.
        if claims["iss"] != oauth.issuer:
            raise jwt.InvalidIssuerError()
        # A token without a usable subject in the configured claim is invalid (401) before any scope or group
        # decision. With "oid" configured, a token without one never falls back to `sub`.
        subject = claims[oauth.subject_claim]
        if not isinstance(subject, str) or not subject.strip():
            raise jwt.InvalidTokenError()
        # A pinned tenant is part of token validity too: a token from another tenant is 401, never insufficient_scope.
        if oauth.tenant_id and claims.get("tid") != oauth.tenant_id:
            raise jwt.InvalidTokenError()
        return claims

    def _oauth_identity(self, claims: dict[str, Any], oauth: OAuthConfig) -> tuple[str, tuple[str, ...]]:
        subject = claims[oauth.subject_claim]  # a nonblank string: _verify_jwt checked it
        raw_groups = claims.get(oauth.groups_claim)
        if isinstance(raw_groups, str):
            raw_groups = raw_groups.split()
        if not isinstance(raw_groups, list) or not all(isinstance(group, str) for group in raw_groups):
            return "", ()
        if self._group_map:
            values = (self._group_map[group] for group in raw_groups if group in self._group_map)
        else:
            values = (group for group in raw_groups if len(group) <= MAX_GROUP_CHARS and _CEDAR_GROUP.fullmatch(group))
        groups = tuple(dict.fromkeys(values))
        # An OIDC subject is case-sensitive and must be hashed even if telemetry allows raw actors.
        digest = hmac.new(self._actor_hash_salt, f"{oauth.issuer}|{subject}".encode("utf-8"), hashlib.sha256).hexdigest()
        return f"a_{digest[:32]}", groups

    def _requester_email(self, claims: dict[str, Any]) -> str:
        """The lowercased `email` of verified claims from the one configured issuer, only when enabled feedback or
        configured questions record it (`requester_identity: email` under `feedback` or `questions`; each tool checks
        its own setting again) and with a Boolean `email_verified: true`; otherwise ""."""
        feedback = self.config.feedback
        wanted = (feedback.enabled and feedback.requester_identity == "email") or (
            bool(self.config.questions) and self.config.questions_config.requester_identity == "email"
        )
        if not wanted or claims.get("email_verified") is not True:
            return ""
        email = claims.get("email")
        return email.lower() if is_valid_requester_email(email) else ""

    def _oauth_resource(self, scope, oauth: OAuthConfig) -> str:
        if oauth.resource:
            return oauth.resource
        if not self._allowed_hosts:
            # Without a configured resource or allowed hosts, Host is whatever the caller sent: reflect nothing.
            return ""
        # Host already passed the allowlist; still reflect only a valid authority in metadata and the challenge.
        try:
            host = URL(scope=scope).netloc
            if _URL_AUTHORITY.fullmatch(host):
                return f"https://{host}{MCP_PATH}"
        except ValueError:
            pass
        return ""

    def _challenge(self, scope, oauth: OAuthConfig, *params: str) -> str:
        resource = urlsplit(self._oauth_resource(scope, oauth))
        if resource.netloc:
            suffix = MCP_PATH if resource.path.rstrip("/") == MCP_PATH else ""
            params = (*params, f'resource_metadata="{resource.scheme}://{resource.netloc}{_METADATA_PATH}{suffix}"')
        return f"Bearer {', '.join(params)}" if params else "Bearer"

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            response = JSONResponse({"error": "unauthorized"}, status_code=401)
            return await response(scope, receive, send)

        path, method = scope.get("path", ""), scope.get("method", "")
        if path == "/health" and method == "GET":
            return await self.app(scope, receive, send)  # the startup probe sends no public Host
        if self._allowed_hosts:
            # Before discovery, 405, a challenge or any token work: one Host, and an allowed one.
            hosts = [bytes(v).decode("latin-1") for k, v in scope.get("headers", ()) if bytes(k).lower() == b"host"]
            if len(hosts) != 1 or not host_allowed(hosts[0], self._allowed_hosts):
                response = JSONResponse({"error": "misdirected_request"}, status_code=421)
                return await response(scope, receive, send)
        oauth = self.oauth
        if path == "/.well-known" or path.startswith("/.well-known/"):
            response = JSONResponse({"error": "not_found"}, status_code=404)
            if oauth and method == "GET" and path in (_METADATA_PATH, _METADATA_PATH + MCP_PATH):
                resource = self._oauth_resource(scope, oauth)
                if resource:
                    metadata = {
                        "resource": resource,
                        "authorization_servers": oauth.authorization_servers or (oauth.issuer,),
                        "bearer_methods_supported": ["header"],
                    }
                    if oauth.scopes_supported:  # optional in RFC 9728; advertise only scopes the operator configured
                        metadata["scopes_supported"] = list(oauth.scopes_supported)
                    response = JSONResponse(metadata, headers={"Cache-Control": "public, max-age=300"})
            return await response(scope, receive, send)
        if path == MCP_PATH and method != "POST":
            # Stateless JSON transport: GET would open a standalone SSE stream that never closes.
            response = JSONResponse({"error": "method_not_allowed"}, status_code=405, headers={"Allow": "POST"})
            return await response(scope, receive, send)

        headers = {bytes(k).decode("latin-1").lower(): bytes(v).decode("latin-1") for k, v in scope.get("headers", [])}
        entry = authenticate_headers(headers, self.entries)
        if entry is not None:
            actor_id, groups, client, requester_email = "", entry.groups, entry.name, ""
        elif oauth and path == MCP_PATH:
            scheme, _, credential = headers.get("authorization", "").partition(" ")
            credential = credential.strip()
            try:
                if scheme.lower() != "bearer" or not _BEARER_TOKEN.fullmatch(credential):
                    raise jwt.InvalidTokenError()
                claims = await run_in_threadpool(self._verify_jwt, credential, oauth)
                if oauth.required_scopes:
                    granted = granted_scopes(claims)
                    if granted is None or not granted.issuperset(oauth.required_scopes):
                        raise _InsufficientScope()
                actor_id, groups = self._oauth_identity(claims, oauth)
            except _InsufficientScope:
                # Name what the client should request: the advertised scopes when configured (Entra's fully
                # qualified scope), which can differ from the token values compared above (its short `scp`).
                requestable = oauth.scopes_supported or oauth.required_scopes
                challenge = self._challenge(scope, oauth, 'error="insufficient_scope"', f'scope="{" ".join(requestable)}"')
                response = JSONResponse({"error": "insufficient_scope"}, status_code=403, headers={"WWW-Authenticate": challenge})
                return await response(scope, receive, send)
            except jwt.PyJWKClientConnectionError:
                # The IdP's JWKS endpoint is unreachable: the token was not judged, so no re-auth challenge.
                response = JSONResponse({"error": "authentication_service_unavailable"}, status_code=503)
                return await response(scope, receive, send)
            except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
                challenge = self._challenge(scope, oauth)
                response = JSONResponse({"error": "unauthorized"}, status_code=401, headers={"WWW-Authenticate": challenge})
                return await response(scope, receive, send)
            if not groups:
                response = JSONResponse({"error": "forbidden"}, status_code=403)
                return await response(scope, receive, send)
            client = oauth.client_name
            requester_email = self._requester_email(claims)  # only after every token and group check passed
        else:
            response = JSONResponse({"error": "unauthorized"}, status_code=401)
            return await response(scope, receive, send)

        # Selectors are judged only once the caller is known, so a 401 or 403 always comes first. The raw header
        # pairs are read, never the folded mapping above, so a repeated selector header is refused, not collapsed.
        visible = None
        if path == MCP_PATH:
            try:
                visible = parse_selectors(scope.get("query_string", b""), scope.get("headers", ()), self.tools)
            except SelectorError:
                response = JSONResponse(invalid_selector_body(), status_code=400)
                return await response(scope, receive, send)

        t_client = current_client.set(client)
        t_groups = current_actor_groups.set(groups)
        t_actor = current_actor_id.set(actor_id)
        t_email = current_requester_email.set(requester_email)
        t_visible = current_visible_tools.set(visible)
        try:
            return await self.app(scope, receive, send)
        finally:
            current_visible_tools.reset(t_visible)
            current_requester_email.reset(t_email)
            current_actor_id.reset(t_actor)
            current_client.reset(t_client)
            current_actor_groups.reset(t_groups)
