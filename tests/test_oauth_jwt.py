from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from threading import Event

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.testclient import TestClient

from refdesk import auth
from refdesk.config import FeedbackConfig, GatewayConfig
from refdesk.telemetry import current_actor_groups, current_actor_id, current_client, current_requester_email

ISSUER = "https://idp.example.com"
AUDIENCE = "refdesk-api"
JWKS_URI = f"{ISSUER}/jwks"
RESOURCE = "https://refdesk.example.com/mcp"
METADATA = "/.well-known/oauth-protected-resource"
SALT = "oauth-test-salt"
GROUP = "group:default/analytics"


@pytest.fixture(autouse=True)
def auth_env(monkeypatch):
    monkeypatch.delenv("REFDESK_KEYS", raising=False)
    monkeypatch.setenv("REFDESK_ACTOR_HASH_SALT", SALT)


@pytest.fixture(scope="module")
def signing_keys():
    return {
        "RS256": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "ES256": ec.generate_private_key(ec.SECP256R1()),
    }


def jwks(signing_keys):
    return {"keys": [
        {**json.loads(jwt.get_algorithm_by_name(algorithm).to_jwk(key.public_key())), "kid": algorithm}
        for algorithm, key in signing_keys.items()
    ]}


def token(signing_keys, algorithm="RS256", without=(), **overrides):
    claims = {
        "sub": "Person@example.com",
        "iss": ISSUER,
        "aud": AUDIENCE,
        "exp": int(time.time()) + 600,
        "groups": ["analyst", "unmapped", "group:default/admin"],
        **overrides,
    }
    for name in without:
        del claims[name]
    key = signing_keys.get(algorithm, "synthetic-hmac-key".ljust(32) if algorithm == "HS256" else None)
    return jwt.encode(claims, key, algorithm=algorithm, headers={"kid": algorithm})


def oauth_config(**kwargs):
    return auth.OAuthConfig(issuer=ISSUER, audience=AUDIENCE, jwks_uri=JWKS_URI, **kwargs)


def context():
    return {
        "actor_id": current_actor_id.get(), "groups": list(current_actor_groups.get()), "client": current_client.get(),
        "requester_email": current_requester_email.get(),
    }


async def echo_context(scope, receive, send):
    await Request(scope, receive).body()
    await asyncio.sleep(0)
    await JSONResponse(context())(scope, receive, send)


@pytest.fixture
def make_client(monkeypatch, signing_keys):
    def fetch_data(client):
        assert client.uri == JWKS_URI
        return jwks(signing_keys)

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fetch_data)

    def make(config: GatewayConfig | None = None, **kwargs):
        oauth = oauth_config(**{"group_map": {"analyst": GROUP}, **kwargs})
        app = auth.AuthMiddleware(echo_context, config or GatewayConfig("test", "billing", "data", "EU", "dataset"), oauth=oauth)
        return TestClient(app, base_url="https://request.example.com")

    return make


def expected_identity(subject, requester_email=""):
    digest = hmac.new(SALT.encode(), f"{ISSUER}|{subject}".encode(), hashlib.sha256).hexdigest()[:32]
    return {"actor_id": f"a_{digest}", "groups": [GROUP], "client": "oauth", "requester_email": requester_email}


@pytest.mark.parametrize("algorithm", ["RS256", "ES256"])
def test_oauth_accepts_asymmetric_jwt_and_sets_identity(make_client, signing_keys, algorithm):
    client = make_client()
    for subject in ("Person@example.com", "person@example.com"):
        response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, algorithm, sub=subject)}"})
        assert response.status_code == 200
        assert response.json() == expected_identity(subject)


@pytest.mark.parametrize(("algorithm", "without", "overrides"), [
    ("RS256", (), {"exp": 1}),
    ("RS256", (), {"aud": "wrong"}),
    ("RS256", (), {"iss": "https://other.example.com"}),
    ("RS256", ("sub",), {}),
    ("RS256", (), {"sub": ""}),
    ("RS256", (), {"exp": []}),
    ("RS256", (), {"nbf": {}}),
    ("ES256", (), {"iat": []}),
    ("none", (), {}),
    ("HS256", (), {}),
])
def test_oauth_rejects_invalid_tokens(make_client, signing_keys, algorithm, without, overrides):
    client = make_client(resource=RESOURCE)
    credential = token(signing_keys, algorithm, without, **overrides)
    response = client.post("/mcp", headers={"Authorization": f"Bearer {credential}"})
    assert response.status_code == 401
    assert response.json() == {"error": "unauthorized"}
    assert response.headers["www-authenticate"] == f'Bearer resource_metadata="https://refdesk.example.com{METADATA}/mcp"'


@pytest.mark.parametrize("algorithms", [(), ("none",), ("RS256", "HS256")])
def test_oauth_rejects_invalid_algorithm_configuration(algorithms):
    with pytest.raises(ValueError, match="algorithms"):
        oauth_config(algorithms=algorithms)


@pytest.mark.parametrize("claim", [[], "unknown", ["group:default/admin"], ["analyst", {"invalid": True}], None])
def test_oauth_denies_groups_without_a_valid_mapping(make_client, signing_keys, claim):
    credential = token(signing_keys, groups=claim)
    response = make_client().post("/mcp", headers={"Authorization": f"Bearer {credential}"})
    assert response.status_code == 403
    assert response.json() == {"error": "forbidden"}


def test_oauth_without_mapping_accepts_only_cedar_groups(make_client, signing_keys):
    credential = token(signing_keys, roles=f"analyst {GROUP} group:default/INVALID")
    response = make_client(groups_claim="roles", group_map={}).post("/mcp", headers={"Authorization": f"Bearer {credential}"})
    assert response.status_code == 200
    assert response.json()["groups"] == [GROUP]


def _email_client(feedback: FeedbackConfig, *, allow_static_keys_with_oauth: bool = False, **kwargs):
    config = GatewayConfig(
        "test", "billing", "data", "EU", "dataset", feedback=feedback, allow_static_keys_with_oauth=allow_static_keys_with_oauth
    )
    app = auth.AuthMiddleware(echo_context, config, oauth=oauth_config(group_map={"analyst": GROUP}), **kwargs)
    return TestClient(app, base_url="https://request.example.com")


@pytest.mark.parametrize(("claims", "expected"), [
    ({"email": "Person@Example.com", "email_verified": True}, "person@example.com"),
    ({"email": "Person@Example.com"}, ""),
    ({"email": "Person@Example.com", "email_verified": False}, ""),
    ({"email": "Person@Example.com", "email_verified": "true"}, ""),
    ({"email": "Person@Example.com", "email_verified": 1}, ""),
    ({"email_verified": True}, ""),
    ({"email": ["person@example.com"], "email_verified": True}, ""),
    ({"email": None, "email_verified": True}, ""),
    ({"email": "a" * 243 + "@example.com", "email_verified": True}, ""),
    ({"email": "person@example.com\n", "email_verified": True}, ""),
    ({"email": "pérson@example.com", "email_verified": True}, ""),
    ({"email": '"person"@example.com', "email_verified": True}, ""),
    ({"email": "Person <person@example.com>", "email_verified": True}, ""),
])
def test_oauth_sets_requester_email_only_from_a_verified_well_formed_claim(monkeypatch, signing_keys, claims, expected):
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: jwks(signing_keys))
    client = _email_client(FeedbackConfig(requester_identity="email"))
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, **claims)}"})
    assert response.status_code == 200
    assert response.json() == expected_identity("Person@example.com", expected)


@pytest.mark.parametrize("feedback", [
    FeedbackConfig(requester_identity="hashed"),
    FeedbackConfig(requester_identity="none"),
    FeedbackConfig(enabled=False, requester_identity="email"),
])
def test_oauth_ignores_a_verified_email_unless_feedback_records_it(monkeypatch, signing_keys, feedback):
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: jwks(signing_keys))
    credential = token(signing_keys, email="person@example.com", email_verified=True)
    response = _email_client(feedback).post("/mcp", headers={"Authorization": f"Bearer {credential}"})
    assert response.json() == expected_identity("Person@example.com")


def test_static_key_never_sets_a_requester_email(monkeypatch, signing_keys):
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: jwks(signing_keys))
    client = _email_client(
        FeedbackConfig(requester_identity="email"), keys_json='{"static": "static-key"}', allow_static_keys_with_oauth=True
    )
    response = client.post("/mcp", headers={"Authorization": "Bearer static-key"})
    assert response.json() == {"actor_id": "", "groups": [GROUP], "client": "static", "requester_email": ""}


def test_a_verified_email_from_a_badly_signed_token_is_rejected(monkeypatch, signing_keys):
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: jwks(signing_keys))
    forged = token({"RS256": rsa.generate_private_key(public_exponent=65537, key_size=2048)}, email="person@example.com", email_verified=True)
    response = _email_client(FeedbackConfig(requester_identity="email")).post("/mcp", headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401


def test_oauth_requires_salt_at_startup(monkeypatch, make_client):
    monkeypatch.delenv("REFDESK_ACTOR_HASH_SALT")
    with pytest.raises(ValueError, match="REFDESK_ACTOR_HASH_SALT"):
        make_client()


@pytest.mark.parametrize("name", ["ISSUER", "GROUP_MAP"])
def test_partial_oauth_environment_fails_closed(monkeypatch, name):
    monkeypatch.setenv(f"REFDESK_OAUTH_{name}", "{}" if name == "GROUP_MAP" else "")
    with pytest.raises(ValueError, match="issuer"):
        auth.load_oauth_config_from_env()


def set_required_oauth_env(monkeypatch):
    for setting, valid in (("ISSUER", ISSUER), ("AUDIENCE", AUDIENCE), ("JWKS_URI", JWKS_URI)):
        monkeypatch.setenv(f"REFDESK_OAUTH_{setting}", valid)


@pytest.mark.parametrize("name", ["GROUPS_MAP", "SCOPE", "UNRECOGNIZED"])
def test_unknown_oauth_environment_variable_fails_at_startup(monkeypatch, name):
    # A misspelled GROUP_MAP must not fall back to unmapped direct claims.
    set_required_oauth_env(monkeypatch)
    monkeypatch.setenv(f"REFDESK_OAUTH_{name}", json.dumps({"analyst": GROUP}))
    message = rf"Unknown OAuth environment variable\(s\): REFDESK_OAUTH_{name};"
    with pytest.raises(ValueError, match=message):
        auth.load_oauth_config_from_env()
    with pytest.raises(ValueError, match=message):
        auth.AuthMiddleware(echo_context, GatewayConfig("test", "billing", "data", "EU", "dataset"))


@pytest.mark.parametrize(("name", "value"), [
    ("ISSUER", "https://"),
    ("JWKS_URI", "http://idp.example.com/jwks"),
    ("AUTH_SERVERS", "https://idp.example.com, "),
    ("ALGORITHMS", "RS256, HS256"),
    ("GROUP_MAP", '{"analyst": 1}'),
    ("GROUP_MAP", '{"analyst": "analytics", "analyst": "admin"}'),
    ("SCOPES", ""),
    ("SCOPES", "mcp,"),
    ("SCOPES", "mcp read"),
    ("SCOPES", 'mcp,"quoted"'),
    ("SCOPES", "mcp,café"),
])
def test_malformed_oauth_environment_fails_closed(monkeypatch, name, value):
    set_required_oauth_env(monkeypatch)
    monkeypatch.setenv(f"REFDESK_OAUTH_{name}", value)
    with pytest.raises(ValueError):
        auth.load_oauth_config_from_env()


@pytest.mark.parametrize(("scopes", "advertised"), [(None, None), ("mcp", ["mcp"]), ("mcp, refdesk:read", ["mcp", "refdesk:read"])])
def test_oauth_metadata_advertises_only_configured_scopes(monkeypatch, scopes, advertised):
    set_required_oauth_env(monkeypatch)
    monkeypatch.setenv("REFDESK_OAUTH_RESOURCE", RESOURCE)
    if scopes is not None:
        monkeypatch.setenv("REFDESK_OAUTH_SCOPES", scopes)
    app = auth.AuthMiddleware(echo_context, GatewayConfig("test", "billing", "data", "EU", "dataset"))
    metadata = TestClient(app, base_url="https://request.example.com").get(METADATA).json()
    assert metadata.get("scopes_supported") == advertised
    assert ("scopes_supported" in metadata) is (advertised is not None)


@pytest.mark.parametrize("path", [METADATA, f"{METADATA}/mcp"])
def test_oauth_without_resource_or_allowed_hosts_reflects_no_host(make_client, path):
    client = make_client()
    response = client.get(path)
    assert response.status_code == 404
    assert response.json() == {"error": "not_found"}
    response = client.post("/mcp")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert "request.example.com" not in response.text
    assert client.post(path).status_code == 404
    assert client.get("/.well-known/oauth-authorization-server").status_code == 404


@pytest.mark.parametrize("path", [METADATA, f"{METADATA}/mcp"])
def test_oauth_metadata_and_challenge_derive_from_an_allowed_host(make_client, path):
    client = make_client(config=GatewayConfig("test", "billing", "data", "EU", "dataset", allowed_hosts=("request.example.com",)))
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "public, max-age=300"
    assert response.headers["content-type"] == "application/json"
    assert response.json() == {
        "resource": "https://request.example.com/mcp",
        "authorization_servers": [ISSUER],
        "bearer_methods_supported": ["header"],
    }
    response = client.post("/mcp")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == f'Bearer resource_metadata="https://request.example.com{METADATA}/mcp"'
    assert client.post(path).status_code == 404
    assert client.get("/.well-known/oauth-authorization-server").status_code == 404


def test_slow_jwks_lookup_keeps_static_requests_responsive_and_isolates_context(signing_keys):
    started, release = Event(), Event()

    class SlowJWKClient(jwt.PyJWKClient):
        def fetch_data(self):
            started.set()
            assert release.wait(5)
            return jwks(signing_keys)

    config = GatewayConfig(
        "test", "billing", "data", "EU", "dataset", feedback=FeedbackConfig(requester_identity="email"),
        allow_static_keys_with_oauth=True,
    )
    app = auth.AuthMiddleware(
        echo_context,
        config,
        keys_json='{"static": "static-key"}',
        oauth=oauth_config(group_map={"analyst": GROUP}),
        jwks_client=SlowJWKClient(JWKS_URI),
    )

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://refdesk.example.com") as client:
            async def post(credential):
                result = await client.post("/mcp", headers={"Authorization": f"Bearer {credential}"})
                assert context() == {"actor_id": "", "groups": [], "client": "unknown", "requester_email": ""}
                return result

            pending = asyncio.create_task(post(token(signing_keys, email="Person@Example.com", email_verified=True)))
            try:
                assert await asyncio.to_thread(started.wait, 2)
                response = await asyncio.wait_for(post("static-key"), timeout=2)
                assert response.json() == {"actor_id": "", "groups": [GROUP], "client": "static", "requester_email": ""}
                assert not pending.done()
            finally:
                release.set()
                response = await pending
            assert response.json() == expected_identity("Person@example.com", "person@example.com")

    asyncio.run(run())


class UnreachableJWKS:
    def get_signing_key_from_jwt(self, token):
        raise jwt.PyJWKClientConnectionError('Fail to fetch data from the url, err: "timed out"')


@pytest.mark.parametrize("jwks_client", ["double", "network"])
def test_jwks_outage_returns_503_without_reauth_challenge(monkeypatch, signing_keys, jwks_client):
    opened = []

    class TimedOutOpener:
        def open(self, request, timeout):
            opened.append((request.full_url, timeout))
            raise urllib.error.URLError(TimeoutError("timed out"))

    # The real PyJWKClient maps a network failure to PyJWKClientConnectionError.
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: TimedOutOpener())
    app = auth.AuthMiddleware(
        echo_context,
        GatewayConfig("test", "billing", "data", "EU", "dataset"),
        oauth=oauth_config(resource=RESOURCE, group_map={"analyst": GROUP}),
        jwks_client=UnreachableJWKS() if jwks_client == "double" else None,
    )
    response = TestClient(app, base_url="https://request.example.com").post(
        "/mcp", headers={"Authorization": f"Bearer {token(signing_keys)}"}
    )
    assert response.status_code == 503
    assert response.json() == {"error": "authentication_service_unavailable"}
    assert "www-authenticate" not in response.headers
    assert opened == ([] if jwks_client == "double" else [(JWKS_URI, 10)])


def test_jwks_client_sends_refdesk_user_agent(monkeypatch, signing_keys):
    """Cloudflare Browser Integrity Check rejects Python-urllib/* with HTTP 403 (1010)."""
    from refdesk import __version__

    seen_headers: list[dict[str, str]] = []

    class CapturingOpener:
        def open(self, request, timeout):
            seen_headers.append(dict(request.header_items()))
            raise urllib.error.URLError(TimeoutError("stopped after capture"))

    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: CapturingOpener())
    app = auth.AuthMiddleware(
        echo_context,
        GatewayConfig("test", "billing", "data", "EU", "dataset"),
        oauth=oauth_config(resource=RESOURCE, group_map={"analyst": GROUP}),
    )
    response = TestClient(app, base_url="https://request.example.com").post(
        "/mcp", headers={"Authorization": f"Bearer {token(signing_keys)}"}
    )
    assert response.status_code == 503
    assert seen_headers and seen_headers[0].get("User-agent") == f"refdesk/{__version__}"


# ---------------------------------------------------------------------------
# JWT-only by default, explicit mixed mode
# ---------------------------------------------------------------------------

STATIC_KEYS = '{"static-connector": "static-secret-key"}'


def _gateway_config(**kwargs) -> GatewayConfig:
    return GatewayConfig("test", "billing", "data", "EU", "dataset", **kwargs)


def _jwks_from(monkeypatch, signing_keys):
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: jwks(signing_keys))


def test_oauth_refuses_static_keys_by_default_and_warns_without_values(monkeypatch, signing_keys, caplog):
    _jwks_from(monkeypatch, signing_keys)
    with caplog.at_level("WARNING", logger="refdesk.auth"):
        app = auth.AuthMiddleware(
            echo_context, _gateway_config(), keys_json=STATIC_KEYS, oauth=oauth_config(resource=RESOURCE, group_map={"analyst": GROUP})
        )
    (record,) = [r for r in caplog.records if r.name == "refdesk.auth"]
    assert "allow_static_keys_with_oauth" in record.getMessage()
    assert "static-secret-key" not in record.getMessage() and "static-connector" not in record.getMessage()
    client = TestClient(app, base_url="https://request.example.com")
    response = client.post("/mcp", headers={"Authorization": "Bearer static-secret-key"})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == f'Bearer resource_metadata="https://refdesk.example.com{METADATA}/mcp"'
    assert client.post("/other", headers={"Authorization": "Bearer static-secret-key"}).status_code == 401
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys)}"})
    assert response.status_code == 200
    assert response.json() == expected_identity("Person@example.com")


# GatewayConfig's fields as 0.2.0 shipped them, in constructor order. New fields go after these.
V020_GATEWAY_FIELDS = (
    "server_name", "billing_project", "data_project", "location", "default_dataset", "allowed_datasets",
    "authorized_view_upstream_datasets", "instructions_extra", "org", "stringline_root", "tables", "metrics",
    "concepts", "policies", "codeowners", "limits", "feedback", "telemetry", "default_groups", "allowed_hosts",
    "default_allow_dataset", "triage", "demand", "whats_new", "shipped",
)


def test_a_positional_0_2_0_gateway_config_stays_oauth_only(monkeypatch, signing_keys):
    import dataclasses

    assert tuple(f.name for f in dataclasses.fields(GatewayConfig))[:len(V020_GATEWAY_FIELDS)] == V020_GATEWAY_FIELDS
    defaults = _gateway_config()
    # A 0.2.0 caller passing every field positionally, through default_allow_dataset=True.
    leading = [getattr(defaults, name) for name in V020_GATEWAY_FIELDS[:V020_GATEWAY_FIELDS.index("default_allow_dataset")]]
    config = GatewayConfig(*leading, True)
    assert (config.default_allow_dataset, config.allow_static_keys_with_oauth) == (True, False)
    assert GatewayConfig(*(getattr(defaults, name) for name in V020_GATEWAY_FIELDS)) == defaults

    _jwks_from(monkeypatch, signing_keys)
    app = auth.AuthMiddleware(echo_context, config, keys_json=STATIC_KEYS, oauth=oauth_config(group_map={"analyst": GROUP}))
    client = TestClient(app, base_url="https://request.example.com")
    assert app.entries == []
    assert client.post("/mcp", headers={"Authorization": "Bearer static-secret-key"}).status_code == 401
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys)}"})
    assert (response.status_code, response.json()) == (200, expected_identity("Person@example.com"))


@pytest.mark.parametrize("keys_json", ["", "{}", "  {}  "])
def test_oauth_with_no_static_keys_mounted_logs_nothing(caplog, keys_json):
    with caplog.at_level("WARNING", logger="refdesk.auth"):
        app = auth.AuthMiddleware(echo_context, _gateway_config(), keys_json=keys_json, oauth=oauth_config())
    assert app.entries == []
    assert not [r for r in caplog.records if r.name == "refdesk.auth"]


@pytest.mark.parametrize("keys_json", ["not json", '{"a": ""}', '{"a": "k", "b": "k"}'])
def test_ignored_static_keys_are_not_parsed_but_enabled_ones_must_be_valid(keys_json):
    app = auth.AuthMiddleware(echo_context, _gateway_config(), keys_json=keys_json, oauth=oauth_config())
    assert app.entries == []
    with pytest.raises(ValueError, match="REFDESK_KEYS"):
        auth.AuthMiddleware(
            echo_context, _gateway_config(allow_static_keys_with_oauth=True), keys_json=keys_json, oauth=oauth_config()
        )
    with pytest.raises(ValueError, match="REFDESK_KEYS"):
        auth.AuthMiddleware(echo_context, _gateway_config(), keys_json=keys_json, oauth=None)


def test_opted_in_mixed_mode_accepts_both_and_never_retries_a_rejected_jwt(monkeypatch, signing_keys):
    _jwks_from(monkeypatch, signing_keys)
    app = auth.AuthMiddleware(
        echo_context, _gateway_config(allow_static_keys_with_oauth=True), keys_json=STATIC_KEYS,
        oauth=oauth_config(group_map={"analyst": GROUP}),
    )
    client = TestClient(app, base_url="https://request.example.com")
    response = client.post("/mcp", headers={"Authorization": "Bearer static-secret-key"})
    assert response.json() == {"actor_id": "", "groups": [GROUP], "client": "static-connector", "requester_email": ""}
    assert client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys)}"}).json() == expected_identity(
        "Person@example.com"
    )
    expired = token(signing_keys, exp=1)
    assert client.post("/mcp", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_static_only_deployments_are_unchanged():
    app = auth.AuthMiddleware(echo_context, _gateway_config(), keys_json=STATIC_KEYS)
    assert app.oauth is None
    client = TestClient(app, base_url="https://request.example.com")
    response = client.post("/mcp", headers={"Authorization": "Bearer static-secret-key"})
    assert response.json()["client"] == "static-connector"
    response = client.post("/mcp", headers={"Authorization": "Bearer wrong"})
    assert response.status_code == 401
    assert "www-authenticate" not in response.headers
    assert client.get(METADATA).status_code == 404
    with pytest.raises(ValueError, match="at least one"):
        auth.AuthMiddleware(echo_context, _gateway_config(), keys_json="{}")


# ---------------------------------------------------------------------------
# Required scopes: separate from the advertised (discovery-only) scopes
# ---------------------------------------------------------------------------


def test_advertised_scopes_are_never_required(make_client, signing_keys):
    """The stock Cloudflare Worker mints gateway JWTs with groups and no scope claim; advertising `mcp` keeps them working."""
    client = make_client(resource=RESOURCE, scopes_supported=("mcp", "offline_access"))
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys)}"})
    assert response.status_code == 200
    assert client.get(METADATA).json()["scopes_supported"] == ["mcp", "offline_access"]


@pytest.mark.parametrize(("claims", "allowed"), [
    ({"scope": "mcp refdesk:read"}, True),
    ({"scope": "openid refdesk:read profile mcp"}, True),
    ({"scp": "mcp refdesk:read"}, True),
    ({"scp": ["refdesk:read", "mcp"]}, True),
    ({"scope": "mcp refdesk:read", "scp": "garbage \x00"}, True),     # `scope` wins; `scp` is not read
    ({}, False),                                                     # absent
    ({"scope": ""}, False),
    ({"scope": "mcp"}, False),                                       # partial
    ({"scp": ["mcp"]}, False),
    ({"scope": "mcp", "scp": ["refdesk:read"]}, False),              # never a union of both claims
    ({"scope": "MCP REFDESK:READ"}, False),                          # case-sensitive
    ({"scope": "mcp:read refdesk:readonly"}, False),                 # misleading prefixes
    ({"scope": "xmcp refdesk:read2"}, False),
    ({"scope": "mcp,refdesk:read"}, False),                          # one token, not two
    ({"scope": "mcp  refdesk:read"}, False),                         # malformed: empty token
    ({"scope": "mcp\trefdesk:read"}, False),
    ({"scope": ["mcp", "refdesk:read"]}, False),                     # `scope` must be a string
    ({"scope": None}, False),
    ({"scp": ["mcp", 1]}, False),
    ({"scp": ["mcp refdesk:read"]}, False),
    ({"scp": {"mcp": True, "refdesk:read": True}}, False),
])
def test_required_scopes_need_every_scope_exactly(make_client, signing_keys, claims, allowed):
    client = make_client(resource=RESOURCE, required_scopes=("mcp", "refdesk:read"))
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, **claims)}"})
    if allowed:
        assert response.status_code == 200
        assert response.json() == expected_identity("Person@example.com")
    else:
        assert response.status_code == 403
        assert response.json() == {"error": "insufficient_scope"}
        assert response.headers["www-authenticate"] == (
            f'Bearer error="insufficient_scope", scope="mcp refdesk:read", '
            f'resource_metadata="https://refdesk.example.com{METADATA}/mcp"'
        )


def test_required_scopes_keep_401_403_and_503_distinct(make_client, signing_keys):
    client = make_client(required_scopes=("mcp",))
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, scope='mcp', exp=1)}"})
    assert (response.status_code, response.headers["www-authenticate"]) == (401, "Bearer")
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys)}"})
    assert (response.status_code, response.headers["www-authenticate"]) == (403, 'Bearer error="insufficient_scope", scope="mcp"')
    # The scope check runs before group mapping: a scoped token without a mapped group is a group failure.
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, scope='mcp', groups=[])}"})
    assert (response.status_code, response.json()) == (403, {"error": "forbidden"})
    assert "www-authenticate" not in response.headers
    app = auth.AuthMiddleware(
        echo_context, _gateway_config(), oauth=oauth_config(required_scopes=("mcp",)), jwks_client=UnreachableJWKS()
    )
    response = TestClient(app).post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, scope='mcp')}"})
    assert response.status_code == 503


@pytest.mark.parametrize("subject", ["", "   ", "\t"])
def test_a_blank_subject_is_401_even_when_the_required_scope_is_missing(make_client, signing_keys, subject):
    # The token is invalid whatever scopes it gains, so it never gets a challenge asking for more of them.
    client = make_client(required_scopes=("mcp",))
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, sub=subject)}"})
    assert (response.status_code, response.json()) == (401, {"error": "unauthorized"})
    assert response.headers["www-authenticate"] == "Bearer"
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, sub=subject, scope='mcp')}"})
    assert (response.status_code, response.json()) == (401, {"error": "unauthorized"})


def test_required_scopes_come_from_their_own_environment_variable(monkeypatch):
    set_required_oauth_env(monkeypatch)
    monkeypatch.setenv("REFDESK_OAUTH_SCOPES", "mcp, offline_access")
    assert auth.load_oauth_config_from_env().required_scopes == ()
    monkeypatch.setenv("REFDESK_OAUTH_REQUIRED_SCOPES", "mcp, refdesk:read")
    oauth = auth.load_oauth_config_from_env()
    assert (oauth.scopes_supported, oauth.required_scopes) == (("mcp", "offline_access"), ("mcp", "refdesk:read"))


@pytest.mark.parametrize("value", ["", "mcp,", "mcp read", 'mcp,"quoted"', "mcp,café"])
def test_malformed_required_scopes_fail_closed(monkeypatch, value):
    set_required_oauth_env(monkeypatch)
    monkeypatch.setenv("REFDESK_OAUTH_REQUIRED_SCOPES", value)
    with pytest.raises(ValueError, match="required_scopes"):
        auth.load_oauth_config_from_env()


# ---------------------------------------------------------------------------
# Host: one allowed Host before discovery, 405, challenges or token work
# ---------------------------------------------------------------------------


def _raw_request(app, method: str, path: str, headers: list[tuple[bytes, bytes]]) -> tuple[int, dict[str, str], bytes]:
    """One ASGI request with exactly these raw header pairs (no client adds or folds a Host)."""
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "https",
        "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": headers,
        "client": ("203.0.113.9", 4000), "server": ("10.0.0.1", 8080),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], {k.decode().lower(): v.decode() for k, v in start.get("headers", [])}, body


class CountingJWKS:
    def __init__(self, signing_keys):
        self.calls = 0
        self._client = jwt.PyJWKClient(JWKS_URI)
        self._client.fetch_data = lambda: jwks(signing_keys)

    def get_signing_key_from_jwt(self, credential):
        self.calls += 1
        return self._client.get_signing_key_from_jwt(credential)


HOST_CASES = [
    # (configured hosts, Host header values, admitted)
    (("refdesk.example.com",), ["refdesk.example.com"], True),
    (("refdesk.example.com",), ["REFDESK.Example.COM"], True),
    (("refdesk.example.com",), ["refdesk.example.com:443"], True),
    (("refdesk.example.com",), ["refdesk.example.com:8443"], False),
    (("refdesk.example.com:8443",), ["refdesk.example.com:8443"], True),
    (("refdesk.example.com",), ["evil.example.com"], False),
    (("refdesk.example.com",), ["refdesk.example.com.evil.example"], False),
    (("refdesk.example.com",), [], False),                                              # missing
    (("refdesk.example.com",), ["refdesk.example.com", "refdesk.example.com"], False),  # duplicate
    (("refdesk.example.com",), ["refdesk.example.com", "evil.example.com"], False),
    (("[::1]",), ["[::1]"], True),
    (("[::1]",), ["[::1]:443"], True),
    (("[::1]",), ["[::1]:8080"], False),
    (("[::1]:*",), ["[::1]:8080"], True),
    (("localhost:*",), ["localhost:8000"], True),
    (("localhost:*",), ["localhost"], False),
    (("localhost:*",), ["localhost:http"], False),
]


@pytest.mark.parametrize(("hosts", "values", "admitted"), HOST_CASES)
def test_outer_host_check_matches_the_mcp_transport(hosts, values, admitted):
    from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings

    allowlist = auth.transport_allowed_hosts(hosts)
    inner = TransportSecurityMiddleware(TransportSecuritySettings(allowed_hosts=allowlist))
    if len(values) == 1:
        assert auth.host_allowed(values[0], allowlist) is inner._validate_host(values[0]) is admitted
    app = auth.AuthMiddleware(echo_context, _gateway_config(allowed_hosts=hosts), keys_json=STATIC_KEYS)
    headers = [(b"host", v.encode()) for v in values] + [(b"authorization", b"Bearer static-secret-key")]
    status, _, _ = _raw_request(app, "POST", "/mcp", headers)
    assert status == (200 if admitted else 421)


@pytest.mark.parametrize(("method", "path", "credential"), [
    ("GET", METADATA, ""),
    ("GET", f"{METADATA}/mcp", ""),
    ("GET", "/mcp", ""),
    ("POST", "/mcp", ""),
    ("POST", "/mcp", "jwt"),
    ("POST", "/mcp", "static-secret-key"),
    ("GET", "/.well-known/other", ""),
])
@pytest.mark.parametrize("resource", ["", RESOURCE])
def test_a_misdirected_host_gets_421_before_anything_else(signing_keys, method, path, credential, resource):
    jwks_client = CountingJWKS(signing_keys)
    app = auth.AuthMiddleware(
        echo_context, _gateway_config(allowed_hosts=("refdesk.example.com",), allow_static_keys_with_oauth=True),
        keys_json=STATIC_KEYS, oauth=oauth_config(resource=resource, group_map={"analyst": GROUP}), jwks_client=jwks_client,
    )
    headers = [(b"host", b"evil.example.com"), (b"x-forwarded-host", b"refdesk.example.com")]
    if credential:
        value = token(signing_keys) if credential == "jwt" else credential
        headers.append((b"authorization", f"Bearer {value}".encode()))
    status, response_headers, body = _raw_request(app, method, path, headers)
    assert (status, json.loads(body)) == (421, {"error": "misdirected_request"})
    assert "www-authenticate" not in response_headers and "allow" not in response_headers
    assert b"example.com" not in body
    assert jwks_client.calls == 0


def test_health_and_lifespan_pass_before_the_host_check():
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["type"])
        if scope["type"] == "http":
            await JSONResponse({"ok": True})(scope, receive, send)

    gate = auth.AuthMiddleware(app, _gateway_config(allowed_hosts=("refdesk.example.com",)), keys_json=STATIC_KEYS)
    assert _raw_request(gate, "GET", "/health", [(b"host", b"10.0.0.1:8080")])[0] == 200
    assert _raw_request(gate, "GET", "/health", [])[0] == 200
    assert _raw_request(gate, "POST", "/health", [(b"host", b"10.0.0.1:8080")])[0] == 421

    async def receive():
        return {"type": "lifespan.startup"}

    async def send(message):
        pass

    asyncio.run(gate({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send))
    assert seen == ["http", "http", "lifespan"]


def test_an_allowed_host_keeps_public_ordering_and_ignores_forwarded_host(make_client, signing_keys):
    config = _gateway_config(allowed_hosts=("request.example.com",))
    client = make_client(config=config)
    forwarded = {"X-Forwarded-Host": "evil.example.com"}
    assert client.get("/mcp", headers=forwarded).status_code == 405
    response = client.post("/mcp", headers=forwarded)
    assert response.headers["www-authenticate"] == f'Bearer resource_metadata="https://request.example.com{METADATA}/mcp"'
    assert client.get(METADATA, headers=forwarded).json()["resource"] == "https://request.example.com/mcp"
    response = client.post("/mcp", headers={**forwarded, "Authorization": f"Bearer {token(signing_keys)}"})
    assert response.status_code == 200
    # An explicit resource wins over the Host on an allowed request.
    client = make_client(config=config, resource=RESOURCE)
    assert client.get(METADATA).json()["resource"] == RESOURCE


# ---------------------------------------------------------------------------
# Direct identity providers: pilot profiles for Microsoft Entra ID and Okta
# ---------------------------------------------------------------------------

ENTRA_TENANT = "4a5b6c7d-1111-4222-8333-9e8f7a6b5c4d"
ENTRA_ISSUER = f"https://login.microsoftonline.com/{ENTRA_TENANT}/v2.0"
ENTRA_APP_ID = "6e7b5f1c-0d2a-4b3c-9e8f-7a6b5c4d3e2f"   # the resource application's client ID: the token audience
ENTRA_SCOPE = f"{RESOURCE}/mcp.access"                  # what a client requests; the token carries scp "mcp.access"
ENTRA_OID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
ENTRA_GROUP_ID = "0f0f0f0f-1111-4222-8333-444444444444"
OKTA_ISSUER = "https://acme.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9"


def entra_config(**kwargs):
    settings = {
        "issuer": ENTRA_ISSUER,
        "audience": ENTRA_APP_ID,
        "jwks_uri": f"https://login.microsoftonline.com/{ENTRA_TENANT}/discovery/v2.0/keys",
        "authorization_servers": (f"https://login.microsoftonline.com/{ENTRA_TENANT}/oauth21/2026-08",),
        "resource": RESOURCE,
        "groups_claim": "roles",
        "group_map": {"Refdesk.Analytics": GROUP},
        "algorithms": ("RS256",),
        "scopes_supported": (ENTRA_SCOPE,),
        "required_scopes": ("mcp.access",),
        "subject_claim": "oid",
        "tenant_id": ENTRA_TENANT,
        "require_group_map": True,
        **kwargs,
    }
    return auth.OAuthConfig(**settings)


def okta_config(**kwargs):
    settings = {
        "issuer": OKTA_ISSUER,
        "audience": RESOURCE,
        "jwks_uri": f"{OKTA_ISSUER}/v1/keys",
        "resource": RESOURCE,
        "group_map": {"refdesk-analysts": GROUP},
        "algorithms": ("RS256",),
        "scopes_supported": ("mcp:read",),
        "required_scopes": ("mcp:read",),
        "require_group_map": True,
        **kwargs,
    }
    return auth.OAuthConfig(**settings)


def entra_token(signing_keys, without=(), **overrides):
    claims = {
        "iss": ENTRA_ISSUER, "aud": ENTRA_APP_ID, "sub": "pairwise-subject-for-this-app", "oid": ENTRA_OID,
        "tid": ENTRA_TENANT, "scp": "mcp.access", "roles": ["Refdesk.Analytics"], "ver": "2.0", **overrides,
    }
    # Entra sends a groups claim only when the app registration asks for one.
    return token(signing_keys, "RS256", (*without, *(() if "groups" in overrides else ("groups",))), **claims)


def okta_token(signing_keys, without=(), **overrides):
    claims = {
        "iss": OKTA_ISSUER, "aud": RESOURCE, "sub": "00u1a2b3c4d5e6f7g8h9", "scp": ["mcp:read"],
        "groups": ["refdesk-analysts", "Everyone"], **overrides,
    }
    return token(signing_keys, "RS256", without, **claims)


@pytest.fixture
def direct_client(monkeypatch, signing_keys):
    calls = []
    # The JWKS double below is the only key source, and nothing else may reach the network (an overage claim's
    # resolution endpoint included).
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: pytest.fail("unexpected network access"))

    async def app(scope, receive, send):
        calls.append(context())
        await echo_context(scope, receive, send)

    def make(oauth):
        jwks_client = jwt.PyJWKClient(oauth.jwks_uri)
        jwks_client.fetch_data = lambda: jwks(signing_keys)  # the IdP keys; nothing else is ever fetched
        client = TestClient(auth.AuthMiddleware(app, _gateway_config(), oauth=oauth, jwks_client=jwks_client),
                            base_url="https://request.example.com")
        return client, calls

    return make


def _post(client, credential):
    return client.post("/mcp", headers={"Authorization": f"Bearer {credential}"})


def _identity(issuer, subject):
    digest = hmac.new(SALT.encode(), f"{issuer}|{subject}".encode(), hashlib.sha256).hexdigest()[:32]
    return {"actor_id": f"a_{digest}", "groups": [GROUP], "client": "oauth", "requester_email": ""}


def test_entra_profile_accepts_a_delegated_user_token_and_hashes_the_tenant_object_id(direct_client, signing_keys):
    client, calls = direct_client(entra_config())
    response = _post(client, entra_token(signing_keys, scp="openid mcp.access profile"))
    assert (response.status_code, response.json()) == (200, _identity(ENTRA_ISSUER, ENTRA_OID))
    assert response.json() != _identity(ENTRA_ISSUER, "pairwise-subject-for-this-app")  # oid, never sub
    assert len(calls) == 1
    metadata = client.get(METADATA).json()
    assert metadata == {
        "resource": RESOURCE,
        "authorization_servers": [f"https://login.microsoftonline.com/{ENTRA_TENANT}/oauth21/2026-08"],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [ENTRA_SCOPE],
    }


def test_entra_profile_maps_group_object_ids(direct_client, signing_keys):
    client, _ = direct_client(entra_config(groups_claim="groups", group_map={ENTRA_GROUP_ID: GROUP}))
    response = _post(client, entra_token(signing_keys, groups=[ENTRA_GROUP_ID, "ffffffff-1111-4222-8333-444444444444"]))
    assert (response.status_code, response.json()) == (200, _identity(ENTRA_ISSUER, ENTRA_OID))


@pytest.mark.parametrize(("without", "overrides"), [
    ((), {"tid": "99999999-2222-4333-8444-555555555555"}),     # another tenant
    ((), {"tid": ENTRA_TENANT.upper()}),                        # exact match only
    (("tid",), {}),
    ((), {"tid": [ENTRA_TENANT]}),
    ((), {"tid": None}),
    ((), {"tid": "99999999-2222-4333-8444-555555555555", "scp": None}),  # wrong tenant is 401 before any scope check
    (("oid",), {}),                                             # missing oid, even with a sub present
    ((), {"oid": ""}),
    ((), {"oid": "  "}),
    ((), {"oid": ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"]}),
    ((), {"oid": None}),
    (("oid",), {"scp": None}),                                  # a missing oid is 401, never insufficient_scope
    ((), {"aud": "client-app-id"}),                             # an ID token: audience is the client, not the API
    ((), {"aud": RESOURCE}),                                    # the resource URL is not the configured audience
    ((), {"iss": f"https://sts.windows.net/{ENTRA_TENANT}/"}),  # a v1.0 token
    ((), {"iss": "https://login.microsoftonline.com/organizations/v2.0"}),
])
def test_entra_profile_rejects_tokens_from_another_tenant_or_without_an_object_id(
    direct_client, signing_keys, without, overrides
):
    client, calls = direct_client(entra_config())
    response = _post(client, entra_token(signing_keys, without, **overrides))
    assert (response.status_code, response.json()) == (401, {"error": "unauthorized"})
    assert response.headers["www-authenticate"] == f'Bearer resource_metadata="https://refdesk.example.com{METADATA}/mcp"'
    assert calls == []


@pytest.mark.parametrize("overrides", [
    {"scp": None, "idtyp": "app", "azp": "daemon-client-id"},   # app-only: an application permission in `roles`
    {"scp": None},
    {"scp": ""},
    {"scp": "User.Read"},
    {"scp": ENTRA_SCOPE},                                       # the fully qualified scope is never a token value
    {"scp": "MCP.ACCESS"},
    {"scp": ["mcp.access"], "scope": "User.Read"},              # `scope` wins and is never combined with `scp`
])
def test_entra_profile_never_admits_a_token_without_the_delegated_scope(direct_client, signing_keys, overrides):
    claims = {name: value for name, value in overrides.items() if value is not None}
    without = tuple(name for name, value in overrides.items() if value is None)
    client, calls = direct_client(entra_config())
    response = _post(client, entra_token(signing_keys, without, **claims))
    assert (response.status_code, response.json()) == (403, {"error": "insufficient_scope"})
    # The challenge names the scope a client can request, not the short token value it is compared with.
    assert response.headers["www-authenticate"] == (
        f'Bearer error="insufficient_scope", scope="{ENTRA_SCOPE}", '
        f'resource_metadata="https://refdesk.example.com{METADATA}/mcp"'
    )
    assert calls == []  # no actor was created


OVERAGE = {"_claim_names": {"groups": "src1"},  # Entra's overage marker: the groups claim itself is absent
           "_claim_sources": {"src1": {"endpoint": "https://graph.microsoft.com/v1.0/users/x/getMemberObjects"}}}


@pytest.mark.parametrize(("groups_claim", "without", "claims"), [
    ("roles", (), {"roles": []}),
    ("roles", (), {"roles": ["Refdesk.Unknown"]}),
    ("roles", (), {"roles": [GROUP]}),                          # never passed through when a map is required
    ("roles", ("roles",), {}),
    ("groups", ("roles",), OVERAGE),
    ("groups", ("roles",), {"groups": []}),
    ("groups", ("roles",), {"groups": ["ffffffff-1111-4222-8333-444444444444"]}),
])
def test_entra_profile_denies_unmapped_empty_and_overage_groups(direct_client, signing_keys, groups_claim, without, claims):
    group_map = {"Refdesk.Analytics": GROUP} if groups_claim == "roles" else {ENTRA_GROUP_ID: GROUP}
    client, calls = direct_client(entra_config(groups_claim=groups_claim, group_map=group_map))
    response = _post(client, entra_token(signing_keys, without, **claims))
    assert (response.status_code, response.json()) == (403, {"error": "forbidden"})
    assert "www-authenticate" not in response.headers
    assert calls == []


def test_okta_profile_accepts_a_custom_authorization_server_token_with_an_scp_array(direct_client, signing_keys):
    client, calls = direct_client(okta_config())
    response = _post(client, okta_token(signing_keys, scp=["openid", "mcp:read"]))
    assert (response.status_code, response.json()) == (200, _identity(OKTA_ISSUER, "00u1a2b3c4d5e6f7g8h9"))
    assert len(calls) == 1
    assert client.get(METADATA).json()["authorization_servers"] == [OKTA_ISSUER]


@pytest.mark.parametrize("overrides", [
    {"aud": "api://default"},                                   # the shared default audience
    {"aud": "https://other.acme.example/mcp"},                  # LENIENT resource validation's fallback audience
    {"iss": "https://acme.okta.com"},                           # the org authorization server
    {"iss": "https://acme.okta.com/oauth2/default"},
])
def test_okta_profile_rejects_another_audience_or_issuer(direct_client, signing_keys, overrides):
    client, calls = direct_client(okta_config())
    response = _post(client, okta_token(signing_keys, **overrides))
    assert (response.status_code, response.json()) == (401, {"error": "unauthorized"})
    assert calls == []


@pytest.mark.parametrize(("without", "overrides"), [
    (("scp",), {}), ((), {"scp": []}), ((), {"scp": ["mcp:write"]}), ((), {"scp": "mcp:write"}), ((), {"scp": ["mcp:read "]}),
])
def test_okta_profile_requires_the_delegated_scope(direct_client, signing_keys, without, overrides):
    client, calls = direct_client(okta_config())
    response = _post(client, okta_token(signing_keys, without, **overrides))
    assert (response.status_code, response.json()) == (403, {"error": "insufficient_scope"})
    assert response.headers["www-authenticate"] == (
        f'Bearer error="insufficient_scope", scope="mcp:read", resource_metadata="https://refdesk.example.com{METADATA}/mcp"'
    )
    assert calls == []


def test_okta_profile_denies_a_user_without_a_mapped_group(direct_client, signing_keys):
    client, calls = direct_client(okta_config())
    response = _post(client, okta_token(signing_keys, groups=["Everyone", "group:default/admin"]))
    assert (response.status_code, response.json()) == (403, {"error": "forbidden"})
    assert calls == []


def test_the_challenge_falls_back_to_the_required_scopes_without_advertised_ones(direct_client, signing_keys):
    client, _ = direct_client(okta_config(scopes_supported=()))
    response = _post(client, okta_token(signing_keys, scp=[]))
    assert response.headers["www-authenticate"].startswith('Bearer error="insufficient_scope", scope="mcp:read", ')
    assert "scopes_supported" not in client.get(METADATA).json()


@pytest.mark.parametrize(("kwargs", "message"), [
    ({"group_map": {}}, "non-empty group_map"),
    ({"group_map": {"Refdesk.Analytics": "not-a-cedar-group"}}, "group:<ns>/<name>"),
    ({"group_map": {"Refdesk.Analytics": GROUP, "Refdesk.Admin": "group:default/Admin"}}, "group:<ns>/<name>"),
    ({"group_map": {"Refdesk.Analytics": "group:default/" + "a" * 120}}, "group_map"),
    ({"require_group_map": "true"}, "Boolean"),
    ({"require_group_map": 1}, "Boolean"),
    ({"subject_claim": ""}, "subject_claim"),
    ({"subject_claim": "OID"}, "subject_claim"),
    ({"subject_claim": "email"}, "subject_claim"),
    ({"subject_claim": "oid", "required_scopes": ()}, "required_scopes"),
    ({"tenant_id": f" {ENTRA_TENANT}"}, "tenant_id"),
    ({"tenant_id": "a" * 129}, "tenant_id"),
    ({"tenant_id": None}, "tenant_id"),
])
def test_direct_profiles_fail_closed_at_startup(kwargs, message):
    with pytest.raises(ValueError, match=message):
        entra_config(**kwargs)


def test_an_unmapped_trusted_worker_still_passes_cedar_groups_through(make_client, signing_keys):
    # require_group_map stays off by default, so the stock Worker contract (groups, no map, no scope) is unchanged.
    client = make_client(group_map={})
    response = client.post("/mcp", headers={"Authorization": f"Bearer {token(signing_keys, groups=[GROUP, 'raw-idp-group'])}"})
    assert (response.status_code, response.json()["groups"]) == (200, [GROUP])
    assert auth.OAuthConfig(ISSUER, AUDIENCE, JWKS_URI).require_group_map is False


def set_entra_env(monkeypatch, **overrides):
    settings = {
        "ISSUER": ENTRA_ISSUER, "AUDIENCE": ENTRA_APP_ID, "JWKS_URI": f"https://login.microsoftonline.com/{ENTRA_TENANT}/discovery/v2.0/keys",
        "AUTH_SERVERS": f"https://login.microsoftonline.com/{ENTRA_TENANT}/oauth21/2026-08", "RESOURCE": RESOURCE,
        "GROUPS_CLAIM": "roles", "GROUP_MAP": json.dumps({"Refdesk.Analytics": GROUP}), "ALGORITHMS": "RS256",
        "SCOPES": ENTRA_SCOPE, "REQUIRED_SCOPES": "mcp.access", "SUBJECT_CLAIM": "oid", "TENANT_ID": ENTRA_TENANT,
        "REQUIRE_GROUP_MAP": "true", **overrides,
    }
    for name, value in settings.items():
        if value is None:
            monkeypatch.delenv(f"REFDESK_OAUTH_{name}", raising=False)
        else:
            monkeypatch.setenv(f"REFDESK_OAUTH_{name}", value)


def test_the_entra_profile_loads_from_the_environment(monkeypatch):
    set_entra_env(monkeypatch)
    assert auth.load_oauth_config_from_env() == entra_config()


@pytest.mark.parametrize(("overrides", "message"), [
    ({"REQUIRE_GROUP_MAP": "TRUE"}, "REQUIRE_GROUP_MAP"),
    ({"REQUIRE_GROUP_MAP": "1"}, "REQUIRE_GROUP_MAP"),
    ({"REQUIRE_GROUP_MAP": "yes"}, "REQUIRE_GROUP_MAP"),
    ({"REQUIRE_GROUP_MAP": ""}, "REQUIRE_GROUP_MAP"),
    ({"REQUIRE_GROUP_MAP": " true"}, "REQUIRE_GROUP_MAP"),
    ({"GROUP_MAP": None}, "non-empty group_map"),
    ({"GROUP_MAP": "{}"}, "non-empty group_map"),
    ({"GROUP_MAP": json.dumps({"Refdesk.Analytics": "not-a-cedar-group"})}, "group:<ns>/<name>"),
    ({"TENANT_ID": ""}, "TENANT_ID"),
    ({"TENANT_ID": f"{ENTRA_TENANT} "}, "tenant_id"),
    ({"SUBJECT_CLAIM": ""}, "subject_claim"),
    ({"SUBJECT_CLAIM": "oid "}, "subject_claim"),
    ({"REQUIRED_SCOPES": None}, "required_scopes"),
])
def test_a_malformed_direct_profile_environment_fails_closed(monkeypatch, overrides, message):
    set_entra_env(monkeypatch, **overrides)
    with pytest.raises(ValueError, match=message):
        auth.load_oauth_config_from_env()
    with pytest.raises(ValueError, match=message):
        auth.AuthMiddleware(echo_context, _gateway_config())


def test_an_unset_or_false_group_map_requirement_keeps_the_worker_default(monkeypatch):
    set_required_oauth_env(monkeypatch)
    oauth = auth.load_oauth_config_from_env()
    assert (oauth.subject_claim, oauth.tenant_id, oauth.require_group_map, oauth.group_map) == ("sub", "", False, {})
    monkeypatch.setenv("REFDESK_OAUTH_REQUIRE_GROUP_MAP", "false")
    assert auth.load_oauth_config_from_env().require_group_map is False


# OAuthConfig's fields as 0.2.1 shipped them, in constructor order. New fields go after these.
V021_OAUTH_FIELDS = (
    "issuer", "audience", "jwks_uri", "authorization_servers", "resource", "groups_claim", "group_map", "client_name",
    "algorithms", "leeway_s", "scopes_supported", "required_scopes",
)


def test_a_positional_0_2_1_oauth_config_keeps_its_meaning():
    import dataclasses

    assert tuple(f.name for f in dataclasses.fields(auth.OAuthConfig))[:len(V021_OAUTH_FIELDS)] == V021_OAUTH_FIELDS
    values = (ISSUER, AUDIENCE, JWKS_URI, (ISSUER,), RESOURCE, "roles", {"analyst": GROUP}, "worker", ("ES256",), 10,
              ("mcp",), ("mcp",))
    config = auth.OAuthConfig(*values)
    assert config == auth.OAuthConfig(**dict(zip(V021_OAUTH_FIELDS, values, strict=True)))
    assert (config.subject_claim, config.tenant_id, config.require_group_map) == ("sub", "", False)
