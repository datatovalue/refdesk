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

    def make(**kwargs):
        oauth = oauth_config(**{"group_map": {"analyst": GROUP}, **kwargs})
        app = auth.AuthMiddleware(echo_context, GatewayConfig("test", "billing", "data", "EU", "dataset"), oauth=oauth)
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


def _email_client(feedback: FeedbackConfig, **kwargs):
    config = GatewayConfig("test", "billing", "data", "EU", "dataset", feedback=feedback)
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
    client = _email_client(FeedbackConfig(requester_identity="email"), keys_json='{"static": "static-key"}')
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
    if scopes is not None:
        monkeypatch.setenv("REFDESK_OAUTH_SCOPES", scopes)
    app = auth.AuthMiddleware(echo_context, GatewayConfig("test", "billing", "data", "EU", "dataset"))
    metadata = TestClient(app, base_url="https://request.example.com").get(METADATA).json()
    assert metadata.get("scopes_supported") == advertised
    assert ("scopes_supported" in metadata) is (advertised is not None)


@pytest.mark.parametrize("path", [METADATA, f"{METADATA}/mcp"])
def test_oauth_metadata_and_request_host_fallback(make_client, path):
    client = make_client()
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

    config = GatewayConfig("test", "billing", "data", "EU", "dataset", feedback=FeedbackConfig(requester_identity="email"))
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
