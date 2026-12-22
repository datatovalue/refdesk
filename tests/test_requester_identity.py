"""feedback.requester_identity (none | hashed | email), asserted on the JSON lines refdesk actually emits.

`none` must leave no key on the feedback line that joins it to request or query telemetry, even though the
ambient request context (rid, trace, session) is populated. `email` records a verified OAuth email on the
feedback line only: never on another event, a job label or a tool result.
"""
from __future__ import annotations

import json
import logging
import re
import time
from contextlib import contextmanager
from dataclasses import replace

import jsonschema
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient
from test_server_and_triage import OBS_CONFIG, REQUEST_SQL, ROOT, SCHEMAS_DIR, FakeBQClient, _caller

from refdesk import server, telemetry
from refdesk.config import FeedbackConfig, load_gateway_config
from refdesk.feedback import FeedbackRejected, RateLimiter, build_feedback_event
from refdesk.server import GatewayRuntime, ToolError, build_asgi_app, create_mcp_server
from refdesk.telemetry import current_requester_email, current_session_id

ISSUER = "https://idp.example.com"
AUDIENCE = "refdesk-api"
GROUP = "group:default/analytics"
STATIC_KEY = "requester-identity-static-key-0123"
EMAIL = "Alice.Example@Example.com"
RECORDED = EMAIL.lower()
SESSION = "session-requester-0001"
TRACE = "0123456789abcdef0123456789abcdef"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", "MCP-Protocol-Version": "2025-06-18"}
FEEDBACK_ARGS = {"kind": "data_gap", "summary": "Need a language breakdown on request activity.", "related_job_id": "bquxjob_prior_1"}
MALFORMED_VERIFIED_EMAILS = {
    "consecutive_local_dots": "alice..smith@example.com",
    "leading_local_dot": ".alice@example.com",
    "trailing_local_dot": "alice.@example.com",
    "leading_label_hyphen": "alice..smith@-example.com",
    "trailing_label_hyphen": "alice@example-.com",
    "interior_label_hyphen": "alice@example.-sub.com",
    "long_local": "a" * 65 + "@example.com",
    "long_label": "alice@" + "a" * 64 + ".com",
    "short_tld": "alice@example.c",
    "non_alpha_tld": "alice@example.c0",
    "long_tld": "alice@example." + "a" * 64,
    "empty_a_label_tld": "alice@example.xn--",
    "truncated_a_label_tld": "alice@example.xn--0",
    "trailing_a_label_hyphen": "alice@example.xn--a-",
    "long_a_label_tld": "alice@example.xn--" + "a" * 60,
}

TELEMETRY = jsonschema.Draft202012Validator(json.loads((SCHEMAS_DIR / "telemetry.v1.schema.json").read_text(encoding="utf-8")))
FEEDBACK = jsonschema.Draft202012Validator(
    json.loads((SCHEMAS_DIR / "feedback.v1.schema.json").read_text(encoding="utf-8")),
    format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
)


def _config(mode: str):
    """The observatory with one requester-identity mode. These tests compare static-key and OAuth callers of one
    deployment, so they opt in to accepting static keys alongside OAuth."""
    cfg = load_gateway_config(OBS_CONFIG)
    return replace(cfg, feedback=replace(cfg.feedback, requester_identity=mode), allow_static_keys_with_oauth=True)


def _emitted(caplog) -> list[str]:
    """The exact JSON lines refdesk writes to stdout (JsonLineFormatter adds `severity` and `logger`)."""
    formatter = telemetry.JsonLineFormatter()
    return [formatter.format(record) for record in caplog.records if record.name == telemetry.LOGGER_NAME]


@contextmanager
def _ambient(rid="rid-ambient-1", trace=TRACE, session=SESSION, actor="a_ambientactor", email=RECORDED):
    """Request context as AuthMiddleware and RequestLog would leave it for one OAuth call."""
    tokens = [
        (var, var.set(value))
        for var, value in (
            (telemetry.current_rid, rid), (telemetry.current_trace_id, trace), (current_session_id, session),
            (current_requester_email, email),
        )
    ]
    try:
        with _caller(client="oauth", groups=(GROUP,), actor=actor, rid=rid, trace=trace):
            yield
    finally:
        for var, token in reversed(tokens):
            var.reset(token)


# ---------------------------------------------------------------------------
# H2: the emitted feedback line under each mode, with the ambient context populated
# ---------------------------------------------------------------------------

EXPECTED_FEEDBACK = {
    "none": {"related_job_id": "", "requester_email": ""},
    "hashed": {"actor_id": "a_ambientactor", "rid": "rid-ambient-1", "trace_id": TRACE, "mcp_session_id": SESSION,
               "related_job_id": "bquxjob_prior_1", "requester_email": ""},
    "email": {"actor_id": "a_ambientactor", "rid": "rid-ambient-1", "trace_id": TRACE, "mcp_session_id": SESSION,
              "related_job_id": "bquxjob_prior_1", "requester_email": RECORDED},
}


@pytest.mark.parametrize("mode", EXPECTED_FEEDBACK)
def test_feedback_line_names_only_what_the_mode_allows_despite_ambient_context(caplog, mode):
    runtime = GatewayRuntime(_config(mode), bq_client=FakeBQClient())
    with _ambient(), caplog.at_level(logging.INFO, logger=telemetry.LOGGER_NAME):
        result = runtime.report_feedback(**FEEDBACK_ARGS)
        runtime.list_tables()  # a non-feedback event in the same request context
    feedback_line, other_line = _emitted(caplog)
    feedback, other = json.loads(feedback_line), json.loads(other_line)
    TELEMETRY.validate(feedback)
    TELEMETRY.validate(other)
    assert feedback["event"] == "feedback"
    assert {key: feedback.get(key) for key in EXPECTED_FEEDBACK[mode]} == EXPECTED_FEEDBACK[mode]
    if mode == "none":
        assert all(key not in feedback for key in ("actor_id", "rid", "trace_id", "mcp_session_id"))
        for value in ("rid-ambient-1", TRACE, SESSION, "a_ambientactor", "bquxjob_prior_1", RECORDED):
            assert value not in feedback_line
    # The ambient context was populated: other events still carry it, and never the email.
    assert (other["rid"], other["trace_id"], other["mcp_session_id"], other["actor_id"]) == (
        "rid-ambient-1", TRACE, SESSION, "a_ambientactor"
    )
    assert "requester_email" not in other and RECORDED not in other_line
    assert RECORDED not in json.dumps(result)
    assert feedback["actor_groups"] == [GROUP] and feedback["client"] == "oauth"


def test_none_mode_still_rate_limits_each_real_actor():
    cfg = _config("none")
    runtime = GatewayRuntime(replace(cfg, feedback=replace(cfg.feedback, rate_limit_per_hour=1)), bq_client=FakeBQClient())
    with _ambient(actor="a_first"):
        runtime.report_feedback(**FEEDBACK_ARGS)
        with pytest.raises(ToolError, match="rate limit"):
            runtime.report_feedback(**FEEDBACK_ARGS)
    with _ambient(actor="a_second"):
        runtime.report_feedback(**FEEDBACK_ARGS)


def test_safe_log_attaches_ambient_context_only_when_asked(caplog):
    with _ambient(), caplog.at_level(logging.INFO, logger=telemetry.LOGGER_NAME):
        telemetry.safe_log(lambda: {"event": "feedback", "rid": "", "trace_id": ""}, attach_context=False)
        telemetry.safe_log(lambda: {"event": "feedback", "rid": "", "trace_id": ""})
    detached, attached = (json.loads(line) for line in _emitted(caplog))
    assert (detached["rid"], detached["trace_id"]) == ("", "") and "mcp_session_id" not in detached
    assert (attached["rid"], attached["trace_id"], attached["mcp_session_id"]) == ("rid-ambient-1", TRACE, SESSION)


def test_safe_log_drops_requester_email_from_every_other_event(caplog):
    with caplog.at_level(logging.INFO, logger=telemetry.LOGGER_NAME):
        for event in ("query", "request", "table_inspect", "policy_denied"):
            telemetry.safe_log(lambda: {"event": event, "requester_email": RECORDED})
        telemetry.safe_log(lambda: {"event": "feedback", "requester_email": RECORDED})
        telemetry.safe_log(lambda: {"event": "feedback", "requester_email": ""})
    lines = [json.loads(line) for line in _emitted(caplog)]
    assert [line.get("requester_email") for line in lines] == [None, None, None, None, RECORDED, ""]


# ---------------------------------------------------------------------------
# The feedback event builder
# ---------------------------------------------------------------------------


def _build(mode: str, **overrides):
    fields = {
        "client": "oauth", "actor_id": "a_0123456789abcdef", "actor_groups": (GROUP,), "rid": "rid-1", "trace_id": TRACE,
        "kind": "data_gap", "summary": "The report needs a language breakdown.", "related_job_id": "bquxjob_prior_1",
    }
    return build_feedback_event(config=_config(mode), rate_limiter=RateLimiter(10), **(fields | overrides))


def test_email_mode_records_the_lowercased_email_once_and_the_cloudevent_validates():
    payload = _build("email", requester_email=EMAIL)
    FEEDBACK.validate(payload.cloudevent)
    assert payload.cloudevent["data"]["requester_email"] == RECORDED
    assert payload.log_record["requester_email"] == RECORDED
    assert json.dumps(payload.log_record).count(RECORDED) == 1


@pytest.mark.parametrize("mode", ["hashed", "none"])
def test_other_modes_never_record_a_passed_email(mode):
    payload = _build(mode, requester_email=EMAIL)
    FEEDBACK.validate(payload.cloudevent)
    assert "requester_email" not in payload.cloudevent["data"] and payload.log_record["requester_email"] == ""
    assert RECORDED not in json.dumps(payload.log_record).lower()


@pytest.mark.parametrize("mode", ["hashed", "email", "none"])
def test_anonymous_omits_request_identity_keys_in_any_mode(mode):
    payload = _build(mode, anonymous=True, requester_email=EMAIL)
    FEEDBACK.validate(payload.cloudevent)
    assert not {"actor_id", "rid", "trace_id", "related_job_id", "requester_email"} & set(payload.cloudevent["data"])
    record = payload.log_record
    assert all(key not in record for key in ("actor_id", "rid", "trace_id", "mcp_session_id"))
    assert (record["related_job_id"], record["requester_email"]) == ("", "")


@pytest.mark.parametrize("email", [
    "no-at-sign", "a@b", "alice@example.com\n", "Alice <alice@example.com>", "al'ice@example.com", "al\"ice@example.com",
    "alice@exa mple.com", "álice@example.com", "alice@example.com,bob@example.com", "a" * 243 + "@example.com",
])
def test_email_mode_rejects_a_malformed_requester_email(email):
    with pytest.raises(FeedbackRejected, match="requester_email"):
        _build("email", requester_email=email)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("event", ["request", "request_received", "query", "query_rejected", "table_inspect", "policy_denied"])
@pytest.mark.parametrize("value", ["", RECORDED])
def test_telemetry_schema_allows_requester_email_only_on_feedback_events(event, value):
    with pytest.raises(jsonschema.ValidationError):
        TELEMETRY.validate({"event": event, "logger": "refdesk", "severity": "INFO", "requester_email": value})
    TELEMETRY.validate({"event": "feedback", "logger": "refdesk", "severity": "INFO", "requester_email": value})


@pytest.mark.parametrize("value", ["not-an-email", "a" * 243 + "@example.com", "alice@example.com\nbob", 1, None])
def test_schemas_reject_a_malformed_requester_email(value):
    with pytest.raises(jsonschema.ValidationError):
        TELEMETRY.validate({"event": "feedback", "logger": "refdesk", "severity": "INFO", "requester_email": value})
    cloudevent = _build("hashed").cloudevent
    with pytest.raises(jsonschema.ValidationError):
        FEEDBACK.validate({**cloudevent, "data": {**cloudevent["data"], "requester_email": value}})


def test_feedback_schema_requester_email_is_optional_and_bounded():
    data = FEEDBACK.schema["properties"]["data"]
    assert "requester_email" not in data["required"] and data["properties"]["requester_email"]["maxLength"] == 254


@pytest.mark.parametrize("email", MALFORMED_VERIFIED_EMAILS.values(), ids=MALFORMED_VERIFIED_EMAILS)
@pytest.mark.parametrize("schema", ["feedback", "telemetry"])
def test_email_schemas_reject_malformed_atoms_or_labels(email, schema):
    with pytest.raises(jsonschema.ValidationError, match="requester_email|does not match"):
        if schema == "feedback":
            cloudevent = _build("hashed").cloudevent
            cloudevent["data"]["requester_email"] = email
            FEEDBACK.validate(cloudevent)
        else:
            TELEMETRY.validate({"event": "feedback", "logger": "refdesk", "severity": "INFO", "requester_email": email})


# ---------------------------------------------------------------------------
# Tool description
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["none", "hashed", "email"])
def test_report_feedback_description_discloses_email_recording_only_in_email_mode(mode):
    mcp, _ = create_mcp_server(_config(mode), bq_client=FakeBQClient())
    description = {t.name: t.description for t in mcp._tool_manager.list_tools()}["report_feedback"]
    disclosure = " Their verified sign-in email is recorded with each report; tell the user when confirming."
    assert description.endswith(disclosure) is (mode == "email")
    assert len(description) < 250


# ---------------------------------------------------------------------------
# Over HTTP: AuthMiddleware -> RequestLog -> MCP, modes x callers
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def idp_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def gateway(monkeypatch, caplog, idp_key):
    """`make(mode)` serves the observatory fixture with OAuth and one static key; events land in `caplog`."""
    monkeypatch.setenv("REFDESK_OAUTH_ISSUER", ISSUER)
    monkeypatch.setenv("REFDESK_OAUTH_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("REFDESK_OAUTH_JWKS_URI", f"{ISSUER}/jwks")
    monkeypatch.setenv("REFDESK_ACTOR_HASH_SALT", "requester-identity-salt")
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(idp_key.public_key()))
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _: {"keys": [{**public, "kid": "k1"}]})
    logger = logging.getLogger(telemetry.LOGGER_NAME)
    caplog.set_level(logging.INFO, logger=telemetry.LOGGER_NAME)
    logger.addHandler(caplog.handler)  # build_asgi_app replaces the root handlers caplog normally uses
    clients: list[TestClient] = []

    def make(mode: str, bq: FakeBQClient | None = None) -> TestClient:
        app, _ = build_asgi_app(_config(mode), bq_client=bq or FakeBQClient(), keys_json=json.dumps({"static": STATIC_KEY}))
        client = TestClient(app)
        client.__enter__()
        clients.append(client)
        return client

    yield make
    for client in clients:
        client.__exit__(None, None, None)
    logger.removeHandler(caplog.handler)


def _credential(idp_key, claims: dict | None) -> str:
    if claims is None:
        return STATIC_KEY
    base = {"iss": ISSUER, "aud": AUDIENCE, "sub": "subject-1", "exp": int(time.time()) + 600, "groups": [GROUP]}
    return jwt.encode({**base, **claims}, idp_key, algorithm="RS256", headers={"kid": "k1"})


def _call(client: TestClient, credential: str, tool: str, arguments: dict) -> dict:
    headers = dict(MCP_HEADERS, Authorization=f"Bearer {credential}")
    headers.update({"Mcp-Session-Id": SESSION, "X-Cloud-Trace-Context": f"{TRACE}/1"})
    response = client.post(
        "/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
    )
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["isError"] is False, result
    return result


CALLERS = {
    "static_key": None,
    "jwt_without_email": {},
    "jwt_email_without_email_verified": {"email": EMAIL},
    "jwt_email_verified_false": {"email": EMAIL, "email_verified": False},
    "jwt_email_verified_string": {"email": EMAIL, "email_verified": "true"},
    "jwt_email_verified_one": {"email": EMAIL, "email_verified": 1},
    "jwt_email_verified": {"email": EMAIL, "email_verified": True},
}


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("mode", ["none", "hashed", "email"])
def test_emitted_feedback_line_per_mode_and_caller(gateway, caplog, idp_key, mode, caller):
    client = gateway(mode)
    result = _call(client, _credential(idp_key, CALLERS[caller]), "report_feedback", FEEDBACK_ARGS)
    assert EMAIL.lower() not in json.dumps(result).lower()

    lines = _emitted(caplog)
    events = [json.loads(line) for line in lines]
    for event in events:
        TELEMETRY.validate(event)
    [feedback] = [e for e in events if e["event"] == "feedback"]
    [request] = [e for e in events if e["event"] == "request"]
    recorded = RECORDED if (mode, caller) == ("email", "jwt_email_verified") else ""
    assert feedback["requester_email"] == recorded
    for line, event in zip(lines, events):
        if event["event"] != "feedback":
            assert "requester_email" not in event and RECORDED not in line.lower()

    # The request event always carries the ambient context; the feedback line only outside `none`.
    assert (request["rid"], request["trace_id"], request["mcp_session_id"]) != ("", "", "")
    if mode == "none":
        assert all(key not in feedback for key in ("actor_id", "rid", "trace_id", "mcp_session_id"))
        assert feedback["related_job_id"] == ""
        feedback_line = lines[events.index(feedback)]
        assert request["rid"] not in feedback_line and SESSION not in feedback_line and TRACE not in feedback_line
    else:
        assert (feedback["rid"], feedback["trace_id"], feedback["mcp_session_id"]) == (request["rid"], TRACE, SESSION)
        assert feedback["actor_id"] == request.get("actor_id", "")  # non-feedback events drop empty fields
        assert feedback["actor_id"].startswith("a_") is (caller != "static_key")


@pytest.mark.parametrize("email", MALFORMED_VERIFIED_EMAILS.values(), ids=MALFORMED_VERIFIED_EMAILS)
def test_malformed_verified_email_is_not_recorded(gateway, caplog, idp_key, email):
    client = gateway("email")
    credential = _credential(idp_key, {"email": email, "email_verified": True})
    _call(client, credential, "report_feedback", FEEDBACK_ARGS)
    events = [json.loads(line) for line in _emitted(caplog)]
    [feedback] = [event for event in events if event["event"] == "feedback"]
    assert feedback["requester_email"] == ""
    TELEMETRY.validate(feedback)


@pytest.mark.parametrize(
    "email",
    ["alice@example.xn--p1ai", "alice@example.XN--P1AI", f"alice@example.xn--41{'a' * 57}", "alice@xn--fa-hia.de"],
    ids=["lowercase", "uppercase", "max_length", "idna2008_eszett"],
)
def test_verified_email_with_a_label_tld_is_recorded(gateway, caplog, idp_key, monkeypatch, email):
    cloudevents = []

    def capture_cloudevent(**kwargs):
        payload = build_feedback_event(**kwargs)
        cloudevents.append(payload.cloudevent)
        return payload

    monkeypatch.setattr(server, "build_feedback_event", capture_cloudevent)
    client = gateway("email")
    credential = _credential(idp_key, {"email": email, "email_verified": True})
    _call(client, credential, "report_feedback", FEEDBACK_ARGS)

    events = [json.loads(line) for line in _emitted(caplog)]
    [feedback] = [event for event in events if event["event"] == "feedback"]
    assert feedback["requester_email"] == email.lower()
    TELEMETRY.validate(feedback)
    [cloudevent] = cloudevents
    assert cloudevent["data"]["requester_email"] == email.lower()
    FEEDBACK.validate(cloudevent)


def test_a_verified_email_reaches_only_the_feedback_line(gateway, caplog, idp_key):
    bq = FakeBQClient()
    client = gateway("email", bq)
    credential = _credential(idp_key, CALLERS["jwt_email_verified"])
    results = [
        _call(client, credential, "list_tables", {}),
        _call(client, credential, "run_query", {"sql": REQUEST_SQL}),
        _call(client, credential, "report_feedback", FEEDBACK_ARGS),
    ]
    assert all(RECORDED not in json.dumps(result).lower() for result in results)
    labels = bq.job_configs[-1].labels
    assert labels["actor"].startswith("a_") and not any("alice" in value for value in labels.values())
    lines = _emitted(caplog)
    carrying = [json.loads(line)["event"] for line in lines if "alice" in line.lower()]
    assert carrying == ["feedback"]
    assert {json.loads(line)["event"] for line in lines} >= {"request_received", "table_inspect", "query", "request", "feedback"}


def test_requester_identity_defaults_to_hashed():
    assert FeedbackConfig().requester_identity == "hashed"
    assert load_gateway_config(ROOT / "examples" / "acme-commerce" / "gateway.yaml").feedback.requester_identity == "hashed"
    assert load_gateway_config(OBS_CONFIG).feedback.requester_identity == "email"


# ---------------------------------------------------------------------------
# gateway_context: the connection as the caller sees it, never who they are
# ---------------------------------------------------------------------------

ALL_TOOLSETS = ["catalog", "metrics", "concepts", "query", "feedback"]


def _gateway_context(client: TestClient, credential: str, query: str = "") -> tuple[dict, str]:
    """The structured result of a gateway_context call, and the raw HTTP body it came in."""
    headers = dict(MCP_HEADERS, Authorization=f"Bearer {credential}")
    response = client.post(f"/mcp{query}", headers=headers, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "gateway_context", "arguments": {}},
    })
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["isError"] is False, result
    return result["structuredContent"], response.text


def _expected_context(cfg, **fields) -> dict:
    return {
        "server_name": cfg.server_name, "location": cfg.location,
        "max_bytes_billed_gib": cfg.limits.max_bytes_billed / 2**30, "dry_run_cap_gib": cfg.limits.dry_run_cap / 2**30,
        "max_rows": cfg.limits.max_rows,
        "max_partition_span_days": cfg.limits.max_partition_span_days, **fields,
    }


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("mode", ["hashed", "email"])
def test_gateway_context_describes_the_connection_without_actor_id_digest_or_email(gateway, caplog, idp_key, mode, caller):
    cfg = _config(mode)
    context, raw = _gateway_context(gateway(mode), _credential(idp_key, CALLERS[caller]))
    oauth = CALLERS[caller] is not None
    assert context == _expected_context(
        cfg, client="oauth" if oauth else "static", auth="oauth" if oauth else "api_key",
        actor_groups=[GROUP] if oauth else list(cfg.default_groups), visible_toolsets=ALL_TOOLSETS, feedback_enabled=True,
    )
    actor_ids = {json.loads(line).get("actor_id") for line in _emitted(caplog)} - {None, ""}
    assert actor_ids if oauth else not actor_ids  # the request log saw the caller's pseudonymous ID ...
    for secret in (*actor_ids, cfg.config_digest, cfg.config_digest[:12], EMAIL, RECORDED, "subject-1"):
        assert secret not in raw  # ... and the tool returned none of it
    assert not re.search(r"[0-9a-f]{12}", raw)


@pytest.mark.parametrize(("query", "toolsets"), [
    ("?toolsets=catalog", ["catalog"]),
    ("?toolsets=catalog,query", ["catalog", "query"]),
    ("?read_only=true", ALL_TOOLSETS[:-1]),
    ("?toolsets=catalog,feedback&read_only=true", ["catalog"]),
])
def test_gateway_context_names_only_the_visible_toolsets_and_offers_feedback_only_when_visible(gateway, query, toolsets):
    context, _ = _gateway_context(gateway("hashed"), STATIC_KEY, query)
    assert (context["visible_toolsets"], context["feedback_enabled"]) == (toolsets, False)


def test_gateway_context_with_feedback_disabled_names_no_feedback_toolset(gateway):
    cfg = _config("hashed")
    off = replace(cfg, feedback=replace(cfg.feedback, enabled=False))
    app, _ = build_asgi_app(off, bq_client=FakeBQClient(), keys_json=json.dumps({"static": STATIC_KEY}))
    with TestClient(app) as client:
        context, _ = _gateway_context(client, STATIC_KEY)
    assert (context["visible_toolsets"], context["feedback_enabled"]) == (ALL_TOOLSETS[:-1], False)


def test_gateway_context_cleans_the_client_name(gateway):
    hostile = "static\u202e\x1b[31m\U000e0041"
    app, _ = build_asgi_app(_config("hashed"), bq_client=FakeBQClient(), keys_json=json.dumps({hostile: STATIC_KEY}))
    with TestClient(app) as client:
        context, _ = _gateway_context(client, STATIC_KEY)
    assert context["client"] == "static"


@pytest.mark.parametrize("mode", ["hashed", "email"])
def test_gateway_context_returns_no_email_address_from_email_shaped_labels(gateway, monkeypatch, idp_key, mode):
    """Operator labels may be email-shaped: a static key named after a person, a group mapped to a Google group, an OAuth
    client name, the server name. Each address is replaced in both result representations, for both sign-in types."""
    analyst, team = "analyst@acme.example", "data-team@acme.example"
    monkeypatch.setenv("REFDESK_OAUTH_CLIENT_NAME", analyst)
    monkeypatch.setenv("REFDESK_OAUTH_GROUP_MAP", json.dumps({"data-team": team, GROUP: GROUP}))
    cfg = replace(_config(mode), server_name=f"Acme warehouse (owner {team})")
    keys = json.dumps({analyst: {"key": STATIC_KEY, "groups": [team, GROUP]}})
    app, _ = build_asgi_app(cfg, bq_client=FakeBQClient(), keys_json=keys)
    oauth = _credential(idp_key, {"groups": ["data-team", GROUP], "email": EMAIL, "email_verified": True})
    with TestClient(app) as client:
        for credential, auth in ((STATIC_KEY, "api_key"), (oauth, "oauth")):
            context, raw = _gateway_context(client, credential)
            for address in (analyst, team, EMAIL, RECORDED):
                assert address not in raw
            assert "@" not in raw
            assert context == _expected_context(
                cfg, server_name="[redacted]", client="[redacted]", auth=auth,
                actor_groups=["[redacted]", GROUP], visible_toolsets=ALL_TOOLSETS, feedback_enabled=True,
            )


def test_gateway_context_reports_the_billing_cap_and_the_dry_run_cap_separately(gateway):
    cfg = _config("hashed")
    split = replace(cfg, limits=replace(cfg.limits, max_bytes_billed=10 * 2**30, max_dry_run_bytes=2**30))
    app, _ = build_asgi_app(split, bq_client=FakeBQClient(), keys_json=json.dumps({"static": STATIC_KEY}))
    with TestClient(app) as client:
        context, _ = _gateway_context(client, STATIC_KEY)
    assert (context["max_bytes_billed_gib"], context["dry_run_cap_gib"]) == (10.0, 1.0)


def test_gateway_context_is_hidden_with_its_toolset(gateway):
    headers = dict(MCP_HEADERS, Authorization=f"Bearer {STATIC_KEY}")
    response = gateway("hashed").post("/mcp?toolsets=metrics", headers=headers, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "gateway_context", "arguments": {}},
    })
    assert response.json()["error"] == {"code": -32602, "message": "Unknown tool: gateway_context"}


def test_gateway_context_description_is_short_and_names_no_other_tool_or_toolset():
    mcp, _ = create_mcp_server(_config("hashed"), bq_client=FakeBQClient())
    (tool,) = [t for t in mcp._tool_manager.list_tools() if t.name == "gateway_context"]
    assert len(tool.description) < 250 and tool.annotations.read_only_hint is True
    others = {t.name for t in mcp._tool_manager.list_tools()} - {"gateway_context"}
    named = set(re.findall(r"\b[a-z_]+\b", tool.description)) & (others | set(ALL_TOOLSETS[1:]))
    assert not named, named
