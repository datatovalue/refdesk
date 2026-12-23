"""v0.4 #23: a feedback rate-limit refusal says exactly when the next report is allowed.

`feedback.rate_limit_per_hour` stays a strict ceiling per `(client, actor_id)`: at most that many accepted reports in
any 3600 seconds, and every caller of one static key shares one budget. A refused report now names the wait in words
and in exact seconds, `(<n>s)`, counted to the moment the oldest accepted report leaves the window, so a retry at that
second succeeds and none before it does.

Each test asserts the new refusal text, which a gateway without the feature never writes, so each fails on its own
there.
"""
from __future__ import annotations

import math
import re
from dataclasses import replace

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from test_mcp_contract import ACME, VERSIONS, VALID_ARGS, _call, _gateway, _success, _tool_error, _wire
from test_server_and_triage import OBS_CONFIG, FakeBQClient, _caller

from refdesk.config import load_gateway_config
from refdesk.feedback import FeedbackRejected, RateLimiter
from refdesk.server import GatewayRuntime

KEY = "claude_ai:a_1234567890abcdef"
T0 = 1_000.0
TAIL = "Do not retry before then; if it cannot wait, ask the user to follow up directly with their data team."


def _refusal(limiter: RateLimiter, now: float, key: str = KEY) -> str:
    with pytest.raises(FeedbackRejected) as raised:
        limiter.check_and_record(key, now=now)
    return str(raised.value)


@pytest.mark.parametrize(("elapsed", "wait"), [
    (3599.0, "less than a minute (1s)"),
    (3599.5, "less than a minute (1s)"),      # whole seconds, rounded up: never too early
    (3555.0, "less than a minute (45s)"),
    (3540.0, "1 minute (60s)"),
    (3529.0, "about 1 minute (71s)"),
    (3510.0, "about 2 minutes (90s)"),
    (1100.0, "about 42 minutes (2500s)"),
    (1080.0, "42 minutes (2520s)"),
    (0.0, "60 minutes (3600s)"),              # refused at the very instant of the report that filled the window
])
def test_a_refusal_names_the_exact_seconds_until_the_oldest_report_leaves_the_window(elapsed, wait):
    limiter = RateLimiter(max_per_hour=1)
    limiter.check_and_record(KEY, now=T0)
    assert _refusal(limiter, T0 + elapsed) == (
        f"Feedback rate limit reached (1 submission per hour). Next report allowed in {wait}. {TAIL}"
    )


def test_a_retry_at_the_named_second_is_accepted_and_one_before_it_is_not():
    limiter = RateLimiter(max_per_hour=1)
    limiter.check_and_record(KEY, now=T0)
    assert "(45s)" in _refusal(limiter, T0 + 3555)
    assert "(1s)" in _refusal(limiter, T0 + 3599.999)  # still inside the hour
    limiter.check_and_record(KEY, now=T0 + 3555 + 45)  # exactly 3600 s after the first report: accepted
    # That report starts a full window of its own.
    assert "(3600s)" in _refusal(limiter, T0 + 3600)
    limiter.check_and_record(KEY, now=T0 + 7200)


def test_the_oldest_accepted_report_decides_the_wait_and_the_ceiling_holds():
    limiter = RateLimiter(max_per_hour=3)
    for minute in (0, 10, 20):
        limiter.check_and_record(KEY, now=T0 + minute * 60)
    assert _refusal(limiter, T0 + 1_500) == (
        "Feedback rate limit reached (3 submissions per hour). Next report allowed in 35 minutes (2100s). " + TAIL
    )
    limiter.check_and_record(KEY, now=T0 + 3_600)  # the report at minute 0 has left the window
    # Minutes 10, 20 and 60 now fill it: the report at minute 10 decides the next wait.
    assert "Next report allowed in about 10 minutes (599s)." in _refusal(limiter, T0 + 3_601)
    assert "(1s)" in _refusal(limiter, T0 + 4_199.5)
    limiter.check_and_record(KEY, now=T0 + 4_200)


def test_no_window_of_3600_seconds_ever_holds_more_than_the_limit():
    """Attempts every 7 seconds for three hours from one caller: every refusal's wait ends exactly when the next
    report is accepted, and no 3600-second window holds more than the limit."""
    limiter = RateLimiter(max_per_hour=5)
    accepted: list[float] = []
    next_allowed = None
    for step in range(3 * 3600 // 7):
        now = T0 + step * 7
        try:
            limiter.check_and_record(KEY, now=now)
        except FeedbackRejected as exc:
            (seconds,) = re.findall(r"\((\d+)s\)", str(exc))
            assert next_allowed is None or next_allowed == accepted[-5] + 3600  # unchanged until one is accepted
            next_allowed = accepted[-5] + 3600  # the fifth most recent accepted report leaves the window then
            assert int(seconds) == max(1, math.ceil(next_allowed - now))
            continue
        assert next_allowed is None or now >= next_allowed
        next_allowed = None
        accepted.append(now)
    assert len(accepted) > 5
    for t in accepted:
        assert sum(t - 3600 < other <= t for other in accepted) <= 5


def test_keys_are_counted_apart_and_a_zero_limit_refuses_without_a_retry_time():
    limiter = RateLimiter(max_per_hour=1)
    limiter.check_and_record(KEY, now=T0)
    limiter.check_and_record("claude_ai:a_other", now=T0)  # another actor has a budget of its own
    assert "(3600s)" in _refusal(limiter, T0)
    closed = RateLimiter(max_per_hour=0)
    assert _refusal(closed, T0) == (
        "Feedback rate limit reached (0 submissions per hour). Do not retry; ask the user to follow up directly "
        "with their data team."
    )


def test_every_caller_of_one_static_key_shares_its_budget_while_oauth_actors_do_not():
    cfg = load_gateway_config(OBS_CONFIG)
    rt = GatewayRuntime(replace(cfg, feedback=replace(cfg.feedback, rate_limit_per_hour=1)), bq_client=FakeBQClient())
    args = {"kind": "data_gap", "summary": "Need a language breakdown on request activity."}
    with _caller(client="team_key"):  # a static key: no actor, so one budget however many people share it
        rt.report_feedback(**args)
    with _caller(client="team_key"), pytest.raises(ToolError) as raised:
        rt.report_feedback(**args)
    assert str(raised.value).startswith(
        "Feedback rejected: Feedback rate limit reached (1 submission per hour). Next report allowed in 60 minutes "
        "(3600s)."
    )
    for actor in ("a_first_person", "a_second_person"):  # OAuth: one budget per person
        with _caller(client="oauth", actor=actor):
            rt.report_feedback(**args)


@pytest.mark.parametrize("version", VERSIONS)
def test_the_refusal_reaches_the_client_with_its_retry_time(version):
    config = replace(ACME, shipped=(), feedback=replace(ACME.feedback, rate_limit_per_hour=1))
    with _wire(_gateway(config), version) as wire:
        _success(_call(wire, "report_feedback", VALID_ARGS["report_feedback"]))
        text = _tool_error(_call(wire, "report_feedback", VALID_ARGS["report_feedback"]))
    assert text == (
        "Error executing tool report_feedback: Feedback rejected: Feedback rate limit reached (1 submission per hour). "
        f"Next report allowed in 60 minutes (3600s). {TAIL}"
    )
