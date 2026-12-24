"""report_feedback input hygiene after v0.4.0: secret patterns for GitHub fine-grained and GitLab personal access
tokens, and a malformed `follows_up` or `related_tables` entry described in words rather than as the raw input
pattern, on both protocol versions."""
from __future__ import annotations

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from test_mcp_contract import GATEWAY_PROFILES, VALID_ARGS, VERSIONS, _call, _gateway, _listed_tools, _tool_error, _wire
from test_server_and_triage import FakeBQClient, _caller

from refdesk.feedback import FOLLOWS_UP_INPUT_PATTERN, RELATED_TABLE_INPUT_PATTERN
from refdesk.server import GatewayRuntime

CONFIG = GATEWAY_PROFILES["default"]
# Assembled at runtime so static secret scanners do not report these synthetic tokens.
# A fine-grained GitHub token is `github_pat_`, 22 characters, `_` and 59 characters; a GitLab one `glpat-` and 20.
GITHUB_FINE_GRAINED = "github" + "_pat_" + "11AB2CD3E0x7Y8z9a1B2c3" + "_" + ("Q4r5S6t7U8v9W0" * 5)[:59]
GITLAB_PERSONAL = "gl" + "pat-" + "Ab3-dE6_gH9jK2mN5pQ8"
GITLAB_LEGACY_LOWERCASE = "gl" + "pat-" + "abcdefghij" + "klmnopqrst"  # 20 lowercase characters


def _report(**fields) -> dict:
    with _caller():
        return GatewayRuntime(CONFIG, bq_client=FakeBQClient()).report_feedback(kind="frustration", **fields)


@pytest.mark.parametrize("token", [GITHUB_FINE_GRAINED, GITLAB_PERSONAL, GITLAB_LEGACY_LOWERCASE],
                         ids=["github_pat", "glpat", "glpat_lowercase"])
@pytest.mark.parametrize("field", ["summary", "goal", "expected_vs_actual"])
def test_github_fine_grained_and_gitlab_personal_tokens_are_refused(token, field):
    fields = {"summary": "The deploy job failed on the orders export.", field: f"It used {token} to push."}
    with pytest.raises(ToolError, match="appears to contain a secret or token"):
        _report(**fields)


@pytest.mark.parametrize("token", [GITHUB_FINE_GRAINED, GITLAB_PERSONAL, GITLAB_LEGACY_LOWERCASE],
                         ids=["github_pat", "glpat", "glpat_lowercase"])
@pytest.mark.parametrize("wrap", ["_{}_", "__{}__", "*{}*", "`{}`"])
def test_tokens_wrapped_in_markdown_emphasis_are_refused(token, wrap):
    with pytest.raises(ToolError, match="appears to contain a secret or token"):
        _report(summary=f"The export used {wrap.format(token)} to push.")


@pytest.mark.parametrize("summary", [
    "Our github_pat_ rotation broke the nightly export.",       # the prefix alone
    "A glpat-style token expired, so the sync stopped.",        # too short after the prefix
    "The github_pat_short value in the runbook is a placeholder.",
    "Add github_pat_expiration_notification to the alerts table.",   # snake_case identifiers, not tokens
    "We need github_pat_expiry_by_repository_daily for the audit.",
    "See the glpat-style-guide before rotating anything.",         # shorter than a token body
    "_github_pat_expiration_notification_ is the column we lack.",
])
def test_prose_about_token_prefixes_is_not_a_secret(summary):
    assert _report(summary=summary)["feedback_id"].startswith("fb_")


MALFORMED = {
    "follows_up": ("not-an-id", "follows_up must be a feedback id such as fb_3daa895224ab4384"),
    "related_tables": (["not a table"], "related_tables.0 must be a table name such as dataset.table or "
                                        "project.dataset.table"),
}


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("argument", list(MALFORMED))
def test_a_malformed_follows_up_or_related_table_is_described_not_quoted(version, argument):
    sent, described = MALFORMED[argument]
    arguments = {**VALID_ARGS["report_feedback"], argument: sent}
    with _wire(_gateway(CONFIG), version) as wire:
        text = _tool_error(_call(wire, "report_feedback", arguments))
        mixed = _tool_error(_call(wire, "report_feedback", {**arguments, "urgency": "whenever"}))
        schema = {tool["name"]: tool for tool in _listed_tools(wire)}["report_feedback"]["inputSchema"]
    assert text == f"Invalid arguments for report_feedback: {described}."
    assert mixed.startswith("Invalid arguments for report_feedback: urgency: Input should be") and described in mixed
    for leaked in ("pattern", "\\u", "[", "{12,32}"):
        assert leaked not in text and leaked not in mixed, repr(leaked)
    # The advertised contract is unchanged: only the message is reworded.
    assert schema["properties"]["follows_up"]["pattern"] == FOLLOWS_UP_INPUT_PATTERN
    assert schema["properties"]["related_tables"]["items"]["pattern"] == RELATED_TABLE_INPUT_PATTERN


@pytest.mark.parametrize("version", VERSIONS)
def test_other_pattern_errors_keep_the_pydantic_message(version):
    with _wire(_gateway(CONFIG), version) as wire:
        text = _tool_error(_call(wire, "report_feedback", {**VALID_ARGS["report_feedback"], "related_job_id": "a b"}))
    assert text == (
        "Invalid arguments for report_feedback: related_job_id: String should match pattern '^([A-Za-z0-9_:-]{1,128})?$'."
    )
