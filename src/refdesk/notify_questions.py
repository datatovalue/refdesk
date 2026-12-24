"""Tell respondents how a question they answered was resolved: `refdesk notify-question-resolved`.

Newly resolved questions are the `questions.yaml` entries with `status: resolved` at the head commit whose id was not
resolved at the base commit, both read from git objects (never the working tree). A later push, whose base already
has the question resolved, does not announce it again, nor does an edit to an entry that was already resolved; a
question reopened and resolved again is announced again. Nothing records what was sent: running the same base..head
range again, or retrying after a partial failure, sends those DMs again.

Respondents come from `<questions.dataset>.v_question_respondents`: the verified email of each person who answered
(`questions.requester_identity: email`), read in the billing project and dataset of the gateway config committed at
the head commit, so a checkout with other settings cannot widen who is told. Everyone who answered a newly resolved
question is told, whether or not `resolution.answer_ids` lists their answer.

A message holds validated identifiers only: the question id, the chosen choice id, the `resolution.changed_refs` that
are identifiers (`dataset:commerce/orders_daily`, `issue:112`) and the issue link. It never carries the prompt, an
explanation, the resolution summary, facts, evidence, names or addresses. Output and errors are counts, question ids,
field paths and reason codes. Slack delivery uses `notify-shipped`'s calls: every distinct address is looked up once
(`users.lookupByEmail`) before any DM is posted, so a failed lookup sends nothing, then one `chat.postMessage` per
Slack user and question. An HTTP 429 is retried after its `Retry-After`, within bounds.
"""
from __future__ import annotations

import posixpath
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from http.client import HTTPException
from pathlib import Path
from typing import Any

import yaml
from google.api_core.exceptions import GoogleAPIError, NotFound
from google.auth.exceptions import GoogleAuthError
from google.cloud import bigquery

from refdesk import questions as questions_mod
from refdesk import spec as spec_mod
from refdesk.config import _PROJECT_ID, GatewayConfig
from refdesk.feedback import _SECRET_RE, is_valid_requester_email
from refdesk.notify import (
    DEFAULT_MAX_POSTS,
    ENV_NAME,
    ZERO_SHA,
    Http,
    NotifyError,
    NotifyRefused,
    _commit,
    _lookup_slack_user,
    _LookupFailed,
    _repo_paths,
    _secret_from_env,
    _slack_api,
    config_at_commit,
    default_http,
    slack_escape,
)
from refdesk.questions import QuestionEntry
from refdesk.verify_tags import reason_code

DEFAULT_TOKEN_ENV = "SLACK_BOT_TOKEN"
RESPONDENTS_VIEW = "v_question_respondents"
# More rows than this refuses the run rather than telling an arbitrary subset.
MAX_RESPONDENT_ROWS = 1000
# A `resolution.changed_refs` entry the message names: `kind:identifier` of a known kind, no spaces, no address, no
# Slack markup. Any other kind (`note:`, `url:`, `phone:`) is left out and counted.
CHANGED_REF_KINDS = (
    "dataset", "table", "metric", "contract", "policy", "view", "issue", "pr", "gap", "question", "model", "column",
)
CHANGED_REF = re.compile(rf"(?:{'|'.join(CHANGED_REF_KINDS)}):[A-Za-z0-9][A-Za-z0-9_./:#-]{{0,126}}")
REPO_URL = re.compile(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*/?")
REASONS = (
    "dropped_question_mismatch", "dropped_invalid_address", "no_slack_user", "duplicate_slack_user", "lookup_failed",
    "post_failed", "rate_limited", "changed_refs_omitted", "issue_link_omitted",
)
# Slack's HTTP 429 names its wait in `Retry-After` (seconds). A request is retried at most MAX_RETRIES times, never
# after a longer wait than MAX_RETRY_WAIT_S, and a run waits MAX_TOTAL_WAIT_S at most; past that it counts as
# `rate_limited` and the request as failed.
MAX_RETRIES = 2
MAX_RETRY_WAIT_S = 60  # Slack's lookup tier allows 50+ a minute: the lookup after a burst can be told to wait ~a minute
MAX_TOTAL_WAIT_S = 300


@dataclass(frozen=True)
class ResolvedDiff:
    base_sha: str | None          # None for an all-zero base with --allow-initial
    head_sha: str
    resolved: tuple[QuestionEntry, ...]


# ---------------------------------------------------------------------------
# Newly resolved questions between two commits
# ---------------------------------------------------------------------------


def _problem(exc: questions_mod.QuestionsError) -> str:
    """`field <path>: <code>` for an invalid questions document: schema field names and indices, never its text."""
    where, code = questions_mod.error_location(exc)
    return f"field {where}: {code}"


def _parse_questions_bytes(data: bytes, where: str) -> tuple[QuestionEntry, ...]:
    """`questions.yaml` bytes as entries, read as `questions.load_questions` reads them; errors name a line or field
    path and a reason code, never the file's text."""
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=questions_mod._QuestionsLoader)
    except RecursionError:
        raise NotifyError(f"{where} is invalid (too_deep). Nothing was sent.") from None
    except UnicodeDecodeError:
        raise NotifyError(f"{where} is invalid (not_utf8). Nothing was sent.") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = f" at line {mark.line + 1}" if isinstance(getattr(mark, "line", None), int) else ""
        code = "ambiguous_number" if isinstance(exc, questions_mod._AmbiguousNumber) else "yaml_syntax"
        raise NotifyError(f"{where} is invalid ({code}{line}). Nothing was sent.") from None
    except (ValueError, KeyError, TypeError):
        raise NotifyError(f"{where} is invalid (yaml_syntax). Nothing was sent.") from None
    try:
        return questions_mod.parse_questions(doc)
    except RecursionError:
        raise NotifyError(f"{where} is invalid (too_deep). Nothing was sent.") from None
    except questions_mod.QuestionsError as exc:
        raise NotifyError(f"{where} is invalid ({_problem(exc)}). Nothing was sent.") from None
    except (ValueError, KeyError, TypeError):
        raise NotifyError(f"{where} is invalid (invalid). Nothing was sent.") from None


def _questions_at(root: Path, sha: str, rel: str) -> tuple[QuestionEntry, ...]:
    """Entries of `rel` at a commit that exists; `()` when the file is absent there. Anything invalid raises."""
    try:
        data = spec_mod.read_blob(root, sha, rel, max_bytes=questions_mod.MAX_FILE_BYTES)
    except spec_mod.SpecCheckError as exc:
        raise NotifyError(f"{exc} Nothing was sent.") from None
    if data is None:
        return ()
    return _parse_questions_bytes(data, f"{rel} at {sha[:12]}")


def newly_resolved_questions(
    config_path: str | Path, *, base: str, head: str = "HEAD", allow_initial: bool = False,
    repo_paths: tuple[Path, str] | None = None,
) -> ResolvedDiff:
    """Entries of `<config dir>/questions.yaml` resolved at `head` and not resolved at `base`.

    A base commit that is not in the repository is an error (a shallow checkout must not notify for everything);
    `questions.yaml` absent at a valid base means every resolved head entry is new. An all-zero base is refused
    unless `allow_initial`. `repo_paths` is `notify._repo_paths(config_path)` already computed.
    """
    root, config_rel = repo_paths or _repo_paths(config_path)
    rel = posixpath.join(posixpath.dirname(config_rel), "questions.yaml")
    if isinstance(base, str) and ZERO_SHA.fullmatch(base):
        if not allow_initial:
            raise NotifyRefused(
                "The base is the all-zero SHA (a new branch or a force push); pass --allow-initial to notify for every "
                "question resolved at head. Nothing was sent."
            )
        base_sha, base_entries = None, ()
    else:
        base_sha = _commit(root, base, "base")
        base_entries = _questions_at(root, base_sha, rel)
    head_sha = _commit(root, head, "head")
    already = {entry.id for entry in base_entries if entry.status == "resolved"}
    resolved = tuple(
        entry for entry in _questions_at(root, head_sha, rel) if entry.status == "resolved" and entry.id not in already
    )
    return ResolvedDiff(base_sha=base_sha, head_sha=head_sha, resolved=resolved)


# ---------------------------------------------------------------------------
# Message text
# ---------------------------------------------------------------------------


def is_repo_url(url: str) -> bool:
    """A plain https:// URL with nothing secret-shaped (such as a token as a path segment) in it."""
    return isinstance(url, str) and REPO_URL.fullmatch(url) is not None and _SECRET_RE.search(url) is None


def issue_base_url(config: GatewayConfig, repo_url: str = "") -> str:
    """Where `/issues/<n>` links point: `--repo-url`, else the head config's `demand.issue_repo` on GitHub, else none.
    A URL with anything secret-shaped in it is never rendered: none (`""`)."""
    if repo_url:
        url = repo_url.rstrip("/")
    else:
        url = f"https://github.com/{config.demand.issue_repo}" if config.demand.issue_repo else ""
    return url if url and is_repo_url(url) else ""


def resolution_message(entry: QuestionEntry, issue_base: str = "") -> tuple[str, int]:
    """The message for one resolved question, from identifiers only, and how many `changed_refs` it left out because
    they are not identifiers."""
    resolution = entry.resolution or {}
    named = list(resolution.get("changed_refs", ()))
    refs = [ref for ref in named if isinstance(ref, str) and CHANGED_REF.fullmatch(ref)]
    lines = [f"A question you answered through Refdesk has been resolved: `{slack_escape(entry.id)}`."]
    chosen = resolution.get("chosen_choice_id")
    if chosen == questions_mod.OTHER_CHOICE:
        lines.append("Decision: Other (not one of the listed choices)")
    elif chosen:
        lines.append(f"Decision: `{slack_escape(chosen)}`")
    if refs:
        lines.append("Changed: " + ", ".join(f"`{slack_escape(ref)}`" for ref in refs))
    if entry.issue is not None:
        link = f"<{issue_base}/issues/{entry.issue}|#{entry.issue}>" if issue_base else f"#{entry.issue}"
        lines.append(f"Issue: {link}")
    lines.append("Thank you for answering. Ask your data team for the details.")
    return "\n".join(lines), len(named) - len(refs)


# ---------------------------------------------------------------------------
# Respondents
# ---------------------------------------------------------------------------


def respondents_sql(config: GatewayConfig) -> str:
    view = f"{config.billing_project}.{config.questions_config.dataset}.{RESPONDENTS_VIEW}"
    return (
        f"SELECT question_id, requester_email\nFROM `{view}`\nWHERE question_id IN UNNEST(@question_ids)\n"
        f"ORDER BY question_id, requester_email\nLIMIT {MAX_RESPONDENT_ROWS + 1}"
    )


def fetch_respondents(bq_client: Any, config: GatewayConfig, question_ids: list[str]) -> list[dict[str, Any]]:
    """`question_id, requester_email` rows of `v_question_respondents` for `question_ids`: cache off, byte-capped.
    Errors name the error type and BigQuery reason code, never a message (which could quote a row)."""
    job_config = bigquery.QueryJobConfig(
        use_legacy_sql=False,
        use_query_cache=False,
        maximum_bytes_billed=int(config.triage.max_bytes_billed_gib * 2**30),
        query_parameters=[bigquery.ArrayQueryParameter("question_ids", "STRING", question_ids)],
        job_timeout_ms=30_000,
    )
    try:
        job = bq_client.query(respondents_sql(config), job_config=job_config, timeout=30)
        return [dict(row.items()) for row in job.result(timeout=30)]
    except NotFound:
        raise NotifyError(
            f"BigQuery view `{config.questions_config.dataset}.{RESPONDENTS_VIEW}` not found. It is created by "
            "Terraform Stage 2 (`create_question_views = true`) or `refdesk views --include-questions`. "
            "Nothing was sent."
        ) from None
    except GoogleAuthError as exc:
        raise NotifyError(
            f"No usable Google credentials ({type(exc).__name__}); authenticate and try again. Nothing was sent."
        ) from None
    except GoogleAPIError as exc:
        code = reason_code(exc)
        reason = type(exc).__name__ if code == "unknown" else f"{type(exc).__name__}, {code}"
        raise NotifyError(
            f"Reading respondents failed ({reason}); check read access to `{config.questions_config.dataset}."
            f"{RESPONDENTS_VIEW}` and try again. Nothing was sent."
        ) from None
    except OSError as exc:  # TimeoutError and network failures
        raise NotifyError(
            f"Reading respondents failed ({type(exc).__name__}); check the network and try again. Nothing was sent."
        ) from None


def respondent_recipients(
    rows: list[dict[str, Any]], question_ids: list[str], counts: Counter,
) -> dict[str, list[str]]:
    """Valid addresses per question, once per address in any letter case. A row for a question that is not newly
    resolved, or without a valid address, is dropped and counted."""
    found: dict[str, dict[str, str]] = {question_id: {} for question_id in question_ids}
    for row in rows:
        counts["respondent_rows"] += 1
        question_id = row.get("question_id")
        if not isinstance(question_id, str) or question_id not in found:
            counts["dropped_question_mismatch"] += 1
            continue
        email = row.get("requester_email")
        if not is_valid_requester_email(email):
            counts["dropped_invalid_address"] += 1
            continue
        found[question_id].setdefault(email.casefold(), email)
    return {question_id: list(addresses.values()) for question_id, addresses in found.items()}


class _Paced:
    """`http` that waits out an HTTP 429 for its `Retry-After` and tries again, within MAX_RETRIES, MAX_RETRY_WAIT_S
    and MAX_TOTAL_WAIT_S; `limited` counts the 429s it gave up on. A transport exception (an answer cut off mid-read
    included) comes back as status 0, as `notify.default_http` reports it, so the counts made so far survive it."""

    def __init__(self, http: Http, sleep: Callable[[float], None]) -> None:
        self.http, self.sleep = http, sleep
        self.waited = 0
        self.limited = 0

    def __call__(self, method: str, url: str, *, headers: dict[str, str], body: bytes | None = None) -> tuple:
        for attempt in range(MAX_RETRIES + 1):
            try:
                result = self.http(method, url, headers=headers, body=body)
            except (OSError, ValueError, HTTPException):  # urllib's URLError is an OSError; IncompleteRead is here
                return 0, b""
            if result[0] != 429:
                return result
            wait = _retry_after(result)
            if attempt == MAX_RETRIES or wait is None or self.waited + wait > MAX_TOTAL_WAIT_S:
                break
            self.sleep(wait)
            self.waited += wait
        self.limited += 1
        return result


def _retry_after(result: tuple) -> int | None:
    """A 429's `Retry-After` in whole seconds when it is at most MAX_RETRY_WAIT_S; None otherwise."""
    headers = result[2] if len(result) > 2 and isinstance(result[2], Mapping) else {}
    value = next((str(v).strip() for k, v in headers.items() if str(k).lower() == "retry-after"), "")
    return int(value) if re.fullmatch(r"[0-9]{1,4}", value) and int(value) <= MAX_RETRY_WAIT_S else None


def deliver(
    recipients: dict[str, list[str]], messages: dict[str, str], *, token: str, http: Http, counts: Counter,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """One DM per Slack user and question. Every distinct address (in any letter case) is looked up once, across all
    questions, before any DM is posted: a lookup that fails for any reason but `users_not_found` (bad token, missing
    scope, a rate limit past its retry bounds, transport) sends nothing at all. A failed post is counted and the rest
    go on, unless Slack's rate limit outlasted its retry bounds. Recipients whose DM was never attempted because
    delivery stopped count as `not_attempted`, so `recipients` always equals sent + no_slack_user +
    duplicate_slack_user + post_failed + not_attempted. A failed lookup is a reason (`lookup_failed`), never a DM."""
    paced = _Paced(http, sleep)
    users: dict[str, str | None] = {}
    for email in (address for addresses in recipients.values() for address in addresses):
        if email.casefold() in users:
            continue
        try:
            users[email.casefold()] = _lookup_slack_user(paced, token, email)
        except _LookupFailed:
            counts["lookup_failed"] += 1
            counts["rate_limited"] += paced.limited
            counts["not_attempted"] += sum(len(addresses) for addresses in recipients.values())
            return
    planned: list[tuple[str, str]] = []
    for question_id, addresses in recipients.items():
        told: set[str] = set()
        for email in addresses:
            user_id = users[email.casefold()]
            if user_id is None:
                counts["no_slack_user"] += 1
            elif user_id in told:  # two addresses of one Slack user
                counts["duplicate_slack_user"] += 1
            else:
                told.add(user_id)
                planned.append((question_id, user_id))
    for done, (question_id, user_id) in enumerate(planned, start=1):
        posted = _slack_api(paced, token, "chat.postMessage", payload={
            "channel": user_id, "text": messages[question_id], "parse": "none", "unfurl_links": False,
            "unfurl_media": False,
        })
        if posted is not None and posted.get("ok") is True:
            counts["sent"] += 1
            continue
        counts["post_failed"] += 1
        if paced.limited:  # the next posts would meet the same limit
            counts["rate_limited"] += paced.limited
            counts["not_attempted"] += len(planned) - done
            return


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


def notify_question_resolved(
    config_path: str | Path,
    *,
    base: str,
    head: str = "HEAD",
    allow_initial: bool = False,
    max_posts: int = DEFAULT_MAX_POSTS,
    slack_token_env: str = DEFAULT_TOKEN_ENV,
    repo_url: str = "",
    dry_run: bool = False,
    billing_project: str = "",
    bq_client: Any | None = None,
    http: Http = default_http,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Find newly resolved questions and DM their respondents. Raises NotifyRefused (exit 2) or NotifyError (exit 1).

    More newly resolved questions than `max_posts` refuses the whole run. With none, nothing else runs: no BigQuery
    read, no Slack call. A dry run reads the respondents and renders the messages but sends nothing and needs no token.
    Respondents are read in the billing project of the gateway config committed at head (REFDESK_BILLING_PROJECT and
    the other REFDESK_* settings never apply), or in `billing_project` when the operator passes one.
    """
    if isinstance(max_posts, bool) or not isinstance(max_posts, int) or max_posts < 1:
        raise NotifyError("--max-posts must be a positive whole number.")
    if billing_project and not _PROJECT_ID.fullmatch(billing_project):
        raise NotifyError("--billing-project must be a valid GCP project ID.")
    if repo_url and not is_repo_url(repo_url):
        raise NotifyError("--repo-url must be an https:// repository URL without credentials, query or fragment.")
    if not isinstance(slack_token_env, str) or not ENV_NAME.fullmatch(slack_token_env):
        raise NotifyError("--slack-token-env must name an environment variable.")
    repo_paths = _repo_paths(config_path)  # once: the diff and the config read the same repository and path
    diff = newly_resolved_questions(
        config_path, base=base, head=head, allow_initial=allow_initial, repo_paths=repo_paths,
    )
    question_ids = [entry.id for entry in diff.resolved]
    if len(question_ids) > max_posts:
        raise NotifyRefused(
            f"{len(question_ids)} newly resolved questions exceed --max-posts {max_posts}; nothing was sent."
        )
    counts: Counter = Counter()
    messages: dict[str, str] = {}
    if question_ids:
        token = "" if dry_run else _secret_from_env(slack_token_env, "--slack-token-env")
        with config_at_commit(config_path, diff.head_sha, repo_paths=repo_paths, env_overrides=False) as config:
            if billing_project:
                config = replace(config, billing_project=billing_project)
            if bq_client is None:
                try:
                    bq_client = bigquery.Client(project=config.billing_project, location=config.location)
                except Exception as exc:  # SDK errors can include config or credential details
                    raise NotifyError(
                        f"Could not initialize the BigQuery respondents client ({type(exc).__name__}). "
                        "Nothing was sent."
                    ) from None
            rows = fetch_respondents(bq_client, config, question_ids)
            issue_base = issue_base_url(config, repo_url)
            link_unsafe = not issue_base and bool(repo_url or config.demand.issue_repo)
        if len(rows) > MAX_RESPONDENT_ROWS:
            raise NotifyRefused(f"More than {MAX_RESPONDENT_ROWS} respondent rows; nothing was sent.")
        recipients = respondent_recipients(rows, question_ids, counts)
        counts["recipients"] = sum(len(addresses) for addresses in recipients.values())
        for entry in diff.resolved:
            messages[entry.id], omitted = resolution_message(entry, issue_base)
            counts["changed_refs_omitted"] += omitted
            counts["issue_link_omitted"] += link_unsafe and entry.issue is not None
        if not dry_run:
            deliver(recipients, messages, token=token, http=http, counts=counts, sleep=sleep)
    result: dict[str, Any] = {
        "status": "dry_run" if dry_run else "sent",
        "base": diff.base_sha,
        "head": diff.head_sha,
        "resolved_questions": len(question_ids),
        "question_ids": question_ids,
        "respondent_rows": counts["respondent_rows"],
        "recipients_found": counts["recipients"],
        "dms_sent": counts["sent"],
        "dms_skipped": counts["no_slack_user"] + counts["duplicate_slack_user"],
        "dms_failed": counts["post_failed"],  # posts only: a failed lookup leaves every DM not attempted
        "dms_not_attempted": counts["not_attempted"],
        "reasons": {reason: counts[reason] for reason in REASONS},
    }
    if dry_run:
        result["messages"] = [{"question_id": question_id, "text": text} for question_id, text in messages.items()]
    if result["dms_failed"] or result["dms_not_attempted"] or counts["lookup_failed"]:
        result["status"] = "partial_failure"
    return result


def render_text(result: dict[str, Any]) -> str:
    """The result as plain text: counts, question ids, reason codes and, for a dry run, each message."""
    ids = result["question_ids"]
    lines = [
        f"notify-question-resolved: {result['status']}",
        f"commits: {(result['base'] or 'all-zero')[:12]}..{result['head'][:12]}",
        f"resolved questions: {result['resolved_questions']}" + (f" ({', '.join(ids)})" if ids else ""),
        f"recipients found: {result['recipients_found']} (from {result['respondent_rows']} respondent rows)",
        f"DMs: {result['dms_sent']} sent, {result['dms_skipped']} skipped, {result['dms_failed']} failed, "
        f"{result['dms_not_attempted']} not attempted",
    ]
    if reasons := [f"{name}={count}" for name, count in result["reasons"].items() if count]:
        lines.append("reasons: " + ", ".join(reasons))
    for message in result.get("messages", ()):
        lines += ["", f"Message for {message['question_id']}:", *(f"  {line}" for line in message["text"].splitlines())]
    return "\n".join(lines) + "\n"
