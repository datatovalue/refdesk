"""Announce newly shipped data changes: `refdesk notify-shipped`.

New entries are the `shipped.yaml` ids at the head commit that are absent at the base commit, both read from git
objects (never the working tree). Visibility is judged against the gateway config and estate of that same head
commit, extracted from git, so a checkout with other policies cannot widen what an announcement names; the REFDESK_*
environment settings never apply to it, and only `--billing-project` overrides its billing project. Messages
come from `shipped.render_entry_summary` over validated identifiers; an entry whose tables are not visible to
`default_groups` gets a generic sentence instead. Requester DMs use the cluster key `v_feedback_requesters` resolves
for each report from the stored feedback (a follow-up by its root report) and drop rows that do not match the entry,
so a feedback id copied into `shipped.yaml` cannot route a message to an unrelated requester. Output and errors are counts, field paths and reason codes, never addresses or
file contents.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from http.client import HTTPException
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from google.cloud import bigquery

from refdesk import evidence
from refdesk import shipped as shipped_mod
from refdesk import spec as spec_mod
from refdesk.config import GatewayConfig, load_gateway_config, load_schema, map_shipped_entries
from refdesk.feedback import is_valid_requester_email
from refdesk.policy import PolicyEngine
from refdesk.query_guard import validate_executable_metrics
from refdesk.semantic import SemanticEngine
from refdesk.shipped import ShippedEntry

ZERO_SHA = re.compile(r"0{40}|0{64}")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
SLACK_USER_ID = re.compile(r"[UW][A-Z0-9]{2,30}")
WEBHOOK_PREFIX = "https://hooks.slack.com/"
SLACK_API = "https://slack.com/api/"
GENERIC_TEXT = "A data change that was requested through Refdesk has shipped. Ask your data team for the details."
DEFAULT_MAX_POSTS = 10
_HTTP_TIMEOUT_S = 15
_MAX_RESPONSE_BYTES = 64 * 1024

# `(status, body)` or `(status, body, headers)`: `default_http` adds the response headers, lower-cased names.
Http = Callable[..., tuple]


class NotifyError(RuntimeError):
    """notify-shipped could not evaluate or deliver (missing commit, invalid file, failed request). Exit 1."""


class NotifyRefused(RuntimeError):
    """A policy refusal: nothing was sent (all-zero base without --allow-initial, too many entries). Exit 2."""


# ---------------------------------------------------------------------------
# New entries between two commits
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShippedDiff:
    base_sha: str | None          # None for an initial announcement (--allow-initial with an all-zero base)
    head_sha: str
    new_entries: tuple[ShippedEntry, ...]


def _commit(root: Path, rev: str, label: str) -> str:
    if not isinstance(rev, str) or not rev or rev.startswith("-") or not rev.isprintable() or len(rev) > 256:
        raise NotifyError(f"--{label} must be a commit name that does not start with '-'.")
    proc = spec_mod.git(root, "cat-file", "-e", f"{rev}^{{commit}}", check=False)
    if proc.returncode != 0:
        raise NotifyError(
            f"The {label} commit {rev[:80]!r} is not in this repository; fetch enough history and retry. "
            "Nothing was sent."
        )
    try:
        return spec_mod.resolve_commit(root, rev)
    except spec_mod.SpecCheckError as exc:
        raise NotifyError(str(exc)) from None


_KEYWORD = re.compile(r"[A-Za-z]{1,40}")


def _field_path(parts: Any) -> str:
    """A document path for an error message: indices and the shipped schema's own field names, anything else (a
    key the file made up) as `?`."""
    schema = load_schema("shipped.v1")
    known = {*schema["properties"], *schema["$defs"]["entry"]["properties"]}
    return "/".join(
        str(p) if (isinstance(p, int) and not isinstance(p, bool)) or p in known else "?" for p in parts
    ) or "(root)"


def _not_printable_at(value: Any, path: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
    """The path of the first string that is not printable ASCII, mirroring `shipped.parse_shipped`."""
    if isinstance(value, str):
        return None if value.isascii() and value.isprintable() else path
    if isinstance(value, dict):
        for key, item in value.items():
            if not (isinstance(key, str) and key.isascii() and key.isprintable()):
                return (*path, "?")
            found = _not_printable_at(item, (*path, key))
            if found is not None:
                return found
    if isinstance(value, list):
        for index, item in enumerate(value):
            found = _not_printable_at(item, (*path, index))
            if found is not None:
                return found
    return None


def _shipped_problem(doc: Any) -> str:
    """Where and why a parsed shipped document fails `shipped.parse_shipped`, as a field path and a reason code.
    Validation messages quote the offending value (an address, a YAML fragment), so they are never passed on."""
    doc = shipped_mod._dates_as_text(doc)
    bad = _not_printable_at(doc)
    if bad is not None:
        return f"field {_field_path(bad)}: not_printable_ascii"
    validator = jsonschema.Draft202012Validator(
        load_schema("shipped.v1"), format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
    )
    error = jsonschema.exceptions.best_match(validator.iter_errors(doc))
    if error is not None:
        keyword = str(error.validator)
        return f"field {_field_path(error.absolute_path)}: {keyword if _KEYWORD.fullmatch(keyword) else 'schema'}"
    return "field entries: duplicate_id"


def _parse_shipped_bytes(data: bytes, where: str) -> tuple[ShippedEntry, ...]:
    """`shipped.yaml` bytes as entries; errors name the field path and a reason code, never the file's text."""
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=shipped_mod._StrictLoader)
    except UnicodeDecodeError:
        raise NotifyError(f"{where} is invalid (not_utf8). Nothing was sent.") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = f" at line {mark.line + 1}" if isinstance(getattr(mark, "line", None), int) else ""
        raise NotifyError(f"{where} is invalid (yaml_syntax{line}). Nothing was sent.") from None
    except (ValueError, KeyError, TypeError):
        raise NotifyError("shipped.yaml is not valid YAML") from None
    try:
        return shipped_mod.parse_shipped(doc)
    except ValueError:
        raise NotifyError(f"{where} is invalid ({_shipped_problem(doc)}). Nothing was sent.") from None


def _shipped_at(root: Path, sha: str, rel: str) -> tuple[ShippedEntry, ...]:
    """Entries of `rel` at a commit that exists; `()` when the file is absent there. Anything invalid raises."""
    try:
        data = spec_mod.read_blob(root, sha, rel, max_bytes=shipped_mod.MAX_FILE_BYTES)
    except spec_mod.SpecCheckError as exc:
        raise NotifyError(str(exc)) from None
    if data is None:
        return ()
    return _parse_shipped_bytes(data, f"{rel} at {sha[:12]}")


def _repo_paths(config_path: str | Path) -> tuple[Path, str]:
    """The repository root and the repository-relative path of `config_path`, read from the path as written: the
    root is its innermost ancestor holding `.git`, found before any symlink is followed, and a symlinked directory
    between that root and the config is refused, so a link cannot swap in another checkout. Git objects are read at
    the lexical path, so the config's directory need not exist in the working tree."""
    lexical = Path(os.path.abspath(config_path))  # `..` collapsed lexically, nothing followed
    root: Path | None = None
    for part in (*reversed(lexical.parent.parents), lexical.parent):
        if root is not None and part.is_symlink():
            raise NotifyError("--config passes through a symlinked directory inside the repository; pass the real path.")
        if os.path.lexists(part / ".git"):
            root = part
    if root is None:
        raise NotifyError("--config is not inside a git repository.")
    try:
        found = spec_mod.repo_root(root)
    except spec_mod.SpecCheckError as exc:
        raise NotifyError(str(exc)) from None
    if found != root.resolve():
        raise NotifyError("--config is not inside a git repository whose root holds `.git`.")
    return found, lexical.relative_to(root).as_posix()


@contextmanager
def config_at_commit(
    config_path: str | Path, sha: str, *, repo_paths: tuple[Path, str] | None = None,
) -> Iterator[GatewayConfig]:
    """The gateway config and Stringline estate as committed at `sha`, extracted from git objects with the same
    bounded, blob-verified extraction as `spec-check --stage post`. The working tree is never read, and neither are the
    REFDESK_* environment settings (billing project, location, project map...): the committed files alone decide. The
    extracted tree lives until the context exits. `repo_paths` is `_repo_paths(config_path)` already computed."""
    root, config_rel = repo_paths or _repo_paths(config_path)
    with tempfile.TemporaryDirectory(prefix="refdesk-notify-") as tmp:
        try:
            config_dir, estate_rel, gateway_doc = spec_mod.estate_layout(root, sha, config_rel, label="head")
        except spec_mod.SpecCheckError as exc:
            raise NotifyError(f"{exc} Nothing was sent.") from None
        except RecursionError:  # the YAML parser, on a deeply nested document
            raise NotifyError(f"{config_rel} at the head commit is nested too deeply. Nothing was sent.") from None
        server = gateway_doc.get("server", {})
        instructions = server.get("instructions_file") if isinstance(server, dict) else None
        paths = spec_mod.tree_paths(config_dir, estate_rel)
        if instructions:
            if not isinstance(instructions, str) or not instructions.isprintable():
                raise NotifyError("server.instructions_file must be a relative file path. Nothing was sent.")
            instructions_rel = spec_mod._norm_rel(config_dir, instructions)
            if instructions_rel is None:
                raise NotifyError("server.instructions_file points outside the repository. Nothing was sent.")
            if not any(not path or instructions_rel.startswith(path + "/") for path in paths):
                paths.append(instructions_rel)
        try:
            problems = spec_mod.extract_tree(root, sha, paths, Path(tmp))
        except spec_mod.SpecCheckError:
            raise NotifyError(f"The estate at {sha[:12]} cannot be extracted from git. Nothing was sent.") from None
        if problems:
            raise NotifyError(f"The estate at {sha[:12]} cannot be read from git ({problems[0]}). Nothing was sent.")
        try:
            # Leniently: `entry_visible` never shows an executable metric run_metric cannot run.
            with spec_mod._without_config_env():
                config = load_gateway_config(Path(tmp) / config_rel, allow_invalid_metrics=True)
        except Exception as exc:
            # The exception message may quote file contents.
            raise NotifyError(
                f"The gateway config at {sha[:12]} does not load ({type(exc).__name__}). Nothing was sent."
            ) from None
        yield config


def new_shipped_entries(
    config_path: str | Path, *, base: str, head: str = "HEAD", allow_initial: bool = False,
) -> ShippedDiff:
    """Entries of `<config dir>/shipped.yaml` at `head` whose ids are absent at `base`.

    A base commit that is not in the repository is an error (a shallow checkout must not announce everything);
    `shipped.yaml` that is absent at a valid base means every head entry is new. An all-zero base is refused
    unless `allow_initial`.
    """
    root, config_rel = _repo_paths(config_path)
    shipped_rel = posixpath.join(posixpath.dirname(config_rel), "shipped.yaml")
    if isinstance(base, str) and ZERO_SHA.fullmatch(base):
        if not allow_initial:
            raise NotifyRefused(
                "The base is the all-zero SHA (a new branch or a force push); pass --allow-initial to announce every "
                "entry at head. Nothing was sent."
            )
        base_sha, base_entries = None, ()
    else:
        base_sha = _commit(root, base, "base")
        base_entries = _shipped_at(root, base_sha, shipped_rel)
    head_sha = _commit(root, head, "head")
    known = {entry.id for entry in base_entries}
    new = tuple(entry for entry in _shipped_at(root, head_sha, shipped_rel) if entry.id not in known)
    return ShippedDiff(base_sha=base_sha, head_sha=head_sha, new_entries=new)


# ---------------------------------------------------------------------------
# Message text
# ---------------------------------------------------------------------------


def slack_escape(text: str) -> str:
    """Slack's three control characters, so text cannot form links, mentions or channel pings."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def entry_visible(config: GatewayConfig, entry: ShippedEntry, groups: tuple[str, ...] | None = None) -> bool:
    """The gateway's What's New rule for `groups` (default: `default_groups`), failing closed: every table resolves
    to exactly one declared table the groups may query, the column is contracted and permitted on each, and the
    metric is the one visible metric of that name."""
    groups = config.default_groups if groups is None else groups
    policy = PolicyEngine(config)
    visible_fq = {t.fq_name.lower() for t in policy.visible_tables(groups)}

    def metric_visible(metric) -> bool:
        # A config loaded leniently may hold executable metrics run_metric cannot run: never visible, and judged
        # without them so SemanticEngine (which refuses them) can judge the rest.
        invalid = [bad for bad, _ in validate_executable_metrics(config)[1]]
        if any(metric is bad for bad in invalid):
            return False
        valid = replace(config, metrics=tuple(m for m in config.metrics if not any(m is bad for bad in invalid)))
        return SemanticEngine(valid, policy).is_metric_visible(metric, groups)

    return shipped_mod.entry_visible(config, entry, groups, visible_fq, policy, metric_visible)


def entry_message(config: GatewayConfig, entry: ShippedEntry, *, visible: bool) -> str:
    if not visible:
        return GENERIC_TEXT
    text = "Shipped: " + slack_escape(shipped_mod.render_entry_summary(entry))
    if entry.issue is not None and config.demand.issue_repo:
        text += f" <https://github.com/{config.demand.issue_repo}/issues/{entry.issue}|#{entry.issue}>"
    return text


# ---------------------------------------------------------------------------
# Slack delivery
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a 3xx surfaces as an HTTPError instead of being followed


def default_http(
    method: str, url: str, *, headers: dict[str, str], body: bytes | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    """One HTTPS request without redirects; `(status, body, headers)` with lower-cased header names (an HTTP error
    keeps its headers, such as a 429's `Retry-After`), status 0 when it could not be sent or its answer was cut off."""
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=_HTTP_TIMEOUT_S) as response:
            return int(response.status), response.read(_MAX_RESPONSE_BYTES), _headers(response.headers)
    except urllib.error.HTTPError as exc:
        return int(exc.code), b"", _headers(exc.headers)
    except (urllib.error.URLError, OSError, ValueError, HTTPException):  # IncompleteRead included
        return 0, b"", {}


def _headers(message: Any) -> dict[str, str]:
    try:
        return {str(name).lower(): str(value) for name, value in message.items()}
    except AttributeError:
        return {}


def _secret_from_env(name: str, flag: str) -> str:
    if not isinstance(name, str) or not ENV_NAME.fullmatch(name):
        raise NotifyError(f"{flag} must name an environment variable.")
    value = os.environ.get(name, "")
    if not value:
        raise NotifyError(f"Environment variable {name} (from {flag}) is unset or empty. Nothing was sent.")
    return value


def is_slack_webhook_url(url: str) -> bool:
    if not (isinstance(url, str) and url.isascii() and url.isprintable() and not any(c.isspace() for c in url)):
        return False
    if not url.startswith(WEBHOOK_PREFIX):
        return False
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" and parts.netloc == "hooks.slack.com" and len(parts.path) > 1


def webhook_url_from_env(name: str) -> str:
    """The webhook URL held in env var `name`. Errors name the variable, never the URL."""
    url = _secret_from_env(name, "--slack-webhook-env")
    if not is_slack_webhook_url(url):
        raise NotifyError(f"The value of {name} is not an {WEBHOOK_PREFIX} URL; refusing to send. Nothing was sent.")
    return url


def post_webhook(url: str, text: str, *, http: Http = default_http) -> bool:
    payload = {"text": text, "parse": "none", "unfurl_links": False, "unfurl_media": False}
    result = http("POST", url, headers={"Content-Type": "application/json"}, body=json.dumps(payload).encode("utf-8"))
    return result[0] == 200


def _slack_api(http: Http, token: str, method: str, *, form: dict[str, str] | None = None,
               payload: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The Web API response object; None when the request failed (transport, HTTP status, or not a JSON object)."""
    headers = {"Authorization": f"Bearer {token}"}
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(form).encode("ascii")  # keeps the address out of the URL
    else:
        headers["Content-Type"] = "application/json; charset=utf-8"
        body = json.dumps(payload).encode("utf-8")
    result = http("POST", SLACK_API + method, headers=headers, body=body)
    status, raw = result[0], result[1]
    if status != 200:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return doc if isinstance(doc, dict) else None


def _lookup_slack_user(http: Http, token: str, email: str) -> str | None:
    """The Slack user id for `email`; None only when Slack answers `users_not_found`. Any other outcome (bad token,
    missing scope, rate limit, HTTP or transport failure, a malformed answer) raises _LookupFailed."""
    found = _slack_api(http, token, "users.lookupByEmail", form={"email": email})
    if found is not None and found.get("ok") is True:
        user = found.get("user")
        user_id = user.get("id") if isinstance(user, dict) else None
        if isinstance(user_id, str) and SLACK_USER_ID.fullmatch(user_id):
            return user_id
    elif found is not None and found.get("ok") is False and found.get("error") == "users_not_found":
        return None
    raise _LookupFailed


class _LookupFailed(Exception):
    """users.lookupByEmail did not confirm a user or a missing user."""


def requester_recipients(entry: ShippedEntry, rows: list[dict[str, Any]], counts: Counter) -> list[str]:
    """Valid addresses of `rows` whose feedback belongs to `entry`: the id is listed on the entry AND the row's
    `cluster_key` equals `entry.id`. `v_feedback_requesters` resolves that key over every stored report as
    `v_demand_clusters` does, so a follow-up counts under its root report even when the entry lists only the follow-up,
    and never under its own key when its stored root is in another cluster. Everything else is dropped and counted."""
    listed = set(entry.feedback_ids)
    recipients: dict[str, str] = {}
    for row in rows:
        counts["requester_rows"] += 1
        if row.get("feedback_id") not in listed or row.get("cluster_key") != entry.id:
            counts["dropped_cluster_mismatch"] += 1
            continue
        email = row.get("requester_email")
        if not is_valid_requester_email(email):
            counts["dropped_invalid_address"] += 1
            continue
        recipients.setdefault(email.casefold(), email)
    return list(recipients.values())


def dm_requesters(
    bq_client: Any,
    config: GatewayConfig,
    entries: tuple[ShippedEntry, ...],
    *,
    visible: dict[str, bool],
    token: str,
    http: Http = default_http,
    dry_run: bool = False,
) -> dict[str, int]:
    """DM each entry's verified requesters. A lookup that fails for any reason but `users_not_found` (bad token,
    missing scope, rate limit, HTTP or transport failure) counts as `lookup_failed` and stops the DMs, since the
    next lookups would fail the same way; the caller reports the run as a failure."""
    counts: Counter = Counter()
    for entry in entries:
        if not entry.feedback_ids:
            continue
        try:
            rows = evidence.fetch_requester_emails(bq_client, config, list(entry.feedback_ids))
        except (evidence.EvidenceUnavailable, ValueError) as exc:
            raise NotifyError(f"Could not read requesters: {str(exc)[:300]}") from None
        recipients = requester_recipients(entry, rows, counts)
        counts["recipients"] += len(recipients)
        if dry_run or counts["lookup_failed"]:
            continue
        text = entry_message(config, entry, visible=visible.get(entry.id, False))
        for email in recipients:
            try:
                user_id = _lookup_slack_user(http, token, email)
            except _LookupFailed:
                counts["lookup_failed"] += 1
                break
            if user_id is None:
                counts["no_slack_user"] += 1
                continue
            posted = _slack_api(http, token, "chat.postMessage", payload={
                "channel": user_id, "text": text, "parse": "none", "unfurl_links": False, "unfurl_media": False,
            })
            counts["sent" if posted is not None and posted.get("ok") is True else "failed"] += 1
    return {key: counts.get(key, 0) for key in (
        "requester_rows", "dropped_cluster_mismatch", "dropped_invalid_address", "recipients", "sent",
        "no_slack_user", "lookup_failed", "failed",
    )}


def notify_shipped(
    config_path: str | Path,
    *,
    base: str,
    head: str = "HEAD",
    allow_initial: bool = False,
    max_posts: int = DEFAULT_MAX_POSTS,
    slack_webhook_env: str = "",
    dm: bool = False,
    slack_token_env: str = "",
    dry_run: bool = False,
    billing_project: str = "",
    bq_client: Any | None = None,
    http: Http = default_http,
) -> dict[str, Any]:
    """Find new shipped entries and announce them. Raises NotifyRefused (exit 2) or NotifyError (exit 1).

    More new entries than `max_posts` refuses the whole run rather than announcing an arbitrary subset. Visibility,
    message text and the requester read come from the config committed at the head commit, never from the working tree
    or the REFDESK_* environment settings; `billing_project` alone overrides its billing project.
    """
    if isinstance(max_posts, bool) or not isinstance(max_posts, int) or max_posts < 1:
        raise NotifyError("--max-posts must be a positive whole number.")
    if billing_project and not evidence._PROJECT_ID.fullmatch(billing_project):
        raise NotifyError("--billing-project must be a valid GCP project ID.")
    if not dry_run and not slack_webhook_env and not dm:
        raise NotifyError("Nothing to send: pass --slack-webhook-env and/or --dm-requesters (or --dry-run).")
    diff = new_shipped_entries(config_path, base=base, head=head, allow_initial=allow_initial)
    if len(diff.new_entries) > max_posts:
        raise NotifyRefused(
            f"{len(diff.new_entries)} new shipped entries exceed --max-posts {max_posts}; nothing was sent."
        )
    webhook = webhook_url_from_env(slack_webhook_env) if slack_webhook_env and not dry_run else ""
    token = _secret_from_env(slack_token_env, "--slack-token-env") if dm and not dry_run else ""
    with config_at_commit(config_path, diff.head_sha) as config:
        try:
            # Entries name the head config's tables as the gateway reads them, `bigquery.project_map` applied.
            new_entries = map_shipped_entries(diff.new_entries, config.project_map)
        except ValueError:
            raise NotifyError(f"shipped.yaml at {diff.head_sha[:12]} names a mapped project. Nothing was sent.") from None
        if billing_project:
            config = replace(config, billing_project=billing_project)
        if dm and bq_client is None:
            try:
                bq_client = bigquery.Client(project=config.billing_project, location=config.location)
            except Exception:
                # SDK errors can include config or credential details.
                raise NotifyError("Could not initialize the BigQuery requester client. Nothing was sent.") from None
        visible = {entry.id: entry_visible(config, entry) for entry in new_entries}
        result: dict[str, Any] = {
            "status": "dry_run" if dry_run else "sent",
            "base": diff.base_sha,
            "head": diff.head_sha,
            "new_entries": [entry.id for entry in new_entries],
            "visible_to_default_groups": sum(visible.values()),
        }
        if dry_run:
            result["messages"] = [entry_message(config, e, visible=visible[e.id]) for e in new_entries]
        webhook_counts = {"posted": 0, "failed": 0}
        if webhook:
            for entry in new_entries:
                ok = post_webhook(webhook, entry_message(config, entry, visible=visible[entry.id]), http=http)
                webhook_counts["posted" if ok else "failed"] += 1
            result["webhook"] = webhook_counts
        if dm:
            result["dm"] = dm_requesters(
                bq_client, config, new_entries, visible=visible, token=token, http=http, dry_run=dry_run,
            )
        if webhook_counts["failed"] or (dm and (result["dm"]["failed"] or result["dm"]["lookup_failed"])):
            result["status"] = "partial_failure"
        return result
