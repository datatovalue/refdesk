"""Publish demand specs as GitHub Issues through the `gh` CLI.

Every `gh` call is an argument list with the body on stdin, never a shell string. Title, body and labels come
from the validated spec through fixed templates (`spec.issue_title`, `spec.render_issue`); the repository comes
from `demand.issue_repo` or an explicit CLI `--repo`, never from a model.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
from collections.abc import Callable, Mapping
from typing import Any

from refdesk import spec as spec_mod
from refdesk.config import DemandConfig, GatewayConfig

LABEL_DEMAND = "refdesk:demand"
LABEL_TIER_A = "refdesk:tier-a"
LABEL_TIER_B = "refdesk:tier-b"
LABEL_FACTORY_READY = "refdesk:factory-ready"
LABEL_SPECS = {
    LABEL_DEMAND: ("1d76db", "Refdesk demand cluster spec (refdesk spec --create-issue)"),
    LABEL_TIER_A: ("0e8a16", "Tier A: spec-check may let the factory implement it"),
    LABEL_TIER_B: ("d93f0b", "Tier B: a human plans and implements it"),
    LABEL_FACTORY_READY: ("5319e7", "A maintainer approved this Tier A spec for the factory"),
}
_MISSING_LABEL = re.compile(r"gh issue create failed: (?:could not add label:|label) '([^']+)' not found")
_ISSUE_URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}/issues/([0-9]{1,10})")
_GH_TIMEOUT_S = 60
_ISSUE_LIST_LIMIT = 500
_MAX_GH_OUTPUT = _ISSUE_LIST_LIMIT * (65_536 + 1024)  # Issue bodies plus URL, metadata and JSON overhead.

# One publisher at a time per (repository, cluster) in this process; `create_spec_issue` re-checks afterwards for
# publishers in other processes.
_PUBLISH_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_PUBLISH_LOCKS_GUARD = threading.Lock()

Runner = Callable[..., subprocess.CompletedProcess]


class IssuePublishError(RuntimeError):
    """`gh` failed or returned something unexpected; nothing was assumed created."""


def issue_repo(config: GatewayConfig, override: str = "") -> str:
    """The destination OWNER/REPO: an explicit override (validated like the config) or `demand.issue_repo`."""
    repo = DemandConfig(issue_repo=override).issue_repo if override else config.demand.issue_repo
    if not repo:
        raise ValueError("No issue repository: set `demand.issue_repo` in gateway.yaml or pass --repo OWNER/REPO.")
    return repo


def issue_labels(spec: dict[str, Any], demand: DemandConfig) -> list[str]:
    """`refdesk:demand`, the tier label, and `refdesk:factory-ready` only for Tier A with `auto_factory_ready`."""
    tier_a = spec["risk_tier"] == spec_mod.TIER_A
    labels = [LABEL_DEMAND, LABEL_TIER_A if tier_a else LABEL_TIER_B]
    if demand.auto_factory_ready is True and tier_a:
        labels.append(LABEL_FACTORY_READY)
    return labels


def _gh(run: Runner | None, argv: list[str], *, body: str | None = None) -> str:
    try:
        proc = (run or subprocess.run)(argv, input=body, capture_output=True, text=True, check=True, timeout=_GH_TIMEOUT_S)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip().splitlines()
        raise IssuePublishError(f"gh {argv[1]} {argv[2]} failed: {(detail[-1] if detail else '')[:300]}") from None
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IssuePublishError(f"gh could not run: {exc}") from None
    out = proc.stdout or ""
    if len(out) > _MAX_GH_OUTPUT:
        raise IssuePublishError("gh printed more output than expected.")
    return out


def _create_issue_label(repo: str, label: str, run: Runner | None) -> None:
    color, description = LABEL_SPECS[label]
    try:
        _gh(run, ["gh", "label", "create", label, "--repo", repo, "--color", color, "--description", description])
    except IssuePublishError as exc:
        if not re.match(r"gh label create failed: .*\balready[ _]exists\b", str(exc), re.IGNORECASE):
            raise


def _matching_issues(repo: str, cluster_key: str, *, state: str, run: Runner | None) -> tuple[list[dict[str, Any]], bool]:
    """Issues labelled `refdesk:demand` whose body opens with the spec marker of exactly `cluster_key`, as number,
    URL and state, open first and then lowest number first. An unlabelled issue, or one that only mentions the key,
    is not a match. Also report whether the response reached the listing limit."""
    argv = ["gh", "issue", "list", "--repo", repo, "--label", LABEL_DEMAND, "--state", state,
            "--limit", str(_ISSUE_LIST_LIMIT), "--json", "number,url,state,body"]
    try:
        rows = json.loads(_gh(run, argv))
    except json.JSONDecodeError:
        raise IssuePublishError("gh issue list did not return JSON.") from None
    if not isinstance(rows, list):
        raise IssuePublishError("gh issue list did not return an issue list.")
    found: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        number, url, issue_state = row.get("number"), row.get("url"), row.get("state")
        if isinstance(number, int) and not isinstance(number, bool) and isinstance(url, str) and \
                _ISSUE_URL.fullmatch(url) and issue_state in ("OPEN", "CLOSED") and \
                spec_mod.issue_marker_cluster(row.get("body")) == cluster_key:
            found.append({"number": number, "url": url, "state": issue_state})
    found.sort(key=lambda issue: (issue["state"] != "OPEN", issue["number"]))
    return found, len(rows) >= _ISSUE_LIST_LIMIT


def find_existing_issue(repo: str, cluster_key: str, *, run: Runner | None = None) -> dict[str, Any] | None:
    """The refdesk spec issue that already carries `cluster_key` (open first), as number, URL and state only."""
    if not spec_mod.CLUSTER_KEY.fullmatch(cluster_key):
        raise ValueError("cluster_key must match dc_<16 hex>.")
    found, at_limit = _matching_issues(repo, cluster_key, state="all", run=run)
    if not found:
        if at_limit:
            raise IssuePublishError("gh issue list reached its limit before absence of an existing issue could be verified.")
        return None
    existing = found[0]
    if existing["state"] == "CLOSED":
        if at_limit:
            open_found, open_at_limit = _matching_issues(repo, cluster_key, state="open", run=run)
            if open_found:
                return open_found[0]
            if open_at_limit:
                existing["open_check_truncated"] = True
                existing["reopen_hint"] = (
                    "A closed issue tracks this cluster, and the open-issue listing hit its limit; "
                    "verify no older open issue tracks this cluster before reopening."
                )
                return existing
        existing["reopen_hint"] = "A closed issue already tracks this cluster; reopen it instead of filing a new one."
    return existing


def preview_issue(spec: dict[str, Any], config: GatewayConfig, repo: str) -> dict[str, Any]:
    spec = spec_mod.validate_spec(spec)
    return {
        "repo": repo,
        "title": spec_mod.issue_title(spec),
        "labels": issue_labels(spec, config.demand),
        "body": spec_mod.render_issue(spec),
    }


def preview_digest(preview: Mapping[str, Any], *, live_bq: bool) -> str:
    """Bind approval to the exact GitHub payload and BigQuery probe mode."""
    content = {key: preview[key] for key in ("repo", "title", "labels", "body")}
    content["live_bq"] = bool(live_bq)
    encoded = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def create_spec_issue(
    spec: dict[str, Any],
    config: GatewayConfig,
    *,
    repo: str = "",
    dry_run: bool = False,
    run: Runner | None = None,
) -> dict[str, Any]:
    """File the spec's issue unless one already exists for its cluster.

    `dry_run` returns the preview and any existing issue without `gh issue create`. Otherwise the result is
    `{"created": true, "number", "url", "labels"}` or `{"created": false, "existing": {...}}`.

    Publication is serialized per repository and cluster in this process. A publisher elsewhere can still create
    the same issue between the listing and the create, so the open issues are listed again afterwards: when an
    older one exists, the result adds `duplicate_of` (the lowest-numbered open issue, which is canonical) and a
    `reconcile_hint` to close the new one. An incomplete listing adds `reconciliation_confirmed: false`.
    """
    destination = issue_repo(config, repo)
    preview = preview_issue(spec, config, destination)
    key = spec["cluster_key"]
    if dry_run:
        return {"dry_run": True, "preview": preview, "existing": find_existing_issue(destination, key, run=run)}
    with _publish_lock(destination, key):
        existing = find_existing_issue(destination, key, run=run)
        if existing is not None:
            return {"created": False, "existing": existing}
        labels = preview["labels"]
        argv = ["gh", "issue", "create", "--repo", destination, "--title", preview["title"], "--body-file", "-"]
        for label in labels:
            argv.extend(["--label", label])
        try:
            out = _gh(run, argv, body=preview["body"])
        except IssuePublishError as exc:
            missing = _MISSING_LABEL.fullmatch(str(exc))
            if missing is None or missing[1] not in labels:
                raise
            for label in labels:
                _create_issue_label(destination, label, run)
            out = _gh(run, argv, body=preview["body"])
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        match = _ISSUE_URL.fullmatch(lines[-1]) if lines else None
        if match is None:
            raise IssuePublishError("gh issue create did not print an issue URL; check the repository before retrying.")
        created = {"created": True, "number": int(match.group(1)), "url": match.group(0), "labels": labels}
        return {**created, **_reconcile(destination, key, created, run=run)}


def _publish_lock(repo: str, cluster_key: str) -> threading.Lock:
    with _PUBLISH_LOCKS_GUARD:
        return _PUBLISH_LOCKS.setdefault((repo.lower(), cluster_key), threading.Lock())


def _reconcile(repo: str, cluster_key: str, created: dict[str, Any], *, run: Runner | None) -> dict[str, Any]:
    """After a create: the canonical (lowest-numbered) open issue when a concurrent publisher filed one first.
    The issue exists either way, so a failed re-check is reported, never raised."""
    try:
        matches, at_limit = _matching_issues(repo, cluster_key, state="open", run=run)
    except IssuePublishError:
        matches, at_limit = [], True
    open_issues = [i for i in matches if i["state"] == "OPEN"]
    seen_created = any(i["number"] == created["number"] and i["url"] == created["url"] for i in open_issues)
    result: dict[str, Any] = {}
    if at_limit or not seen_created:
        result = {
            "reconciliation_confirmed": False,
            "reconcile_hint": f"Could not re-check for a concurrent duplicate; review the demand issues for "
                              f"{cluster_key} and close any newer duplicate.",
        }
    canonical = open_issues[0] if open_issues else None
    if canonical is None or canonical["number"] >= created["number"]:
        return result
    return {
        **result,
        "duplicate_of": {"number": canonical["number"], "url": canonical["url"]},
        "reconcile_hint": f"Issue #{canonical['number']} already tracks {cluster_key} (filed concurrently); close "
                          f"#{created['number']} as its duplicate.",
    }
