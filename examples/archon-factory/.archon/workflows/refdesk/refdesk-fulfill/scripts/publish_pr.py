"""Trusted publisher for the refdesk-fulfill workflow. Runs as its own OS user, never as the Archon user.

Install a root-owned copy (see the recipe README) and let the Archon user run exactly that copy through sudo.
The candidate checkout is untrusted input: this script never runs git inside it. The caller supplies only the
checkout and issue number. It:

1. checks every argument against a fixed pattern;
2. reads the pinned repository, branch, config path and private state directory from the publisher-owned config.
   It reads the issue's approval there and checks it against the pinned policy. The base commit, canonical Tier A
   spec and spec SHA-256 come from that approval;
3. re-fetches the issue and requires the same canonical spec, still open, still labelled refdesk:factory-ready
   and refdesk:tier-a;
4. fetches the base branch from GitHub and the candidate HEAD from the checkout into a fresh repository it owns;
5. requires a clean tree: the checkout's files equal the HEAD commit exactly (nothing modified or untracked);
6. builds one new commit with the candidate's tree, the approved base as its only parent and fixed author,
   committer, date and message, so none of the build rounds' commits or objects leave the host;
7. runs `refdesk spec-check --stage post --base <base> --head <that commit>` on its own repository;
8. pushes that commit to refs/heads/refdesk/fulfil-<issue> only if the branch does not exist yet (an existing
   branch is never moved; one already at this exact commit is a retry and needs no push), then opens a Draft PR
   whose title and body it writes itself from the verified spec (`Closes #<issue>`).

Prints one JSON line. Exit 0 opened, 2 refused, 1 error.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from refdesk import spec as spec_mod
from refdesk.issues import LABEL_FACTORY_READY, LABEL_TIER_A, LABEL_TIER_B

ISSUE = re.compile(r"[1-9][0-9]{0,9}")
REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
SHA256 = re.compile(r"[0-9a-f]{64}")
BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,99}){0,4}")
CONFIG = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/){0,8}[A-Za-z0-9_][A-Za-z0-9_.-]*\.ya?ml")
PUBLISHER_CONFIG = "/etc/refdesk-factory/config.json"
RECORD_VERSION = 1
RECORD_KEYS = {"version", "issue", "repo", "base_branch", "base_sha", "config_path", "spec_sha256", "spec"}
MAX_RECORD_BYTES = spec_mod.MAX_SPEC_BYTES * 2
FACTORY_NAME = "Refdesk factory"
FACTORY_EMAIL = "refdesk-factory@example.invalid"
GH_TIMEOUT_S = 120
MAX_TREE_ENTRIES = 20_000
GH_CREDENTIAL = ("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")


class Refused(RuntimeError):
    pass


def issue_number(value: str) -> str:
    if not ISSUE.fullmatch(value):
        raise argparse.ArgumentTypeError("invalid issue number")
    return value


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--candidate", required=True, help="The Archon checkout holding the candidate commit")
    parser.add_argument("--issue", required=True, type=issue_number)
    return parser.parse_args(argv)


def remote_url(repo: str) -> str:
    return f"https://github.com/{repo}.git"


def record_stem(repo: str, issue: str) -> str:
    """`owner+name+issue`, as fetch_spec.py names it."""
    return f"{repo.replace('/', '+')}+{issue}"


def read_publisher_config(env: Mapping[str, str]) -> dict[str, str]:
    # Keep this in step with fetch_spec.py. The installed scripts run standalone under python -I.
    # Only direct invocations (e.g. tests) may use the override. Sudo supplies SUDO_UID.
    path = PUBLISHER_CONFIG if "SUDO_UID" in env else env.get("REFDESK_FACTORY_CONFIG", PUBLISHER_CONFIG)
    if not os.path.isabs(path):
        raise RuntimeError("The publisher config path must be absolute.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise RuntimeError("The publisher config must be a regular file owned by the publisher and writable only by it.")
        data = handle.read(4097)
    if len(data) > 4096:
        raise RuntimeError("The publisher config is too large.")
    config = json.loads(data)
    fields = {"repo": REPO, "base_branch": BRANCH, "config_path": CONFIG}
    if not isinstance(config, dict) or set(config) != {*fields, "state_dir"}:
        raise RuntimeError("The publisher config must set repo, base_branch, config_path and state_dir.")
    for key, pattern in fields.items():
        value = config[key]
        if not isinstance(value, str) or not pattern.fullmatch(value) or ".." in value or value.endswith((".lock", ".")):
            raise RuntimeError(f"Invalid {key} in the publisher config.")
    if "." in config["repo"].split("/"):
        raise RuntimeError("Invalid repo in the publisher config.")
    if not isinstance(config["state_dir"], str) or not os.path.isabs(config["state_dir"]):
        raise RuntimeError("The publisher config state_dir must be an absolute path.")
    return config


def open_state_dir(path: str) -> int:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise RuntimeError("The state directory must be owned by the publisher and have mode 0700.")
    return fd


def verify_spec_bytes(data: bytes, expected_sha256: str) -> dict[str, Any]:
    """The spec when `data` hashes to the recorded digest and is the canonical form of a Tier A spec v1."""
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected_sha256):
        raise Refused("spec_hash_mismatch")
    try:
        spec = spec_mod.loads_spec(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("invalid_spec") from None
    if spec_mod.dumps_spec(spec).encode("ascii") != data:
        raise Refused("spec_not_canonical")
    if spec["risk_tier"] != spec_mod.TIER_A:
        raise Refused("not_tier_a")
    return spec


def verify_record(record: Any, repo: str, issue: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """The record, its spec and the spec's canonical bytes, when the record approves `issue` in `repo`."""
    if not isinstance(record, dict) or set(record) != RECORD_KEYS or type(record["version"]) is not int \
            or record["version"] != RECORD_VERSION:
        raise Refused("record_invalid")
    fields = {"issue": ISSUE, "repo": REPO, "base_branch": BRANCH, "base_sha": SHA, "config_path": CONFIG,
              "spec_sha256": SHA256}
    for key, regex in fields.items():
        value = record[key]
        if not isinstance(value, str) or not regex.fullmatch(value) or ".." in value \
                or value.endswith((".lock", ".")):
            raise Refused("record_invalid")
    if record["repo"] != repo or record["issue"] != issue:
        raise Refused("record_mismatch")
    try:
        data = spec_mod.dumps_spec(record["spec"]).encode("ascii")
    except (TypeError, ValueError):
        raise Refused("invalid_spec") from None
    return record, verify_spec_bytes(data, record["spec_sha256"]), data


def read_record(dir_fd: int, repo: str, issue: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """The approval fetch_spec.py wrote for `issue` in `repo`, read through the state directory's descriptor."""
    try:
        fd = os.open(f"{record_stem(repo, issue)}.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError:
        raise Refused("not_approved") from None
    except OSError as exc:
        raise RuntimeError(f"The approval cannot be read: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise Refused("record_untrusted")
        data = handle.read(MAX_RECORD_BYTES + 1)
    if len(data) > MAX_RECORD_BYTES:
        raise Refused("record_invalid")
    try:
        record = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("record_invalid") from None
    return verify_record(record, repo, issue)


def verify_issue(issue: dict[str, Any], number: str, expected_sha256: str) -> None:
    """The issue as GitHub serves it now must still hold the approved spec and the factory labels."""
    labels = {label.get("name") for label in issue.get("labels") or [] if isinstance(label, dict)}
    if str(issue.get("number")) != number or issue.get("state") != "OPEN":
        raise Refused("issue_not_open")
    if LABEL_FACTORY_READY not in labels or LABEL_TIER_A not in labels or LABEL_TIER_B in labels:
        raise Refused("issue_labels_changed")
    try:
        current = spec_mod.dumps_spec(spec_mod.parse_issue_spec(issue.get("body"))).encode("ascii")
    except ValueError:
        raise Refused("issue_spec_invalid") from None
    if not hmac.compare_digest(hashlib.sha256(current).hexdigest(), expected_sha256):
        raise Refused("issue_spec_changed")


def branch_name(issue: str) -> str:
    return f"refdesk/fulfil-{issue}"


def pr_title(spec: dict[str, Any]) -> str:
    return spec_mod.issue_title(spec)


def commit_message(spec: dict[str, Any], *, issue: str, spec_sha256: str) -> str:
    """Fixed template over validated identifiers, like the PR body."""
    return (f"refdesk: fulfil #{issue}\n\nRefdesk-Cluster: {spec['cluster_key']}\n"
            f"Refdesk-Spec-SHA256: {spec_sha256}\n")


def pr_body(spec: dict[str, Any], *, issue: str, spec_sha256: str, base_sha: str, head_sha: str) -> str:
    """Fixed template over validated identifiers. Nothing an agent wrote reaches the PR."""
    target = spec["target"]
    files = ", ".join(f"`{f['path']}` ({f['action']})" for f in target["files"]) or "none"
    lines = [
        f"Closes #{issue}",
        "",
        f"Refdesk-Cluster: `{spec['cluster_key']}`",
        f"Change: `{spec['change_type']}` · Tier: `{spec['risk_tier']}`",
        f"Files: {files}",
        "",
        "### Verification",
        *(f"- {spec_mod.VERIFICATION_TEXT[v]}" for v in spec["verification"]),
        "",
        f"`refdesk spec-check --stage post` passed for `{head_sha}` against `{base_sha}`.",
        f"Spec SHA-256: `{spec_sha256}`",
        "",
        "Opened as a draft by the Refdesk factory publisher: one commit on the base, built from the checked tree. "
        "Title and body come from the verified spec.",
        "",
    ]
    return "\n".join(lines)


def _blob_id(path: Path, algorithm: str) -> str:
    size = path.stat().st_size
    digest = hashlib.new(algorithm)
    digest.update(b"blob %d\0" % size)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_listing(work: Path, commit: str) -> dict[str, tuple[str, str]]:
    """path -> (mode, object id) of every entry of `commit`, recursively."""
    out = spec_mod.git(work, "ls-tree", "-r", "-z", "--full-tree", commit).stdout
    entries: dict[str, tuple[str, str]] = {}
    for record in out.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, _kind, oid = meta.decode("ascii").split(" ")
        entries[path.decode("utf-8", "surrogateescape")] = (mode, oid)
        if len(entries) > MAX_TREE_ENTRIES:
            raise Refused("tree_too_large")
    return entries


def worktree_listing(candidate: Path, algorithm: str) -> dict[str, tuple[str, str]]:
    """The same listing for the checkout's files, read without git. Symlinks and special files are refused."""
    entries: dict[str, tuple[str, str]] = {}
    for dirpath, dirnames, filenames in os.walk(candidate, followlinks=False):
        here = Path(dirpath)
        if here == candidate:
            dirnames[:] = [d for d in dirnames if d != ".git"]
            filenames = [f for f in filenames if f != ".git"]
        for name in [*dirnames]:
            if (here / name).is_symlink():
                raise Refused("symlink_in_checkout")
        for name in filenames:
            path = here / name
            mode = path.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise Refused("special_file_in_checkout")
            rel = path.relative_to(candidate).as_posix()
            entries[rel] = ("100755" if mode & stat.S_IXUSR else "100644", _blob_id(path, algorithm))
            if len(entries) > MAX_TREE_ENTRIES:
                raise Refused("tree_too_large")
    return entries


def require_clean_tree(candidate: Path, work: Path, head_sha: str) -> None:
    algorithm = "sha256" if len(head_sha) == 64 else "sha1"
    if worktree_listing(candidate, algorithm) != tree_listing(work, head_sha):
        raise Refused("dirty_worktree")


def squash_commit(work: Path, head_sha: str, base_sha: str, message: str) -> str:
    """One new commit: the tree of `head_sha`, `base_sha` as its only parent, the factory identity, the base
    commit's date and `message`. Inputs are fixed, so a retry builds the same commit id. The environment and global
    config are dropped, so neither can change the identity, sign the commit or run anything."""
    tree = spec_mod.git(work, "rev-parse", "--verify", "--end-of-options", f"{head_sha}^{{tree}}").stdout
    stamp = spec_mod.git(work, "show", "-s", "--format=%ct", "--end-of-options", base_sha).stdout
    tree_id, seconds = tree.decode("ascii").strip(), stamp.decode("ascii").strip()
    if not SHA.fullmatch(tree_id) or not seconds.isdigit():
        raise RuntimeError("git printed an unexpected tree or date.")
    date = f"{seconds} +0000"
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_AUTHOR_NAME=FACTORY_NAME, GIT_AUTHOR_EMAIL=FACTORY_EMAIL, GIT_AUTHOR_DATE=date,
               GIT_COMMITTER_NAME=FACTORY_NAME, GIT_COMMITTER_EMAIL=FACTORY_EMAIL, GIT_COMMITTER_DATE=date,
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    argv = ["git", "-C", str(work), "-c", "core.hooksPath=/dev/null", "commit-tree", "--no-gpg-sign",
            "-p", base_sha, "-m", message, tree_id]
    try:
        proc = subprocess.run(argv, capture_output=True, env=env, timeout=GH_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"git commit-tree could not run: {exc}") from None
    commit = proc.stdout.decode("ascii", "replace").strip()
    if proc.returncode != 0 or not SHA.fullmatch(commit):
        raise RuntimeError(f"git commit-tree failed: {proc.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return commit


def remote_branch(work: Path, remote: str, branch: str) -> str | None:
    """The commit refs/heads/<branch> points at on the remote, or None when it does not exist."""
    ref = f"refs/heads/{branch}"
    out = spec_mod.git(work, *GH_CREDENTIAL, "ls-remote", "--refs", remote, ref).stdout.decode("ascii", "replace")
    for line in out.splitlines():
        sha, _, name = line.partition("\t")
        if name == ref:
            if not SHA.fullmatch(sha):
                raise RuntimeError("git ls-remote printed an unexpected line.")
            return sha
    return None


def push_new_branch(work: Path, remote: str, branch: str, commit: str) -> None:
    """Create refs/heads/<branch> at `commit`. Never moves an existing branch, not even by a fast-forward: the
    lease with an empty expected value makes the push create-only, also when the branch appears meanwhile."""
    existing = remote_branch(work, remote, branch)
    if existing == commit:
        return  # a retry after the PR could not be opened: the branch already holds this exact commit
    if existing is not None:
        raise Refused("branch_exists")
    ref = f"refs/heads/{branch}"
    proc = spec_mod.git(work, *GH_CREDENTIAL, "push", "-q", "--no-verify", f"--force-with-lease={ref}:", remote,
                        f"{commit}:{ref}", check=False)
    if proc.returncode != 0:
        existing = remote_branch(work, remote, branch)
        if existing is not None and existing != commit:
            raise Refused("branch_exists")
        if existing != commit:
            raise RuntimeError(f"git push failed: {proc.stderr.decode('utf-8', 'replace').strip()[-200:]}")


def _run(argv: list[str], *, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(argv, input=stdin, capture_output=True, timeout=GH_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{Path(argv[0]).name} could not run: {exc}") from None


def gh_json(gh: str, *args: str) -> dict[str, Any]:
    proc = _run([gh, *args])
    if proc.returncode != 0:
        raise RuntimeError(f"gh {args[0]} failed: {proc.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return json.loads(proc.stdout)


def spec_check_post(work: Path, config_rel: str, spec_file: Path, base_sha: str, head_sha: str) -> list[str]:
    refdesk = Path(sys.executable).with_name("refdesk")
    config = work / config_rel
    config.parent.mkdir(parents=True, exist_ok=True)
    proc = _run([str(refdesk), "spec-check", "--config", str(config), "--spec", str(spec_file), "--stage", "post",
                 "--base", base_sha, "--head", head_sha])
    if proc.returncode not in (0, 2):
        raise RuntimeError(f"spec-check could not evaluate: {proc.stderr.decode('utf-8', 'replace').strip()[:300]}")
    result = json.loads(proc.stdout)
    return [] if proc.returncode == 0 and result.get("status") == "pass" else list(result.get("reasons") or ["refused"])


def publish(args: argparse.Namespace, env: Mapping[str, str] = os.environ) -> dict[str, Any]:
    settings = read_publisher_config(env)
    repo, base_branch, config_path = settings["repo"], settings["base_branch"], settings["config_path"]
    state = open_state_dir(settings["state_dir"])
    try:
        record, spec, data = read_record(state, repo, args.issue)
    finally:
        os.close(state)
    if (record["base_branch"], record["config_path"]) != (base_branch, config_path):
        raise Refused("record_policy_mismatch")
    gh = shutil.which("gh")
    if gh is None:
        raise RuntimeError("gh is not on PATH.")
    base_sha, digest = record["base_sha"], record["spec_sha256"]
    issue = gh_json(gh, "issue", "view", args.issue, "--repo", repo, "--json", "number,state,labels,body")
    verify_issue(issue, args.issue, digest)

    candidate = Path(args.candidate).resolve(strict=True)
    remote = remote_url(repo)
    branch = branch_name(args.issue)
    with tempfile.TemporaryDirectory(prefix="refdesk-publish-") as tmp:
        work = Path(tmp) / "repo"
        object_format = "sha256" if len(base_sha) == 64 else "sha1"
        spec_mod.git(tmp, "init", "-q", f"--object-format={object_format}", str(work))
        spec_mod.git(work, *GH_CREDENTIAL, "fetch", "-q", "--no-tags", "--no-recurse-submodules", remote,
                     f"+refs/heads/{base_branch}:refs/refdesk/base")
        # Only upload-pack runs in the candidate; git reads its command hooks from protected config only.
        spec_mod.git(work, "-c", f"safe.directory={candidate}", "fetch", "-q", "--no-tags",
                     "--no-recurse-submodules", str(candidate), "+HEAD:refs/refdesk/candidate")
        head_sha = spec_mod.resolve_commit(work, "refs/refdesk/candidate")
        for ancestor, descendant, reason in ((base_sha, "refs/refdesk/base", "base_not_on_branch"),
                                             (base_sha, head_sha, "head_not_on_base")):
            if spec_mod.git(work, "merge-base", "--is-ancestor", ancestor, descendant, check=False).returncode:
                raise Refused(reason)
        require_clean_tree(candidate, work, head_sha)

        commit = squash_commit(work, head_sha, base_sha, commit_message(spec, issue=args.issue, spec_sha256=digest))
        spec_file = Path(tmp) / "spec.json"
        spec_file.write_bytes(data)
        reasons = spec_check_post(work, config_path, spec_file, base_sha, commit)
        if reasons:
            raise Refused(",".join(reasons))
        push_new_branch(work, remote, branch, commit)
    body = pr_body(spec, issue=args.issue, spec_sha256=digest, base_sha=base_sha, head_sha=commit)
    proc = _run([gh, "pr", "create", "--repo", repo, "--draft", "--base", base_branch, "--head", branch,
                 "--title", pr_title(spec), "--body-file", "-"], stdin=body.encode("utf-8"))
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr create failed: {proc.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return {"status": "opened", "pr": proc.stdout.decode("utf-8", "replace").strip(), "branch": branch,
            "head_sha": commit}


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = publish(args)
    except Refused as exc:
        print(json.dumps({"status": "refused", "reasons": str(exc).split(",")}))
        return 2
    except (RuntimeError, spec_mod.SpecCheckError, OSError, ValueError) as exc:
        print(json.dumps({"status": "error", "detail": str(exc)[:500]}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
