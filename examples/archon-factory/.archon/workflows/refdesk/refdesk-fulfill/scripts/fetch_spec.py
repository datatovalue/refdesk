"""Trusted preflight for the refdesk-fulfill workflow. Runs as the publisher user, never as the Archon user.

Install a root-owned copy next to publish_pr.py (see the recipe README). The `fetch-spec` node runs exactly that
copy through sudo before any AI node. It never runs git inside the Archon checkout. It:

1. reads the publisher-owned config, opens the pinned private state directory and locks the issue's approval;
   it removes any earlier approval before checking anything;
2. fetches the checkout's HEAD (only upload-pack runs there) and the pinned GitHub base branch into a fresh
   repository it owns, requires HEAD to match the base tip and checks that gateway.yaml agrees with the pinned repo;
3. fetches the issue with its own `gh`: open, refdesk:factory-ready and refdesk:tier-a, one spec v1, tier_a_safe;
4. runs `refdesk spec-check --stage pre --live-bq` on the canonical spec against the estate extracted from the base;
5. writes the approved record {version, issue, repo, base_branch, base_sha, config_path, spec_sha256, spec}
   to the private state directory and prints the canonical spec and workflow metadata.

publish_pr.py publishes only what such a record approves. Exit 0 approved, 2 refused, 1 error.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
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
BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,99}){0,4}")
CONFIG = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/){0,8}[A-Za-z0-9_][A-Za-z0-9_.-]*\.ya?ml")
PUBLISHER_CONFIG = "/etc/refdesk-factory/config.json"
RECORD_VERSION = 1
GH_TIMEOUT_S = 60
CHECK_TIMEOUT_S = 300
MAX_GH_OUTPUT = 256 * 1024
GH_CREDENTIAL = ("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")


class FetchError(RuntimeError):
    """The issue or the checkout may not enter the factory (exit 2)."""


def validate_issue(value: str) -> str:
    if not isinstance(value, str) or not ISSUE.fullmatch(value):
        raise FetchError("--issue must be an issue number.")
    return value


def validate_repo(value: Any) -> str:
    if not isinstance(value, str) or not REPO.fullmatch(value) or {".", ".."} & set(value.split("/")):
        raise FetchError("gateway.yaml sets no demand.issue_repo.")
    return value


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--candidate", required=True, help="The Archon checkout; only its HEAD commit is read")
    parser.add_argument("--issue", required=True)
    return parser.parse_args(argv)


def remote_url(repo: str) -> str:
    return f"https://github.com/{repo}.git"


def record_stem(repo: str, issue: str) -> str:
    """`owner+name+issue`: `+` occurs in neither part, so every (repo, issue) gets its own name."""
    return f"{repo.replace('/', '+')}+{issue}"


def read_publisher_config(env: Mapping[str, str]) -> dict[str, str]:
    # Keep this in step with publish_pr.py. The installed scripts run standalone under python -I.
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


_LOCK_BUCKETS = 64


@contextlib.contextmanager
def lock_approval(dir_fd: int, stem: str):
    """Map every repo+issue stem onto a fixed pool of persistent lock inodes (bounded storage)."""
    bucket = hashlib.sha256(stem.encode("utf-8")).digest()[0] % _LOCK_BUCKETS
    fd = os.open(f".preflight-{bucket:02d}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # releases the lock, including on refusal or error


def _unlink(dir_fd: int, name: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(name, dir_fd=dir_fd)


def _write_atomic(dir_fd: int, name: str, data: bytes) -> None:
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o444, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        _unlink(dir_fd, tmp)
        raise


def write_approval(dir_fd: int, record: dict[str, Any]) -> None:
    stem = record_stem(record["repo"], record["issue"])
    _write_atomic(dir_fd, f"{stem}.json", json.dumps(record, sort_keys=True).encode("ascii") + b"\n")


def spec_from_issue(issue: dict[str, Any]) -> dict[str, Any]:
    """The issue's spec when the issue may enter the factory; FetchError otherwise."""
    if issue.get("state") != "OPEN":
        raise FetchError("The issue is not open.")
    labels = {label.get("name") for label in issue.get("labels") or [] if isinstance(label, dict)}
    if LABEL_FACTORY_READY not in labels:
        raise FetchError(f"The issue does not carry {LABEL_FACTORY_READY}.")
    if LABEL_TIER_A not in labels or LABEL_TIER_B in labels:
        raise FetchError(f"The issue must carry {LABEL_TIER_A} and not {LABEL_TIER_B}.")
    try:
        spec = spec_mod.parse_issue_spec(issue.get("body"))
    except ValueError as exc:
        raise FetchError(f"The issue body holds no valid spec: {exc}") from None
    if spec["risk_tier"] != spec_mod.TIER_A:
        raise FetchError("Only tier_a_safe specs enter the factory.")
    return spec


def canonical_bytes(spec: dict[str, Any]) -> bytes:
    return spec_mod.dumps_spec(spec).encode("ascii")


def fetch_issue(repo: str, number: str) -> dict[str, Any]:
    gh = shutil.which("gh")
    if gh is None:
        raise RuntimeError("gh is not on PATH.")
    argv = [gh, "issue", "view", number, "--repo", repo, "--json", "number,state,labels,body"]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=GH_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"gh could not run: {exc}") from None
    if proc.returncode != 0 or len(proc.stdout) > MAX_GH_OUTPUT:
        raise RuntimeError(f"gh issue view failed: {proc.stderr.decode('utf-8', 'replace').strip()[:200]}")
    issue = json.loads(proc.stdout)
    if str(issue.get("number")) != number:
        raise FetchError("gh returned a different issue.")
    return issue


def issue_repo(work: Path, commit: str, config_rel: str) -> str:
    _, _, gateway = spec_mod.estate_layout(work, commit, config_rel, label="checkout")
    demand = gateway.get("demand")
    return validate_repo(demand.get("issue_repo") if isinstance(demand, dict) else None)


def extract_estate(work: Path, commit: str, config_rel: str, dest: Path) -> Path:
    """Write the gateway and Stringline directories at `commit` into `dest`; return the gateway.yaml there."""
    config_dir, estate_rel, _ = spec_mod.estate_layout(work, commit, config_rel, label="base")
    dest.mkdir()
    problems = spec_mod.extract_tree(work, commit, spec_mod.tree_paths(config_dir, estate_rel), dest)
    if problems:
        raise FetchError(f"The base estate cannot be read: {problems[0]}.")
    return dest / config_rel


def spec_check_pre(config: Path, spec_file: Path) -> list[str]:
    refdesk = Path(sys.executable).with_name("refdesk")
    argv = [str(refdesk), "spec-check", "--config", str(config), "--spec", str(spec_file), "--stage", "pre",
            "--live-bq"]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=CHECK_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"refdesk could not run: {exc}") from None
    if proc.returncode not in (0, 2):
        raise RuntimeError(f"spec-check could not evaluate: {proc.stderr.decode('utf-8', 'replace').strip()[:300]}")
    result = json.loads(proc.stdout)
    return [] if proc.returncode == 0 and result.get("status") == "pass" else list(result.get("reasons") or ["refused"])


def approve(args: argparse.Namespace, env: Mapping[str, str]) -> dict[str, Any]:
    number = validate_issue(args.issue)
    settings = read_publisher_config(env)
    repo, branch, config_rel = settings["repo"], settings["base_branch"], settings["config_path"]
    stem = record_stem(repo, number)
    state = open_state_dir(settings["state_dir"])
    try:
        with lock_approval(state, stem):
            _unlink(state, f"{stem}.json")
            candidate = Path(args.candidate).resolve(strict=True)
            with tempfile.TemporaryDirectory(prefix="refdesk-preflight-") as tmp:
                work = Path(tmp) / "repo"
                spec_mod.git(tmp, "init", "-q", str(work))
                # Only upload-pack runs in the checkout; git reads its command hooks from protected config only.
                spec_mod.git(work, "-c", f"safe.directory={candidate}", "fetch", "-q", "--no-tags",
                             "--no-recurse-submodules", str(candidate), "+HEAD:refs/refdesk/checkout")
                head = spec_mod.resolve_commit(work, "refs/refdesk/checkout")
                spec_mod.git(work, *GH_CREDENTIAL, "fetch", "-q", "--no-tags", "--no-recurse-submodules",
                             remote_url(repo), f"+refs/heads/{branch}:refs/refdesk/base")
                base_sha = spec_mod.resolve_commit(work, "refs/refdesk/base")
                if head != base_sha:
                    raise FetchError(f"The checkout is not at the current tip of {branch}; sync it and start again.")
                if issue_repo(work, base_sha, config_rel) != repo:
                    raise FetchError("gateway.yaml demand.issue_repo does not match the publisher config.")

                spec = spec_from_issue(fetch_issue(repo, number))
                data = canonical_bytes(spec)
                config = extract_estate(work, base_sha, config_rel, Path(tmp) / "estate")
                spec_file = Path(tmp) / "spec.json"
                spec_file.write_bytes(data)
                reasons = spec_check_pre(config, spec_file)
                if reasons:
                    raise FetchError(f"spec-check --stage pre refused: {','.join(reasons)}")
            digest = hashlib.sha256(data).hexdigest()
            write_approval(state, {
                "version": RECORD_VERSION, "issue": number, "repo": repo, "base_branch": branch, "base_sha": base_sha,
                "config_path": config_rel, "spec_sha256": digest, "spec": spec,
            })
    finally:
        os.close(state)
    return {
        "issue": number, "repo": repo, "cluster_key": spec["cluster_key"], "config": config_rel,
        "spec_json": data.decode("ascii"), "spec_sha256": digest, "base_sha": base_sha,
    }


def main(argv: list[str] | None = None, env: Mapping[str, str] = os.environ) -> int:
    args = parse_args(argv)
    try:
        result = approve(args, env)
    except FetchError as exc:
        print(f"fetch-spec refused: {str(exc)[:500]}", file=sys.stderr)
        return 2
    except (RuntimeError, spec_mod.SpecCheckError, OSError, ValueError) as exc:
        print(f"fetch-spec error: {str(exc)[:500]}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
