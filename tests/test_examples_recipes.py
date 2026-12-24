"""Static and unit checks for the recipes: Archon factory, Triage Dashboard, Notify-Shipped, and the
clean-room guard in CI."""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import importlib.util
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import jsonschema
import pytest
import yaml
from mcp import Client

from refdesk import __version__, issues
from refdesk import spec as S
from refdesk.config import load_gateway_config
from refdesk.shipped import add_entry
from refdesk.triage_mcp import create_triage_mcp_server

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
FACTORY = EXAMPLES / "archon-factory"
PACK = FACTORY / ".archon" / "workflows" / "refdesk" / "refdesk-fulfill"
WORKFLOW = PACK / "refdesk-fulfill.yaml"
DASHBOARD = EXAMPLES / "triage-dashboard"
NOTIFY = EXAMPLES / "notify-shipped" / "notify-shipped.yml"
NOTIFY_RESOLVED = EXAMPLES / "notify-question-resolved" / "notify-question-resolved.yml"
ACME = EXAMPLES / "acme-commerce" / "gateway.yaml"

NODE_TYPES = {"command", "prompt", "bash", "script", "loop", "loop_group", "wait", "cancel", "include", "workflow"}
DEPRECATED_KEYS = {"approval", "steps", "interactive"}
READ_ONLY_TOOLS = {
    "list_demand_clusters", "list_feedback_inbox", "get_gap_summary", "list_dashboard_candidates", "draft_cluster_spec",
}
PINNED = re.compile(r"^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}$")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetch_spec = _load_module("refdesk_fetch_spec", PACK / "scripts" / "fetch_spec.py")
publish_pr = _load_module("refdesk_publish_pr", PACK / "scripts" / "publish_pr.py")


def _keys(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _keys(value)
    elif isinstance(node, list):
        for item in node:
            yield from _keys(item)


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _nodes(nodes):
    for node in nodes:
        yield node
        if "loop_group" in node:
            yield from _nodes(node["loop_group"]["nodes"])


def _tier_a_spec() -> dict:
    config = load_gateway_config(ACME)
    target = "curated_mart.orders_daily.discount_code"
    cluster = S.ClusterEvidence(cluster_key=S.cluster_key(f"column:{target}"), demand_type="column", target=target,
                                feedback_ids=("fb_cac4e9037251d8b6",), distinct_actors_28d=4)
    probe = S.ColumnProbe(probed=True, columns=(
        S.ProbedColumn("acme-analytics", "curated_mart", "orders_daily", "discount_code", "STRING", ()),))
    spec = S.build_spec(cluster, config, probe=probe)
    assert spec["risk_tier"] == S.TIER_A, spec["tier_reasons"]
    return spec


def _issue(spec: dict, *, labels=(issues.LABEL_DEMAND, issues.LABEL_TIER_A, issues.LABEL_FACTORY_READY),
           state: str = "OPEN", number: int = 42) -> dict:
    return {"number": number, "state": state, "body": S.render_issue(spec), "labels": [{"name": n} for n in labels]}


def _on(doc: dict):
    return doc.get("on", doc.get(True))  # PyYAML reads a bare `on:` key as True


def _steps(doc: dict):
    for job in doc["jobs"].values():
        yield from job.get("steps", [])


# ---------------------------------------------------------------------------
# Archon factory: workflow
# ---------------------------------------------------------------------------


def test_archon_workflow_uses_only_current_keys():
    doc = _workflow()
    assert set(doc) <= {"name", "description", "inputs", "nodes"}
    assert not DEPRECATED_KEYS & set(_keys(doc))
    assert doc["name"] == "refdesk-fulfill"
    assert doc["inputs"]["issue"] == {"required": True, "description": doc["inputs"]["issue"]["description"]}


def test_archon_every_node_has_one_valid_type_and_known_dependencies():
    doc = _workflow()
    top = {node["id"] for node in doc["nodes"]}
    for node in doc["nodes"]:
        assert set(node["depends_on"] if "depends_on" in node else []) <= top
        if "loop_group" in node:
            body = {child["id"] for child in node["loop_group"]["nodes"]}
            for child in node["loop_group"]["nodes"]:
                assert set(child.get("depends_on", [])) <= body  # a sealed body
    ids = [node["id"] for node in _nodes(doc["nodes"])]
    assert len(ids) == len(set(ids))
    for node in _nodes(doc["nodes"]):
        assert len(NODE_TYPES & set(node)) == 1, node["id"]
        if "command" in node:
            assert (PACK / "commands" / f"{node['command']}.md").is_file()
        if "script" in node:
            assert node["runtime"] == "uv" and (PACK / "scripts" / f"{node['script']}.py").is_file()


SUDO = "sudo -n -u refdesk-publisher -- /opt/refdesk-publisher/venv/bin/python -I /opt/refdesk-publisher/"


def test_archon_graph_approves_the_spec_before_ai_and_publishes_last():
    nodes = {node["id"]: node for node in _workflow()["nodes"]}
    assert list(nodes) == ["fetch-spec", "preflight", "build", "review", "rejected", "final-guard-and-publish"]
    fetch = nodes["fetch-spec"]
    assert "depends_on" not in fetch and "script" not in fetch
    assert SUDO + "fetch_spec.py" in fetch["bash"]
    assert '--issue "$INPUTS_ISSUE"' in fetch["bash"] and '--candidate "$PWD"' in fetch["bash"]
    assert set(_workflow()["inputs"]) == {"issue"}
    for selector in ("--base-branch", "--config", "--repo", "REFDESK_FACTORY_STATE_DIR", "REFDESK_FACTORY_CONFIG"):
        assert selector not in fetch["bash"]
    assert set(fetch["output_format"]["required"]) >= {"spec_sha256", "base_sha", "issue", "repo", "spec_path"}
    preflight = nodes["preflight"]["bash"]
    assert "spec-check" in preflight and "--stage pre" in preflight and "--offline-trust-spec" in preflight

    group = nodes["build"]["loop_group"]
    assert nodes["build"]["depends_on"] == ["preflight"] and group["max_iterations"] == 3
    body = {node["id"]: node for node in group["nodes"]}
    assert body["implement"]["provider"] == "claude"
    assert body["implement"]["sandbox"]["enabled"] is True
    assert body["implement"]["sandbox"]["network"]["allowedDomains"] == []
    assert list(body) == ["implement", "commit", "check"]
    assert "git commit" not in (PACK / "commands" / "implement.md").read_text(encoding="utf-8").split("## Never")[0]
    assert "core.hooksPath=/dev/null" in body["commit"]["bash"] and "--no-verify" in body["commit"]["bash"]
    assert "--stage post" in body["check"]["bash"] and "check.output.pass" in group["until_bash"]

    review = nodes["review"]
    assert (review["provider"], review["context"], review["depends_on"]) == ("codex", "fresh", ["build"])
    assert review["output_format"]["required"] == ["approved", "findings"]
    assert nodes["rejected"]["when"] == "$review.output.approved == 'false'" and nodes["rejected"]["cancel"]

    publish = nodes["final-guard-and-publish"]
    assert publish["when"] == "$review.output.approved == 'true'"
    assert SUDO + "publish_pr.py" in publish["bash"]
    assert "REFDESK_FACTORY_STATE_DIR" not in publish["bash"] and "REFDESK_FACTORY_CONFIG" not in publish["bash"]
    # The publisher looks up the issue in its pinned repository and reads the private approval.
    assert re.findall(r"--[a-z0-9-]+", publish["bash"].split("publish_pr.py", 1)[1]) == [
        "--candidate", "--issue"]
    for leaked in ("--spec", "--base", "--config", "spec_path", "spec_sha256", "base_sha", "<"):
        assert leaked not in publish["bash"].split("publish_pr.py", 1)[1], leaked
    assert "gh pr" not in publish["bash"] and "git push" not in publish["bash"]
    assert 'mkdir -p "$ARTIFACTS_DIR/refdesk"' in body["check"]["bash"]


def test_archon_bash_nodes_assign_node_outputs_before_quoting_them():
    for node in _nodes(_workflow()["nodes"]):
        for line in node.get("bash", "").splitlines():
            if "$fetch-spec.output." in line:
                assert re.fullmatch(r"\s*[a-z_]+=\$fetch-spec\.output\.[a-z_0-9]+", line), line


def test_archon_commands_limit_the_implementer():
    implement = (PACK / "commands" / "implement.md").read_text(encoding="utf-8")
    review = (PACK / "commands" / "review.md").read_text(encoding="utf-8")
    assert "target.files" in implement and "refdesk shipped-add" in implement
    for forbidden in ("policies/", "gateway.yaml", ".github/", "git push", "git commit"):
        assert forbidden in implement.split("## Never", 1)[1]
    assert "Read only" in review and "approved" in review


def test_archon_fixtures_match_the_workflow():
    doc = _workflow()
    nodes = {node["id"]: node for node in _nodes(doc["nodes"])}
    fixtures = sorted((PACK / "fixtures").glob("*.stubs.yaml"))
    assert [f.name for f in fixtures] == ["tier-a.stubs.yaml", "tier-b-refused.stubs.yaml"]
    for path in fixtures:
        stubs = yaml.safe_load(path.read_text(encoding="utf-8"))
        meta = stubs.pop("fixture")
        stubs.pop("exec-code", None)
        assert set(meta["inputs"]) <= set(doc["inputs"])
        assert set(meta["reached"]) <= set(nodes)
        for node_id, value in stubs.items():
            assert node_id in nodes, (path.name, node_id)
            if "output_format" in nodes[node_id]:
                jsonschema.validate(value, nodes[node_id]["output_format"])

    tier_a = yaml.safe_load((PACK / "fixtures" / "tier-a.stubs.yaml").read_text(encoding="utf-8"))
    assert tier_a["fixture"]["expect"] == "completed" and tier_a["review"]["approved"] is True
    tier_b = yaml.safe_load((PACK / "fixtures" / "tier-b-refused.stubs.yaml").read_text(encoding="utf-8"))
    assert tier_b["fixture"]["expect"] == "failed"
    assert tier_b["fixture"]["fail-node"] == "preflight" and tier_b["exec-code"] is True

    spec_file = PACK / "fixtures" / "tier-b.spec.json"
    assert hashlib.sha256(spec_file.read_bytes()).hexdigest() == tier_b["fetch-spec"]["spec_sha256"]
    assert tier_b["fetch-spec"]["spec_path"] == spec_file.relative_to(FACTORY).as_posix()
    spec = S.load_spec_file(spec_file)
    assert spec["risk_tier"] == S.TIER_B
    assert S.check_spec_pre(spec, load_gateway_config(ACME)) != []


def test_archon_trigger_binding_and_labels():
    binding = json.loads((FACTORY / "triggers" / "refdesk-factory-ready.json").read_text(encoding="utf-8"))
    selector = binding["selector"]
    assert binding["launch"]["workflowName"] == "refdesk-fulfill"
    assert (selector["kind"], selector["actions"]) == ("label.changed", ["added"])
    predicates = {p["field"]: p for p in selector["predicates"]}
    assert predicates["label.name"] == {"field": "label.name", "equals": issues.LABEL_FACTORY_READY}
    assert predicates["subject.kind"] == {"field": "subject.kind", "equals": "issue"}
    assert isinstance(predicates["label.actor.login"]["in"], list) and predicates["label.actor.login"]["in"]
    assert binding["inputMapping"] == {"issue": {"source": "field", "field": "subject.number"}}

    labels = (FACTORY / "labels.sh").read_text(encoding="utf-8")
    for label in (issues.LABEL_DEMAND, issues.LABEL_TIER_A, issues.LABEL_TIER_B, issues.LABEL_FACTORY_READY):
        assert f'gh label create "{label}"' in labels


def test_archon_readme_pins_archon_and_splits_trust():
    readme = (FACTORY / "README.md").read_text(encoding="utf-8")
    assert "v0.19.0" in readme and "f94d0e8e400abdd44dd9cbfdc1fe65e7faf582fc" in readme
    assert "no workflows permission" in readme.lower()
    for phrase in ("contents: write", "pull requests: write", "required", "refdesk:factory-ready"):
        assert phrase in readme.lower()
    # The approval lives where only the publisher user can write, and both trusted scripts are root-owned copies.
    assert "REFDESK_FACTORY_STATE_DIR" not in readme
    assert "-o root -g root -m 0755 /etc/refdesk-factory" in readme
    assert "-m 0600 config.json /etc/refdesk-factory/config.json" in readme
    assert "-m 0700 /var/lib/refdesk-factory" in readme
    assert "NOPASSWD:NOSETENV:" in readme
    for script in ("fetch_spec.py", "publish_pr.py"):
        assert f"-I /opt/refdesk-publisher/{script} *" in readme
        assert f"-m 0644 .archon/workflows/refdesk/refdesk-fulfill/scripts/{script}" in readme
    assert "--force-with-lease=refs/heads/refdesk/fulfil-<issue>:" in readme and "git commit-tree" in readme
    assert "Require branches to be up to date before merging" in readme
    assert "It does not force" not in readme
    # The publisher holds the write credential, so it installs only hash-pinned files; the Archon user uses PyPI.
    assert f"`refdesk=={__version__} --hash=sha256:<digest>`" in readme and f"uv tool install refdesk=={__version__}" in readme
    assert "sudo /opt/refdesk-publisher/venv/bin/pip install --require-hashes -r requirements.txt" in readme


def _required_check() -> dict:
    return yaml.safe_load((FACTORY / "github-required-check.yml").read_text(encoding="utf-8"))


def test_github_required_check_is_read_only_and_pinned():
    doc = _required_check()
    assert set(_on(doc)) == {"pull_request"}
    assert doc["permissions"] == {}
    (job,) = doc["jobs"].values()
    assert job["permissions"] == {"contents": "read", "issues": "read"}
    uses = [step["uses"] for step in job["steps"] if "uses" in step]
    assert uses and all(PINNED.match(u) for u in uses)
    runs = "\n".join(step.get("run", "") for step in job["steps"])
    assert "${{" not in runs
    assert f'pip install --disable-pip-version-check "refdesk=={__version__}"' in runs and "--stage post" in runs
    assert "git+" not in runs


def test_github_required_check_bootstraps_before_the_pr_is_on_disk():
    (job,) = _required_check()["jobs"].values()
    assert job["if"] == "startsWith(github.head_ref, 'refdesk/fulfil-')"  # ordinary PRs run nothing
    steps = job["steps"]
    checkout = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/checkout@"))
    install = next(i for i, step in enumerate(steps) if "venv" in step.get("run", ""))
    assert install < checkout
    assert steps[install]["working-directory"] == "/tmp"
    assert steps[install]["run"].splitlines()[0] == "python3 -I -m venv /tmp/refdesk-checker"
    assert "/tmp/refdesk-checker/bin/python -I -m pip install" in steps[install]["run"]
    for step in steps:
        if "run" in step:
            assert step["working-directory"] == "/tmp", step["name"]
            assert "RUNNER_TEMP" not in step["run"]
    after = "\n".join(step.get("run", "") for step in steps[checkout:])
    # Every interpreter and tool after checkout is the checker's own, by absolute path.
    assert not re.search(r"(^|[\s;|&(])(python3?|pip|refdesk)\s", after, re.M), after
    assert '--config "$GITHUB_WORKSPACE/$CONFIG"' in after
    assert '--stage post --base "$BASE_SHA" --head "$HEAD_SHA"' in after
    assert 'merge-base --is-ancestor "$BASE_SHA" "$HEAD_SHA"' in after
    assert after.index("merge-base --is-ancestor") < after.index("gh issue view") < after.index("spec-check")
    assert 'merge-base "$BASE_SHA"' not in after  # never compares against an older merge base


def _check_step_script(tmp: Path) -> str:
    (job,) = _required_check()["jobs"].values()
    (step,) = [s for s in job["steps"] if s.get("name") == "Check the change against its spec"]
    return step["run"].replace("/tmp/", f"{tmp}/")  # keep the test's files out of the real /tmp


@pytest.mark.parametrize("up_to_date", [True, False])
def test_github_required_check_requires_the_current_base(tmp_path, up_to_date):
    repo = tmp_path / "repo"
    S.git(tmp_path, "init", "-q", "-b", "main", str(repo))
    (repo / "policy.yaml").write_text("allow: [a]\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    old_base = S.resolve_commit(repo, "HEAD")
    (repo / "policy.yaml").write_text("allow: []\n")  # main tightens the policy after the branch diverged
    _git(repo, "commit", "-q", "-am", "tighten")
    base = S.resolve_commit(repo, "HEAD")
    _git(repo, "checkout", "-q", "-b", "refdesk/fulfil-42", base if up_to_date else old_base)
    (repo / "shipped.yaml").write_text("entries: []\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "factory")
    head = S.resolve_commit(repo, "HEAD")

    scratch = tmp_path / "scratch"
    (scratch / "bin").mkdir(parents=True)
    gh = scratch / "bin" / "gh"
    gh.write_text(f'#!/bin/sh\necho "$*" >> {scratch}/gh.log\nexit 3\n')
    gh.chmod(0o755)
    env = {"PATH": f"{scratch / 'bin'}:{os.environ['PATH']}", "HOME": str(tmp_path), "HEAD_REF": "refdesk/fulfil-42",
           "BASE_SHA": base, "HEAD_SHA": head, "REPO": "acme/commerce-estate", "CONFIG": "gateway.yaml",
           "GITHUB_WORKSPACE": str(repo), "RUNNER_TEMP": str(scratch)}
    result = subprocess.run([shutil.which("bash") or "bash", "--noprofile", "--norc", "-c",
                             _check_step_script(scratch)], cwd=scratch, env=env, capture_output=True, text=True,
                            check=False, timeout=60)
    assert result.returncode != 0  # the fake gh stops an up-to-date branch right after the gate
    if up_to_date:
        assert (scratch / "gh.log").read_text().startswith("issue view 42 ")
    else:
        assert "does not contain the current base commit" in result.stdout
        assert not (scratch / "gh.log").exists()  # refused before the spec is even read


# ---------------------------------------------------------------------------
# Archon factory: trusted scripts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", [PACK / "scripts" / "fetch_spec.py", PACK / "scripts" / "publish_pr.py"])
def test_factory_scripts_compile(path, tmp_path):
    py_compile.compile(str(path), cfile=str(tmp_path / "out.pyc"), doraise=True)


@pytest.mark.parametrize("value", ["0", "", "-1", "4 2", "42; rm -rf /", "12345678901", "4\n2"])
def test_fetch_spec_rejects_bad_issue_numbers(value):
    with pytest.raises(fetch_spec.FetchError):
        fetch_spec.validate_issue(value)


@pytest.mark.parametrize(("field", "value"), [
    ("config_path", path) for path in ("../gateway.yaml", "/etc/gateway.yaml", "a/../gateway.yaml", "gateway.txt", "-x.yaml")
] + [
    ("base_branch", branch) for branch in ("-delete", "main..evil", "main.lock", "main.", "", "a b")
])
def test_factory_rejects_unsafe_paths_and_branches(tmp_path, field, value):
    settings = tmp_path / "settings.json"
    config = {"repo": "acme/commerce-estate", "base_branch": "main", "config_path": "gateway.yaml",
              "state_dir": str(tmp_path / "state")}
    settings.write_text(json.dumps({**config, field: value}))
    for module in (fetch_spec, publish_pr):
        with pytest.raises(RuntimeError, match=f"Invalid {field}"):
            module.read_publisher_config({"REFDESK_FACTORY_CONFIG": str(settings)})


def test_fetch_spec_accepts_only_open_factory_ready_tier_a_issues():
    spec = _tier_a_spec()
    assert fetch_spec.spec_from_issue(_issue(spec)) == spec
    refusals = [
        _issue(spec, state="CLOSED"),
        _issue(spec, labels=(issues.LABEL_DEMAND, issues.LABEL_TIER_A)),
        _issue(spec, labels=(issues.LABEL_TIER_A, issues.LABEL_TIER_B, issues.LABEL_FACTORY_READY)),
        {**_issue(spec), "body": S.render_issue(spec).replace("tier_a_safe", "tier_b_human")},
        {**_issue(spec), "body": "Please implement this."},
    ]
    for issue in refusals:
        with pytest.raises(fetch_spec.FetchError):
            fetch_spec.spec_from_issue(issue)


def _state_dir(tmp_path: Path) -> Path:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    return state


@pytest.mark.parametrize("module", [fetch_spec, publish_pr], ids=["fetch_spec", "publish_pr"])
def test_state_dir_must_be_owned_by_this_user_and_private(tmp_path, module):
    state = _state_dir(tmp_path)
    os.close(module.open_state_dir(str(state)))
    (tmp_path / "link").symlink_to(state)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o775)
    other = tmp_path / "other"
    other.mkdir()
    other.chmod(0o757)
    readable = tmp_path / "readable"
    readable.mkdir()
    readable.chmod(0o755)
    for path in (shared, other, readable):
        with pytest.raises(RuntimeError, match="mode 0700"):
            module.open_state_dir(str(path))
    for path in (tmp_path / "missing", tmp_path / "link"):
        with pytest.raises(OSError):
            module.open_state_dir(str(path))
    assert module.record_stem("acme/commerce-estate", "42") == "acme+commerce-estate+42"


def _record(spec: dict, **overrides) -> dict:
    data = S.dumps_spec(spec).encode("ascii")
    return {"version": 1, "issue": "42", "repo": "acme/commerce-estate", "base_branch": "main", "base_sha": "b" * 40,
            "config_path": "gateway.yaml", "spec_sha256": hashlib.sha256(data).hexdigest(), "spec": spec,
            **overrides}


def _approve(state: Path, record: dict) -> None:
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fetch_spec.write_approval(fd, record)
    finally:
        os.close(fd)


def _read(state: Path, repo: str = "acme/commerce-estate", issue: str = "42"):
    fd = publish_pr.open_state_dir(str(state))
    try:
        return publish_pr.read_record(fd, repo, issue)
    finally:
        os.close(fd)


def test_fetch_spec_writes_the_record_the_publisher_reads(tmp_path):
    state = _state_dir(tmp_path)
    spec = _tier_a_spec()
    _approve(state, _record(spec))
    record_file = state / "acme+commerce-estate+42.json"
    assert record_file.stat().st_mode & 0o222 == 0
    assert set(json.loads(record_file.read_text())) == publish_pr.RECORD_KEYS
    record, verified, data = _read(state)
    assert verified == spec and data == S.dumps_spec(spec).encode("ascii") and record["base_sha"] == "b" * 40
    _approve(state, _record(spec, base_sha="c" * 40))  # a later preflight replaces the approval atomically
    assert _read(state)[0]["base_sha"] == "c" * 40
    assert list(state.iterdir()) == [record_file]


def test_publish_pr_trusts_only_a_valid_record_for_the_named_issue(tmp_path):
    state = _state_dir(tmp_path)
    spec = _tier_a_spec()
    with pytest.raises(publish_pr.Refused, match="not_approved"):
        _read(state)
    _approve(state, _record(spec))
    with pytest.raises(publish_pr.Refused, match="not_approved"):
        _read(state, issue="43")
    record_file = state / "acme+commerce-estate+42.json"

    def tamper(content) -> None:
        record_file.chmod(0o644)
        record_file.write_text(content if isinstance(content, str) else json.dumps(content))

    tier_b = S.load_spec_file(PACK / "fixtures" / "tier-b.spec.json")
    cases = {
        "record_invalid": [
            "not json", {**_record(spec), "extra": 1}, {**_record(spec), "version": True},
            _record(spec, base_sha="HEAD"), _record(spec, config_path="../gateway.yaml"),
            _record(spec, base_branch="main..x"),
        ],
        "record_mismatch": [_record(spec, repo="acme/other"), _record(spec, issue="7")],
        "spec_hash_mismatch": [_record(spec, spec_sha256="0" * 64)],
        "invalid_spec": [{**_record(spec), "spec": {"bad": 1}}],
        "not_tier_a": [_record(tier_b)],
    }
    for reason, contents in cases.items():
        for content in contents:
            tamper(content)
            with pytest.raises(publish_pr.Refused, match=reason):
                _read(state)
    tamper(_record(spec))
    record_file.chmod(0o664)
    with pytest.raises(publish_pr.Refused, match="record_untrusted"):
        _read(state)
    record_file.unlink()
    record_file.symlink_to(state / "acme+commerce-estate+42.spec.json")
    with pytest.raises(RuntimeError, match="cannot be read"):
        _read(state)


def test_publish_pr_verifies_the_approved_spec_bytes():
    spec = _tier_a_spec()
    data = S.dumps_spec(spec).encode("ascii")
    digest = hashlib.sha256(data).hexdigest()
    assert publish_pr.verify_spec_bytes(data, digest) == spec
    with pytest.raises(publish_pr.Refused, match="spec_hash_mismatch"):
        publish_pr.verify_spec_bytes(data, "0" * 64)
    loose = json.dumps(spec).encode("ascii")
    with pytest.raises(publish_pr.Refused, match="spec_not_canonical"):
        publish_pr.verify_spec_bytes(loose, hashlib.sha256(loose).hexdigest())
    tier_b = (PACK / "fixtures" / "tier-b.spec.json").read_bytes()
    with pytest.raises(publish_pr.Refused, match="not_tier_a"):
        publish_pr.verify_spec_bytes(tier_b, hashlib.sha256(tier_b).hexdigest())


def test_publish_pr_rechecks_the_issue():
    spec = _tier_a_spec()
    digest = hashlib.sha256(S.dumps_spec(spec).encode("ascii")).hexdigest()
    publish_pr.verify_issue(_issue(spec), "42", digest)
    edited = {**spec, "owner": "@someone"}
    cases = {
        "issue_not_open": _issue(spec, state="CLOSED"),
        "issue_labels_changed": _issue(spec, labels=(issues.LABEL_TIER_A,)),
        "issue_spec_changed": _issue(edited),
        "issue_spec_invalid": {**_issue(spec), "body": "no spec"},
    }
    for reason, issue in cases.items():
        with pytest.raises(publish_pr.Refused, match=reason):
            publish_pr.verify_issue(issue, "42", digest)
    with pytest.raises(publish_pr.Refused, match="issue_not_open"):
        publish_pr.verify_issue(_issue(spec, number=7), "42", digest)


def test_publish_pr_writes_its_own_title_body_and_commit_message():
    spec = _tier_a_spec()
    body = publish_pr.pr_body(spec, issue="42", spec_sha256="a" * 64, base_sha="b" * 40, head_sha="c" * 40)
    assert body.startswith("Closes #42\n") and spec["cluster_key"] in body and "a" * 64 in body
    assert publish_pr.pr_title(spec) == S.issue_title(spec)
    assert publish_pr.branch_name("42") == "refdesk/fulfil-42"
    message = publish_pr.commit_message(spec, issue="42", spec_sha256="a" * 64)
    assert message == f"refdesk: fulfil #42\n\nRefdesk-Cluster: {spec['cluster_key']}\nRefdesk-Spec-SHA256: {'a' * 64}\n"


@pytest.mark.parametrize("value", ["0", "42; x"])
def test_publish_pr_rejects_bad_arguments(value):
    publish_pr.parse_args(["--candidate", ".", "--issue", "42"])
    with pytest.raises(SystemExit):
        publish_pr.parse_args(["--candidate", ".", "--issue", value])


@pytest.mark.parametrize("extra", [
    ["--spec", "-"], ["--spec-sha256", "a" * 64], ["--base-sha", "b" * 40], ["--base-branch", "main"],
    ["--config", "gateway.yaml"],
])
def test_publish_pr_takes_no_spec_digest_or_base_from_its_caller(extra):
    with pytest.raises(SystemExit):
        publish_pr.parse_args(["--candidate", ".", "--issue", "42", *extra])


def _git(root: Path, *args: str) -> None:
    S.git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args)


def test_publish_pr_clean_tree_compares_files_without_running_git_there(tmp_path):
    repo = tmp_path / "candidate"
    (repo / "contracts").mkdir(parents=True)
    S.git(tmp_path, "init", "-q", str(repo))
    (repo / "contracts" / "orders.odcs.yaml").write_text("columns: []\n")
    (repo / "run.sh").write_text("#!/bin/sh\n")
    (repo / "run.sh").chmod(0o755)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    head = S.resolve_commit(repo, "HEAD")
    publish_pr.require_clean_tree(repo, repo, head)

    (repo / "contracts" / "orders.odcs.yaml").write_text("columns: [x]\n")
    with pytest.raises(publish_pr.Refused, match="dirty_worktree"):
        publish_pr.require_clean_tree(repo, repo, head)
    _git(repo, "checkout", "-q", "--", ".")
    (repo / "notes.txt").write_text("untracked\n")
    with pytest.raises(publish_pr.Refused, match="dirty_worktree"):
        publish_pr.require_clean_tree(repo, repo, head)
    (repo / "notes.txt").unlink()
    (repo / "run.sh").chmod(0o644)
    with pytest.raises(publish_pr.Refused, match="dirty_worktree"):
        publish_pr.require_clean_tree(repo, repo, head)
    (repo / "run.sh").chmod(0o755)
    (repo / "link").symlink_to("run.sh")
    with pytest.raises(publish_pr.Refused, match="special_file_in_checkout"):
        publish_pr.require_clean_tree(repo, repo, head)


# --- End to end: trusted preflight -> build rounds -> publisher, against a local "GitHub" remote --------------------

ORDERS_CONTRACT = "contracts/commerce/orders_daily.odcs.yaml"
DISCOUNT_COLUMN = ('      - {name: discount_code, logicalType: string, physicalType: STRING, '
                   'description: "Promotion code applied to the order.",\n'
                   '         customProperties: [{property: personalData, value: none, vendor: acme}]}\n')
SECRET_PATH = "policies/round-one-scratch.yaml"
SECRET_TEXT = "note: written in round one and removed in round two\n"


class Factory:
    """A bare remote standing in for GitHub, an Archon checkout, a fake `gh`, and the state directory."""

    def __init__(self, tmp_path: Path, monkeypatch):
        self.tmp = tmp_path
        self.remote = tmp_path / "github.git"
        seed = tmp_path / "seed"
        shutil.copytree(EXAMPLES / "acme-commerce", seed)
        S.git(tmp_path, "init", "-q", "-b", "main", str(seed))
        _git(seed, "add", "-A")
        _git(seed, "commit", "-q", "-m", "estate")
        S.git(tmp_path, "clone", "-q", "--bare", str(seed), str(self.remote))
        self.base = S.resolve_commit(self.remote, "refs/heads/main")
        self.candidate = tmp_path / "archon" / "worktree"
        S.git(tmp_path, "clone", "-q", str(self.remote), str(self.candidate))

        self.state = _state_dir(tmp_path)
        self.settings = tmp_path / "publisher.json"
        self.settings.write_text(json.dumps({
            "repo": "acme/commerce-estate", "base_branch": "main", "config_path": "gateway.yaml",
            "state_dir": str(self.state),
        }))
        monkeypatch.delenv("SUDO_UID", raising=False)
        monkeypatch.setenv("REFDESK_FACTORY_CONFIG", str(self.settings))
        self.spec = _tier_a_spec()
        self.gh_dir = tmp_path / "gh"
        (self.gh_dir / "bin").mkdir(parents=True)
        (self.gh_dir / "issue.json").write_text(json.dumps(_issue(self.spec)))
        gh = self.gh_dir / "bin" / "gh"
        gh.write_text(
            "#!/bin/sh\n"
            'echo "$*" >> "$FAKE_GH_DIR/calls.log"\n'
            'case "$1 $2" in\n'
            '  "issue view") cat "$FAKE_GH_DIR/issue.json" ;;\n'
            '  "pr create") cat > "$FAKE_GH_DIR/pr-body.md"; echo https://github.com/acme/commerce-estate/pull/43 ;;\n'
            "  *) exit 3 ;;\n"
            "esac\n")
        gh.chmod(0o755)
        monkeypatch.setenv("PATH", f"{self.gh_dir / 'bin'}:{os.environ['PATH']}")
        monkeypatch.setenv("FAKE_GH_DIR", str(self.gh_dir))
        def github_url(repo: str) -> str:
            assert repo == "acme/commerce-estate", f"unexpected GitHub repository: {repo}"
            return str(self.remote)

        for module in (fetch_spec, publish_pr):
            monkeypatch.setattr(module, "remote_url", github_url)
        self.pre_checks: list[str] = []

        def live_pre_check(config: Path, spec_file: Path) -> list[str]:  # stands in for the live BigQuery probe
            self.pre_checks.append(config.read_text())
            assert spec_file.read_bytes() == S.dumps_spec(self.spec).encode("ascii")
            return []

        monkeypatch.setattr(fetch_spec, "spec_check_pre", live_pre_check)

    def preflight(self, capsys) -> tuple[int, dict | str]:
        code = fetch_spec.main(["--candidate", str(self.candidate), "--issue", "42"])
        out, err = capsys.readouterr()
        return code, (json.loads(out) if code == 0 else err)

    def build_rounds(self) -> list[str]:
        """Two build rounds: the first adds a file the spec does not allow, the second removes it."""
        contract = self.candidate / ORDERS_CONTRACT
        contract.write_text(contract.read_text() + DISCOUNT_COLUMN)
        (self.candidate / SECRET_PATH).write_text(SECRET_TEXT)
        _git(self.candidate, "add", "-A")
        _git(self.candidate, "commit", "-q", "-m", "round 1")
        (self.candidate / SECRET_PATH).unlink()
        target = self.spec["target"]
        add_entry(self.candidate / "shipped.yaml", entry_id=self.spec["cluster_key"],
                  change_type=self.spec["change_type"], tables=[target["table"]], column=target["column"],
                  feedback_ids=self.spec["feedback_ids"])
        _git(self.candidate, "add", "-A")
        _git(self.candidate, "commit", "-q", "-m", "round 2")
        return [S.resolve_commit(self.candidate, "HEAD~1"), S.resolve_commit(self.candidate, "HEAD")]

    def publish(self, capsys) -> tuple[int, dict]:
        code = publish_pr.main(["--candidate", str(self.candidate), "--issue", "42"])
        return code, json.loads(capsys.readouterr().out)

    def remote_has(self, rev: str) -> bool:
        return S.git(self.remote, "cat-file", "-e", rev, check=False).returncode == 0

    def branch(self) -> str | None:
        proc = S.git(self.remote, "rev-parse", "--verify", "--quiet", "refs/heads/refdesk/fulfil-42", check=False)
        return proc.stdout.decode("ascii").strip() or None


def test_factory_preflight_records_the_approval_from_trusted_sources(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    code, output = factory.preflight(capsys)
    assert code == 0, output
    digest = hashlib.sha256(S.dumps_spec(factory.spec).encode("ascii")).hexdigest()
    assert output == {
        "issue": "42", "repo": "acme/commerce-estate", "cluster_key": factory.spec["cluster_key"],
        "config": "gateway.yaml", "spec_json": S.dumps_spec(factory.spec),
        "spec_sha256": digest, "base_sha": factory.base,
    }
    assert factory.pre_checks == [(EXAMPLES / "acme-commerce" / "gateway.yaml").read_text()]  # the base's config
    record = json.loads((factory.state / "acme+commerce-estate+42.json").read_text())
    assert record == {"version": 1, "issue": "42", "repo": "acme/commerce-estate", "base_branch": "main",
                      "base_sha": factory.base, "config_path": "gateway.yaml", "spec_sha256": digest,
                      "spec": factory.spec}
    assert (factory.gh_dir / "calls.log").read_text().startswith("issue view 42 --repo acme/commerce-estate ")
    payload = tmp_path / "preflight.json"
    payload.write_text(json.dumps(output))
    artifacts = tmp_path / "archon artifacts"
    script = 'sudo() { cat "$PREFLIGHT_OUTPUT"; }\n' + _workflow()["nodes"][0]["bash"]
    stage = subprocess.run(["bash", "-c", script], cwd=factory.candidate, capture_output=True, text=True,
                           env={**os.environ, "ARTIFACTS_DIR": str(artifacts), "INPUTS_ISSUE": "42",
                                "PREFLIGHT_OUTPUT": str(payload)}, check=True, timeout=30)
    workflow_output = json.loads(stage.stdout)
    jsonschema.validate(workflow_output, _workflow()["nodes"][0]["output_format"])
    spec_copy = artifacts / "refdesk" / "spec.json"
    assert workflow_output["spec_path"] == str(spec_copy)
    assert spec_copy.read_bytes() == S.dumps_spec(factory.spec).encode("ascii")


def test_factory_preflight_refusals_leave_no_approval(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    assert factory.preflight(capsys)[0] == 0
    record = factory.state / "acme+commerce-estate+42.json"

    monkeypatch.setattr(fetch_spec, "spec_check_pre", lambda config, spec_file: ["live_probe_required"])
    code, err = factory.preflight(capsys)
    assert code == 2 and "live_probe_required" in err and not record.exists()

    issue = _issue(factory.spec, labels=(issues.LABEL_DEMAND, issues.LABEL_TIER_A))
    (factory.gh_dir / "issue.json").write_text(json.dumps(issue))
    code, err = factory.preflight(capsys)
    assert code == 2 and issues.LABEL_FACTORY_READY in err and not record.exists()

    (factory.gh_dir / "issue.json").write_text(json.dumps(_issue(factory.spec)))
    factory.build_rounds()  # the checkout is no longer the tip of the base branch
    code, err = factory.preflight(capsys)
    assert code == 2 and "not at the current tip of main" in err and not record.exists()


@pytest.mark.parametrize(("module", "flag", "value"), [
    (fetch_spec, "--base-branch", "alternate"),
    (fetch_spec, "--config", "other.yaml"),
    (publish_pr, "--repo", "acme/alternate"),
])
def test_factory_entrypoints_reject_caller_policy_flags(module, flag, value):
    argv = ["--candidate", ".", "--issue", "42"]
    with pytest.raises(SystemExit) as exc:
        module.parse_args([*argv, flag, value])
    assert exc.value.code == 2


@pytest.mark.parametrize("defect", ["group-writable", "world-writable", "wrong-owner"])
@pytest.mark.parametrize("entrypoint", ["preflight", "publish"])
def test_factory_rejects_untrusted_publisher_settings(tmp_path, monkeypatch, capsys, defect, entrypoint):
    factory = Factory(tmp_path, monkeypatch)
    if defect == "wrong-owner":
        uid = factory.settings.stat().st_uid
        monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    else:
        factory.settings.chmod(0o664 if defect == "group-writable" else 0o646)
    code, result = getattr(factory, entrypoint)(capsys)
    detail = result if entrypoint == "preflight" else result.get("detail", "")
    assert code == 1 and "publisher config must be a regular file owned by the publisher" in detail
    assert not (factory.gh_dir / "calls.log").exists()


def test_factory_checks_gateway_repo_against_pinned_repo(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    gateway = factory.candidate / "gateway.yaml"
    gateway.write_text(gateway.read_text().replace("acme/commerce-estate", "acme/alternate"))
    _git(factory.candidate, "add", "gateway.yaml")
    _git(factory.candidate, "commit", "-q", "-m", "estate config names a different issue repo")
    S.git(factory.candidate, "push", "-q", str(factory.remote), "HEAD:main")
    code, err = factory.preflight(capsys)
    assert code == 2 and "demand.issue_repo does not match" in err
    assert not factory.pre_checks
    assert not (factory.gh_dir / "calls.log").exists()


@pytest.mark.parametrize("policy", [{"base_branch": "alternate"}, {"config_path": "other.yaml"}])
def test_factory_publisher_rejects_an_approval_from_a_different_policy(tmp_path, monkeypatch, capsys, policy):
    factory = Factory(tmp_path, monkeypatch)
    _approve(factory.state, _record(factory.spec, base_sha=factory.base, **policy))
    factory.build_rounds()
    assert factory.publish(capsys) == (2, {"status": "refused", "reasons": ["record_policy_mismatch"]})
    assert not (factory.gh_dir / "calls.log").exists()
    assert factory.branch() is None


def test_factory_refusal_invalidates_approval_even_with_a_rogue_state_dir(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    assert factory.preflight(capsys)[0] == 0
    record = factory.state / "acme+commerce-estate+42.json"
    rogue_state = tmp_path / "rogue"
    rogue_state.mkdir(mode=0o700)
    _approve(rogue_state, _record(factory.spec, base_sha=factory.base))
    rogue_settings = tmp_path / "rogue.json"
    rogue_settings.write_text(json.dumps({**json.loads(factory.settings.read_text()), "state_dir": str(rogue_state)}))
    for module in (fetch_spec, publish_pr):
        monkeypatch.setattr(module, "PUBLISHER_CONFIG", str(factory.settings))
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    monkeypatch.setenv("REFDESK_FACTORY_CONFIG", str(rogue_settings))
    monkeypatch.setenv("REFDESK_FACTORY_STATE_DIR", str(rogue_state))
    monkeypatch.setattr(fetch_spec, "spec_check_pre", lambda config, spec_file: ["live_probe_required"])
    code, err = factory.preflight(capsys)
    assert code == 2 and "live_probe_required" in err
    factory.build_rounds()
    with_rogue = factory.publish(capsys)
    monkeypatch.setenv("REFDESK_FACTORY_STATE_DIR", str(factory.state))
    with_original = factory.publish(capsys)
    refused = (2, {"status": "refused", "reasons": ["not_approved"]})
    assert with_rogue == with_original == refused
    assert not record.exists() and factory.branch() is None
    assert (rogue_state / record.name).exists()


def test_factory_overlapping_preflights_leave_no_approval_after_refusal(tmp_path, monkeypatch):
    factory = Factory(tmp_path, monkeypatch)
    passing_at_probe = Event()
    refusing_at_probe = Event()
    refusing_started = Event()
    release_passing = Event()
    flock = fcntl.flock

    def observe_lock(fd, operation):
        if operation == fcntl.LOCK_EX and passing_at_probe.is_set():
            # The first preflight is paused in the probe. Verify contention on the real lock.
            with pytest.raises(BlockingIOError):
                flock(fd, operation | fcntl.LOCK_NB)
            refusing_started.set()
        flock(fd, operation)

    def live_check(config, spec_file):
        if not passing_at_probe.is_set():
            passing_at_probe.set()
            assert release_passing.wait(30)
            return []
        refusing_at_probe.set()
        refusing_started.set()
        return ["live_probe_required"]

    monkeypatch.setattr(fcntl, "flock", observe_lock)
    monkeypatch.setattr(fetch_spec, "spec_check_pre", live_check)
    args = fetch_spec.parse_args(["--candidate", str(factory.candidate), "--issue", "42"])
    with ThreadPoolExecutor(max_workers=2) as pool:
        passing = pool.submit(fetch_spec.approve, args, os.environ)
        try:
            assert passing_at_probe.wait(10)
            refusing = pool.submit(fetch_spec.approve, args, os.environ)
            assert refusing_started.wait(10)
            if refusing_at_probe.is_set():
                # If the second check reached its probe, let it complete refusal before resuming the first.
                with pytest.raises(fetch_spec.FetchError, match="live_probe_required"):
                    refusing.result(timeout=10)
        finally:
            release_passing.set()
        assert passing.result(timeout=10)["issue"] == "42"
        with pytest.raises(fetch_spec.FetchError, match="live_probe_required"):
            refusing.result(timeout=10)
    assert not (factory.state / "acme+commerce-estate+42.json").exists()


def test_factory_publishes_one_commit_on_the_approved_base(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    assert factory.preflight(capsys)[0] == 0
    rounds = factory.build_rounds()
    secret_blob = S.git(factory.candidate, "rev-parse", f"{rounds[0]}:{SECRET_PATH}").stdout.decode().strip()
    candidate_tree = S.git(factory.candidate, "rev-parse", "HEAD^{tree}").stdout.decode().strip()

    code, result = factory.publish(capsys)
    assert code == 0, result
    pushed = factory.branch()
    assert result == {"status": "opened", "pr": "https://github.com/acme/commerce-estate/pull/43",
                      "branch": "refdesk/fulfil-42", "head_sha": pushed}
    assert pushed not in rounds
    parents = S.git(factory.remote, "rev-list", "--parents", "-n", "1", pushed).stdout.decode().split()
    assert parents == [pushed, factory.base]  # the approved base is its only parent
    assert S.git(factory.remote, "rev-list", "--count", f"{factory.base}..{pushed}").stdout.strip() == b"1"
    assert S.git(factory.remote, "rev-parse", f"{pushed}^{{tree}}").stdout.decode().strip() == candidate_tree
    meta = S.git(factory.remote, "show", "-s", "--format=%an <%ae>|%cn <%ce>|%at|%B", pushed).stdout.decode()
    base_time = S.git(factory.remote, "show", "-s", "--format=%ct", factory.base).stdout.decode().strip()
    digest = hashlib.sha256(S.dumps_spec(factory.spec).encode("ascii")).hexdigest()
    identity = "Refdesk factory <refdesk-factory@example.invalid>"
    assert meta.strip() == f"{identity}|{identity}|{base_time}|" + publish_pr.commit_message(
        factory.spec, issue="42", spec_sha256=digest).strip()
    # No build-round commit and no object only they reached ever leaves the host.
    for rev in (*rounds, secret_blob):
        assert not factory.remote_has(rev), rev
    assert S.git(factory.remote, "for-each-ref", "--format=%(refname)").stdout.decode().split() == [
        "refs/heads/main", "refs/heads/refdesk/fulfil-42"]
    body = (factory.gh_dir / "pr-body.md").read_text()
    assert body.startswith("Closes #42\n") and f"passed for `{pushed}` against `{factory.base}`" in body


def test_factory_refuses_a_change_that_fails_the_post_check_on_the_single_commit(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    assert factory.preflight(capsys)[0] == 0
    factory.build_rounds()
    (factory.candidate / "policies" / "late.yaml").write_text("x: 1\n")
    _git(factory.candidate, "add", "-A")
    _git(factory.candidate, "commit", "-q", "-m", "round 3")
    code, result = factory.publish(capsys)
    assert (code, result["status"]) == (2, "refused") and "path_not_allowed" in result["reasons"]
    assert factory.branch() is None


def test_factory_publisher_needs_an_approval_and_an_unchanged_issue(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    factory.build_rounds()
    assert factory.publish(capsys) == (2, {"status": "refused", "reasons": ["not_approved"]})
    _approve(factory.state, _record(factory.spec, base_sha=factory.base))
    (factory.gh_dir / "issue.json").write_text(json.dumps(_issue({**factory.spec, "owner": "@someone"})))
    assert factory.publish(capsys) == (2, {"status": "refused", "reasons": ["issue_spec_changed"]})
    assert factory.branch() is None


def test_factory_never_moves_an_existing_branch(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    assert factory.preflight(capsys)[0] == 0
    factory.build_rounds()
    # An open factory branch at the base: a plain push would fast-forward it to the new commit.
    S.git(factory.remote, "update-ref", "refs/heads/refdesk/fulfil-42", factory.base)
    assert factory.publish(capsys) == (2, {"status": "refused", "reasons": ["branch_exists"]})
    assert factory.branch() == factory.base

    # The branch appears between the check and the push: the create-only lease still refuses to move it.
    real = publish_pr.remote_branch
    calls = []

    def racing(work, remote, branch):
        calls.append(branch)
        return None if len(calls) == 1 else real(work, remote, branch)

    monkeypatch.setattr(publish_pr, "remote_branch", racing)
    assert factory.publish(capsys) == (2, {"status": "refused", "reasons": ["branch_exists"]})
    assert len(calls) == 2 and factory.branch() == factory.base
    assert "pr create" not in (factory.gh_dir / "calls.log").read_text()


def test_factory_retry_reuses_the_identical_branch(tmp_path, monkeypatch, capsys):
    factory = Factory(tmp_path, monkeypatch)
    assert factory.preflight(capsys)[0] == 0
    factory.build_rounds()
    code, first = factory.publish(capsys)
    assert code == 0, first
    pushes = []
    real_git = publish_pr.spec_mod.git

    def watching(root, *args, **kwargs):
        if "push" in args:
            pushes.append(args)
        return real_git(root, *args, **kwargs)

    monkeypatch.setattr(publish_pr.spec_mod, "git", watching)
    code, second = factory.publish(capsys)  # e.g. after `gh pr create` failed the first time
    assert code == 0 and second == first and pushes == []
    assert factory.branch() == first["head_sha"]


def test_publish_pr_squash_is_independent_of_the_callers_git_environment(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    S.git(tmp_path, "init", "-q", str(repo))
    (repo / "a.txt").write_text("a\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base = S.resolve_commit(repo, "HEAD")
    (repo / "b.txt").write_text("b\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "work")
    head = S.resolve_commit(repo, "HEAD")
    first = publish_pr.squash_commit(repo, head, base, "refdesk: fulfil #42\n")
    for key, value in {"GIT_AUTHOR_NAME": "Mallory", "GIT_COMMITTER_EMAIL": "m@example.com",
                       "GIT_AUTHOR_DATE": "@1 +0000", "GIT_CONFIG_PARAMETERS": "'commit.gpgsign'='true'"}.items():
        monkeypatch.setenv(key, value)
    assert publish_pr.squash_commit(repo, head, base, "refdesk: fulfil #42\n") == first


# ---------------------------------------------------------------------------
# Triage Dashboard
# ---------------------------------------------------------------------------


def test_triage_dashboard_binds_only_the_read_only_local_server():
    capabilities = json.loads((DASHBOARD / "capabilities.json").read_text(encoding="utf-8"))
    assert set(capabilities) == {"mcp"}
    (server,) = capabilities["mcp"]["servers"]
    assert server["server"] == "host:refdesk-triage"
    assert set(server["tools"]) == READ_ONLY_TOOLS and len(server["tools"]) == 5

    async def listed():
        async with Client(create_triage_mcp_server(load_gateway_config(ACME), bq_client=object())) as client:
            return {tool.name: tool.annotations.read_only_hint for tool in (await client.list_tools()).tools}

    tools = asyncio.run(listed())
    assert set(tools) == READ_ONLY_TOOLS | {"synthesize_ticket", "draft_question"} and all(tools.values())


def test_triage_dashboard_never_enables_writes_and_promotes_by_key_only():
    texts = {p.name: p.read_text(encoding="utf-8") for p in DASHBOARD.iterdir() if p.is_file()}
    assert set(texts) == {"README.md", "prompt.md", "spec.md", "capabilities.json"}
    for name, text in texts.items():
        assert "--enable-issue-writes" not in text, name
        assert "create_spec_issue" not in text, name
        assert "preview_spec_issue" not in text, name
    for name in ("README.md", "prompt.md", "spec.md"):
        text = texts[name]
        assert "refdesk spec --config gateway.yaml --cluster-key" in text and "--create-issue" in text, name
    for name in ("prompt.md", "spec.md"):
        assert "^dc_[0-9a-f]{16}$" in texts[name] and "textContent" in texts[name], name
        assert "include_sql: false" in texts[name], name
    assert "server_not_connected" in texts["README.md"] and "server_not_connected" in texts["spec.md"]
    assert "never `innerHTML`" in texts["spec.md"]


def test_triage_dashboard_keeps_users_and_shared_connectors_apart():
    spec = (DASHBOARD / "spec.md").read_text(encoding="utf-8")
    assert '"Identified users" (`distinct_actors_28d`)' in spec
    assert '"Shared connectors" (`shared_clients_28d`)' in spec
    assert not re.search(r"distinct_actors_28d\s*\+\s*shared_clients_28d", spec)
    assert not re.search(r"\bpeople \(", spec)


# ---------------------------------------------------------------------------
# Notify-Shipped
# ---------------------------------------------------------------------------


def _commented_dm_job(text: str) -> dict:
    lines = text.split("  # dm-requesters:\n", 1)[1].splitlines()
    return yaml.safe_load("\n".join(["dm-requesters:", *(line.removeprefix("  # ") for line in lines)]))


def test_notify_shipped_workflow_is_least_privilege_and_pinned():
    text = NOTIFY.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    assert _on(doc) == {"push": {"branches": ["main"], "paths": ["shipped.yaml"]}}
    assert doc["permissions"] == {}
    job = doc["jobs"]["announce"]
    assert job["permissions"] == {"contents": "read"}
    assert job["environment"] == "refdesk-notifications"
    assert job["env"]["BASE"] == "${{ github.event.before }}" and job["env"]["HEAD"] == "${{ github.sha }}"
    checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0
    assert "fetch-depth: 2" not in text

    dm = _commented_dm_job(text)["dm-requesters"]
    assert dm["permissions"] == {"contents": "read", "id-token": "write"}
    assert dm["environment"] == "refdesk-notifications"
    for steps in (job["steps"], dm["steps"]):
        uses = [step["uses"] for step in steps if "uses" in step]
        assert uses and all(PINNED.match(u) for u in uses), uses
        runs = "\n".join(step.get("run", "") for step in steps)
        assert "${{" not in runs
        assert f'pip" install --disable-pip-version-check "refdesk=={__version__}"' in runs and "notify-shipped" in runs
        assert "git+" not in runs
    assert "--slack-webhook-env SLACK_WEBHOOK_URL" in text and "--dm-requesters" in text
    assert "v_feedback_requesters" in text


def test_notify_shipped_runs_never_replace_each_other():
    # A shared concurrency group keeps one pending run: a third push would replace the second, whose before..head
    # range (and its entries) would then never be announced.
    doc = yaml.safe_load(NOTIFY.read_text(encoding="utf-8"))
    assert "concurrency" not in doc
    assert all("concurrency" not in job for job in doc["jobs"].values())
    assert "concurrency" not in _commented_dm_job(NOTIFY.read_text(encoding="utf-8"))["dm-requesters"]


def test_notify_question_resolved_workflow_is_least_privilege_pinned_and_never_replaced():
    text = NOTIFY_RESOLVED.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    assert _on(doc) == {"push": {"branches": ["main"], "paths": ["questions.yaml"]}}
    assert doc["permissions"] == {} and "concurrency" not in doc
    (job,) = doc["jobs"].values()
    assert job["permissions"] == {"contents": "read", "id-token": "write"} and "concurrency" not in job
    assert job["environment"] == "refdesk-notifications"
    assert job["env"]["BASE"] == "${{ github.event.before }}" and job["env"]["HEAD"] == "${{ github.sha }}"
    checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
    uses = [step["uses"] for step in job["steps"] if "uses" in step]
    assert uses and all(PINNED.match(u) for u in uses), uses
    runs = "\n".join(step.get("run", "") for step in job["steps"])
    assert "${{" not in runs and "git+" not in runs
    assert f'pip" install --disable-pip-version-check "refdesk=={__version__}"' in runs
    assert "notify-question-resolved --config" in runs and "--slack-token-env SLACK_BOT_TOKEN" in runs
    assert "--allow-initial" not in runs and 'if [[ "$BASE" =~ ^0+$ ]]' in runs
    # Nothing records what was sent: the first step, before any checkout or credential, refuses a re-run attempt
    # unless the repository variable opts in.
    assert job["env"]["RUN_ATTEMPT"] == "${{ github.run_attempt }}"
    assert job["env"]["ALLOW_RERUN"] == "${{ vars.REFDESK_NOTIFY_ALLOW_RERUN }}"
    guard = job["steps"][0]["run"]
    assert 'if [[ "$RUN_ATTEMPT" != "1" && "$ALLOW_RERUN" != "true" ]]; then' in guard and "exit 1" in guard
    readme = (NOTIFY_RESOLVED.parent / "README.md").read_text(encoding="utf-8")
    assert "v_question_respondents" in readme and "requester_identity: email" in readme
    assert "first ships in Refdesk 0.5.0" in readme and "REFDESK_NOTIFY_ALLOW_RERUN" in readme
    assert "sends nothing again" not in readme


# ---------------------------------------------------------------------------
# Clean-room guard
# ---------------------------------------------------------------------------


def test_ci_workflow_is_read_only_and_pinned():
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    assert ci["permissions"] == {"contents": "read"}
    assert all("permissions" not in job for job in ci["jobs"].values())  # no job widens the token
    steps = [step for job in ci["jobs"].values() for step in job["steps"]]
    uses = [step["uses"] for step in steps if "uses" in step]
    assert uses and all(PINNED.match(u) for u in uses), uses
    checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
    assert len(checkouts) == len(ci["jobs"]) and all(step["with"]["persist-credentials"] is False for step in checkouts)
    runs = [step.get("run", "") for step in steps]
    assert "terraform init -backend=false -lockfile=readonly" in runs
    builds = [run for run in runs if run.startswith("docker build")]
    assert builds == ["docker build -t refdesk:ci-standalone .",
                      "docker build --build-arg ESTATE_DIR=examples/acme-commerce -t refdesk:ci-acme ."]


RELEASE = ROOT / ".github" / "workflows" / "release.yml"


def _release() -> dict:
    return yaml.safe_load(RELEASE.read_text(encoding="utf-8"))


def test_release_workflow_uses_isolated_oidc_pypi_publishing():
    doc = _release()
    assert _on(doc) == {"release": {"types": ["published"]}}
    assert doc["permissions"] == {}
    assert set(doc["jobs"]) == {"build", "pypi-publish"}
    build, publish = doc["jobs"]["build"], doc["jobs"]["pypi-publish"]

    assert build["permissions"] == {"contents": "read"}
    assert "environment" not in build and "needs" not in build
    (checkout,) = [step for step in build["steps"] if step.get("uses", "").startswith("actions/checkout@")]
    assert checkout["with"]["persist-credentials"] is False
    (setup_uv,) = [step for step in build["steps"] if step.get("uses", "").startswith("astral-sh/setup-uv@")]
    assert setup_uv["with"]["enable-cache"] is False  # no cache another workflow could have written
    runs = [step.get("run", "") for step in build["steps"]]
    assert "uv build --out-dir dist" in runs and "uvx twine check --strict dist/*" in runs
    (upload,) = [step for step in build["steps"] if step.get("uses", "").startswith("actions/upload-artifact@")]
    assert upload["with"] == {"name": "python-package-distributions", "path": "dist/"}

    # Only the publish job can mint the OIDC token, it runs no repository code, and it publishes nothing but the
    # files the build job checked.
    assert publish["needs"] == "build"
    assert publish["permissions"] == {"id-token": "write"}
    assert publish["environment"] == {"name": "pypi", "url": "https://pypi.org/p/refdesk"}
    assert all("run" not in step for step in publish["steps"])
    download, pypi = publish["steps"]
    assert re.fullmatch(r"actions/download-artifact@[0-9a-f]{40}", download["uses"])
    assert download["with"] == {"name": "python-package-distributions", "path": "dist/"}
    assert re.fullmatch(r"pypa/gh-action-pypi-publish@[0-9a-f]{40}", pypi["uses"]) and "with" not in pypi

    uses = [step["uses"] for step in _steps(doc) if "uses" in step]
    assert len(uses) == 5 and all(PINNED.match(u) for u in uses), uses
    assert all("${{" not in step.get("run", "") for step in _steps(doc))  # GitHub context reaches shell only via env
    text = RELEASE.read_text(encoding="utf-8")
    assert "secrets." not in text and "password" not in text and "pull_request" not in text


def _run_release_check(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    (step,) = [step for step in _release()["jobs"]["build"]["steps"]
               if step.get("name") == "Check the release tag matches the package version"]
    assert step["env"] == {"RELEASE_TAG": "${{ github.ref_name }}",
                           "PRERELEASE": "${{ github.event.release.prerelease }}"}
    # The runner's python3 is 3.12; put this interpreter (3.11+, with tomllib) first on PATH here.
    path = f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}"
    return subprocess.run([shutil.which("bash") or "bash", "--noprofile", "--norc", "-c", step["run"]],
                          cwd=ROOT, env={"PATH": path, **env}, capture_output=True, text=True, check=False,
                          timeout=60)


def test_release_workflow_publishes_only_a_final_release_whose_tag_matches_the_version():
    from refdesk import __version__

    ok = _run_release_check({"RELEASE_TAG": f"v{__version__}", "PRERELEASE": "false"})
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert ok.stdout.strip() == f"Release v{__version__} matches refdesk {__version__}."
    for tag, prerelease, reason in (
        ("v9.9.9", "false", "tag 'v9.9.9' != "),
        (__version__, "false", f"tag '{__version__}' != "),
        (f"v{__version__}-rc1", "false", "!= "),
        (f"v{__version__}", "true", "marked as a prerelease"),
        (f"v{__version__}; echo pwned", "false", "!= "),
    ):
        refused = _run_release_check({"RELEASE_TAG": tag, "PRERELEASE": prerelease})
        assert refused.returncode != 0, (tag, prerelease)
        assert "Refusing to publish: " in refused.stderr and reason in refused.stderr, refused.stderr
        assert "pwned" not in refused.stdout


def _guard_script() -> str:
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = [step for job in ci["jobs"].values() for step in job.get("steps", [])]
    (guard,) = [step for step in steps if step.get("name") == "Clean-room guard"]
    return guard["run"]


def _run_guard(cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([shutil.which("bash") or "bash", "--noprofile", "--norc", "-c", _guard_script()],
                          cwd=cwd, capture_output=True, text=True, check=False, timeout=120)


def test_clean_room_guard_passes_on_the_repository():
    result = _run_guard(ROOT)
    assert result.returncode == 0, result.stdout + result.stderr


# The guard scans this file too, so the names it must catch are assembled from parts here.
ORG = "data" "tovalue"
TRIAL = "ti" "ps"
MAINTAINER_LINK = f'<a href="https://github.com/{ORG}/refdesk">GitHub</a>'


@pytest.mark.parametrize(("path", "line", "flagged"), [
    # The three public URLs are allowed in any scanned file, but only as complete URLs.
    ("site/src/pages/index.astro", MAINTAINER_LINK, False),
    ("site/src/pages/other.astro", MAINTAINER_LINK, False),
    ("site/src/pages/index.astro", f'<a href="https://{ORG}.com">Data to Value</a>', False),
    ("site/src/content/docs/docs/x.mdx", f"[Data to Value](https://{ORG}.com)", False),
    ("site/src/pages/index.astro", f"see https://github.com/{ORG}/refdesk", False),
    ("examples/notify-shipped/README.md", f"install `git+https://github.com/{ORG}/refdesk@v0.1.0`", False),
    ("AGENTS.md", f"uvx --from git+https://github.com/{ORG}/stringline@v0.1.0 stringline check", False),
    ("site/src/pages/index.astro", MAINTAINER_LINK + f" for {TRIAL.title()}", True),
    ("site/src/pages/index.astro", f'<a href="https://github.com/{ORG}/refdesk-private">x</a>', True),
    ("site/src/pages/index.astro", f'<a href="https://{ORG}.com.example">x</a>', True),
    ("README.md", f"https://github.com/{ORG}/stringline.git", True),
    ("README.md", f"https://github.com/{ORG}", True),
    ("site/src/pages/index.astro", f"https://github.com/{ORG}/refdesk/tree/main/examples/{ORG}-{TRIAL}", True),
    ("src/refdesk/x.py", f"PROJECT = '{ORG}-analytics'", True),
    ("examples/acme-commerce/x.yaml", f"owner: {TRIAL}", True),
    ("terraform/x.tf", f"# multi-{TRIAL}? no: {TRIAL}y is a different word", True),
    ("schemas/x.json", f'{{"title": "{TRIAL}y"}}', False),
    ("examples/triage-dashboard/spec.md", f"clear header tool{TRIAL} on every column", False),
    # `_` separates words too, so identifiers that carry the name are caught.
    ("tests/test_core.py", f"DATASET = '{TRIAL}_observatory'", True),
    ("src/refdesk/x.py", f"{TRIAL.upper()}_CONFIG = None", True),
    # No directory is exempt, whatever its name or depth.
    (f"examples/{ORG}-{TRIAL}/gateway.yaml", "org: acme", True),
    (f"tests/fixtures/{ORG}-{TRIAL}/gateway.yaml", "org: acme", True),
    ("examples/acme-commerce/gateway.yaml", f"org: {TRIAL}", True),
    ("scripts/x.py", f"ESTATE = '{ORG}-{TRIAL}'", True),
    ("cloudbuild.yaml", f"  _ESTATE_DIR: examples/{ORG}-{TRIAL}", True),
    ("AGENTS.md", f"The trial estate is `{ORG}-{TRIAL}`.", True),
    ("evals/warehouse/x.py", f"PROJECT = '{ORG}-analytics'", True),
    ("evals/estate/contracts/x.odcs.yaml", f"owner: {TRIAL}", True),
    ("evals/estate/seed/x.sql", f"SELECT '{TRIAL}y' AS word", False),
    ("tests/test_evals_x.py", f"ESTATE = '{ORG}-{TRIAL}'", True),
    ("tests/test_other.py", f"ESTATE = '{ORG}-{TRIAL}'", True),
])
def test_clean_room_guard_flags_client_names(tmp_path, path, line, flagged):
    S.git(tmp_path, "init", "-q")  # the guard lists files with git: tracked and untracked, not ignored
    for directory in ("src", "terraform", "schemas", "site/src", "examples", "evals", "tests"):
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
    target = tmp_path / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(line + "\n", encoding="utf-8")
    result = _run_guard(tmp_path)
    assert result.returncode == (1 if flagged else 0), result.stdout + result.stderr


def test_clean_room_guard_fails_closed_outside_a_repository(tmp_path):
    (tmp_path / "src").mkdir()
    result = _run_guard(tmp_path)
    assert result.returncode == 2 and "git grep failed" in result.stdout


def test_preflight_lock_pool_is_bounded_and_implement_quotes_paths(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    dir_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i in range(1, 130):
            with fetch_spec.lock_approval(dir_fd, f"acme_estate-{i}"):
                pass
    finally:
        os.close(dir_fd)
    lock_files = list(state.iterdir())
    assert 1 <= len(lock_files) <= fetch_spec._LOCK_BUCKETS
    assert all(p.name.startswith(".preflight-") and p.name.endswith(".lock") for p in lock_files)

    implement_md = (PACK / "commands" / "implement.md").read_text(encoding="utf-8")
    assert '"$fetch-spec.output.spec_path"' in implement_md
    assert '"$fetch-spec.output.config"' in implement_md
