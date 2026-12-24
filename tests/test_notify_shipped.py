"""notify-shipped: new entries between two commits, Slack delivery, and cluster-verified requester DMs."""
from __future__ import annotations

import json
import os
import shutil
import threading
import urllib.parse

import pytest

from refdesk import notify
from refdesk import spec as S
from refdesk.shipped import add_entry
from test_spec import ACME, CONTRACT, NEW_COLUMN, Estate, _git, sessions_overlay
from test_triage_live import FakeBigQuery

KEY = S.cluster_key("column:curated_mart.web_sessions_daily.checkout_completes")
OTHER = S.cluster_key("column:staging.customer_events.discount_code")
FB_OK, FB_FORGED, FB_UNLISTED, FB_BAD_EMAIL = (f"fb_{i:016x}" for i in (1, 2, 3, 4))
WEBHOOK = "https://hooks.slack.com/services/T000/B000/secretpart"
TOKEN = "xoxb-test-token-value"


@pytest.fixture
def estate(tmp_path) -> Estate:
    repo = tmp_path / "repo"
    root = repo / "estate"
    shutil.copytree(ACME, root, ignore=shutil.ignore_patterns("shipped.yaml"))
    gateway = root / "gateway.yaml"
    gateway.write_text(gateway.read_text() + "\ndemand:\n  issue_repo: acme/estate\n")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return Estate(repo=repo, estate=root, base=_git(repo, "rev-parse", "HEAD"))


def _ship(estate: Estate, entry_id: str = KEY, *, contract: bool = True, **fields) -> str:
    if contract and entry_id == KEY:
        estate.edit(CONTRACT, lambda t: t if "checkout_completes" in t else t + NEW_COLUMN)
    defaults = {"change_type": "expose_existing_column", "tables": ["curated_mart.web_sessions_daily"],
                "column": "checkout_completes"}
    if entry_id == OTHER:
        defaults.update(tables=["staging.customer_events"], column="discount_code")
    add_entry(estate.estate / "shipped.yaml", entry_id=entry_id, **{**defaults, **fields})
    return estate.commit()


class FakeHttp:
    def __init__(self, *, user_id="U0123ABCD", webhook_status=200, lookup=None):
        self.calls = []
        self.user_id = user_id
        self.webhook_status = webhook_status
        self.lookup = lookup  # (status, body bytes) for users.lookupByEmail, overriding user_id

    def __call__(self, method, url, *, headers, body=None):
        self.calls.append((method, url, headers, body))
        if url == notify.SLACK_API + "users.lookupByEmail":
            if self.lookup is not None:
                return self.lookup
            if not self.user_id:
                return 200, b'{"ok": false, "error": "users_not_found"}'
            return 200, json.dumps({"ok": True, "user": {"id": self.user_id}}).encode()
        if url == notify.SLACK_API + "chat.postMessage":
            return 200, b'{"ok": true}'
        return self.webhook_status, b"ok"


def _run(estate: Estate, **kwargs):
    kwargs.setdefault("base", estate.base)
    return notify.notify_shipped(estate.gateway, **kwargs)


def test_new_entries_since_a_base_without_shipped_yaml(estate):
    head = _ship(estate)
    diff = notify.new_shipped_entries(estate.gateway, base=estate.base, head=head)
    assert [e.id for e in diff.new_entries] == [KEY]
    assert diff.base_sha == estate.base and diff.head_sha == head

    estate.base = head
    _ship(estate, OTHER)
    assert [e.id for e in notify.new_shipped_entries(estate.gateway, base=head).new_entries] == [OTHER]


def test_all_zero_base_needs_allow_initial(estate):
    _ship(estate)
    with pytest.raises(notify.NotifyRefused, match="allow-initial"):
        notify.new_shipped_entries(estate.gateway, base="0" * 40)
    diff = notify.new_shipped_entries(estate.gateway, base="0" * 40, allow_initial=True)
    assert diff.base_sha is None and [e.id for e in diff.new_entries] == [KEY]


@pytest.mark.parametrize("which", ["base", "head"])
def test_missing_commit_fails_closed(estate, which):
    _ship(estate)
    missing = "1234567890abcdef1234567890abcdef12345678"
    kwargs = {"base": missing} if which == "base" else {"base": estate.base, "head": missing}
    with pytest.raises(notify.NotifyError, match=f"{which} commit .* is not in this repository"):
        notify.new_shipped_entries(estate.gateway, **kwargs)
    with pytest.raises(notify.NotifyError):
        notify.new_shipped_entries(estate.gateway, base="--upload-pack=x")


def test_invalid_shipped_yaml_at_head_is_an_error(estate):
    (estate.estate / "shipped.yaml").write_text("refdesk_shipped_version: 1\nentries: &a []\nother: *a\n")
    estate.commit()
    with pytest.raises(notify.NotifyError, match="invalid"):
        notify.new_shipped_entries(estate.gateway, base=estate.base)


def test_more_new_entries_than_max_posts_refuses_everything(estate, monkeypatch):
    _ship(estate)
    _ship(estate, OTHER)
    monkeypatch.setenv("HOOK", WEBHOOK)
    http = FakeHttp()
    with pytest.raises(notify.NotifyRefused, match="exceed --max-posts 1"):
        _run(estate, max_posts=1, slack_webhook_env="HOOK", http=http)
    assert http.calls == []
    assert _run(estate, max_posts=2, slack_webhook_env="HOOK", http=http)["webhook"] == {"posted": 2, "failed": 0}


def test_webhook_payload_visibility_and_escaping(estate, monkeypatch):
    _ship(estate, issue=7)
    _ship(estate, OTHER)
    monkeypatch.setenv("HOOK", WEBHOOK)
    http = FakeHttp()
    result = _run(estate, slack_webhook_env="HOOK", http=http)
    assert result["status"] == "sent" and result["visible_to_default_groups"] == 1
    payloads = []
    for method, url, headers, body in http.calls:
        assert (method, url, headers) == ("POST", WEBHOOK, {"Content-Type": "application/json"})
        payloads.append(json.loads(body))
    assert payloads[0] == {
        "text": "Shipped: Column checkout_completes is now available on curated_mart.web_sessions_daily. "
                "<https://github.com/acme/estate/issues/7|#7>",
        "parse": "none", "unfurl_links": False, "unfurl_media": False,
    }
    assert payloads[1]["text"] == notify.GENERIC_TEXT  # staging.customer_events is not visible to marketing
    assert "customer_events" not in json.dumps(payloads[1])
    assert notify.slack_escape("<!channel> & <@U1>") == "&lt;!channel&gt; &amp; &lt;@U1&gt;"


def test_failed_webhook_is_reported(estate, monkeypatch):
    _ship(estate)
    monkeypatch.setenv("HOOK", WEBHOOK)
    result = _run(estate, slack_webhook_env="HOOK", http=FakeHttp(webhook_status=302))
    assert result["status"] == "partial_failure" and result["webhook"] == {"posted": 0, "failed": 1}


@pytest.mark.parametrize("url", [
    "http://hooks.slack.com/services/T/B/x",
    "https://hooks.slack.com.evil.example/services/T/B/x",
    "https://evil.example/https://hooks.slack.com/",
    "https://hooks.slack.com@evil.example/services/x",
    "https://hooks.slack.com:8443/services/x",
    "https://hooks.slack.com/",
    "https://hooks.slack.com/services/x y",
    " https://hooks.slack.com/services/x",
    "https://HOOKS.slack.com/services/x",
])
def test_webhook_must_be_a_slack_https_url(estate, monkeypatch, url):
    _ship(estate)
    monkeypatch.setenv("HOOK", url)
    http = FakeHttp()
    with pytest.raises(notify.NotifyError) as exc:
        _run(estate, slack_webhook_env="HOOK", http=http)
    assert str(exc.value) == "The value of HOOK is not an https://hooks.slack.com/ URL; refusing to send. Nothing was sent."
    assert http.calls == []


def test_missing_secret_env_or_channel(estate, monkeypatch):
    _ship(estate)
    monkeypatch.delenv("HOOK", raising=False)
    with pytest.raises(notify.NotifyError, match="HOOK"):
        _run(estate, slack_webhook_env="HOOK", http=FakeHttp())
    with pytest.raises(notify.NotifyError, match="must name an environment variable"):
        _run(estate, slack_webhook_env="A-B", http=FakeHttp())
    with pytest.raises(notify.NotifyError, match="Nothing to send"):
        _run(estate, http=FakeHttp())


def _requester_rows():
    """Rows as `fetch_requester_emails` reads them: `cluster_key` is the key v_feedback_requesters resolves."""
    return [
        {"feedback_id": FB_OK, "requester_email": "asker@example.com", "cluster_key": KEY},
        {"feedback_id": FB_OK, "requester_email": "ASKER@example.com", "cluster_key": KEY},
        # forged: listed on the entry, but the feedback itself belongs to another cluster
        {"feedback_id": FB_FORGED, "requester_email": "victim@example.com",
         "cluster_key": S.cluster_key("column:staging.customer_events.customer_email")},
        # not listed on the entry at all
        {"feedback_id": FB_UNLISTED, "requester_email": "other@example.com", "cluster_key": KEY},
        {"feedback_id": FB_BAD_EMAIL, "requester_email": "not an address", "cluster_key": KEY},
    ]


def test_dm_requesters_drops_forged_feedback_ids(estate, monkeypatch):
    _ship(estate, feedback_ids=[FB_OK, FB_FORGED, FB_BAD_EMAIL])
    monkeypatch.setenv("SLACK_TOKEN", TOKEN)
    bq = FakeBigQuery(_requester_rows())
    http = FakeHttp()
    result = _run(estate, dm=True, slack_token_env="SLACK_TOKEN", bq_client=bq, http=http)
    assert result["dm"] == {
        "requester_rows": 5, "dropped_cluster_mismatch": 2, "dropped_invalid_address": 1, "recipients": 1,
        "sent": 1, "no_slack_user": 0, "lookup_failed": 0, "failed": 0,
    }
    (lookup, post) = http.calls
    assert lookup[1] == notify.SLACK_API + "users.lookupByEmail" and "@" not in lookup[1]
    assert lookup[2]["Authorization"] == f"Bearer {TOKEN}"
    assert urllib.parse.parse_qs(lookup[3].decode()) == {"email": ["asker@example.com"]}
    message = json.loads(post[3])
    assert message["channel"] == "U0123ABCD" and message["parse"] == "none"
    assert message["text"].startswith("Shipped: Column checkout_completes")
    assert "victim" not in json.dumps([c[3].decode() for c in http.calls])
    assert bq.calls[0][1].query_parameters[0].values == [FB_OK, FB_FORGED, FB_BAD_EMAIL]


def test_requesters_read_through_the_view_match_the_bare_column_cluster(tmp_path):
    """The live read path: v_feedback_requesters keys the report with its related table, as v_demand_clusters does, and
    the notifier checks that key. An entry still keyed on the pre-0.2.1 entity cluster fails closed and is counted."""
    import dataclasses
    import datetime as dt

    from collections import Counter

    from evals.warehouse import sink
    from evals.warehouse.client import LocalBigQueryClient
    from refdesk import evidence
    from refdesk.config import load_gateway_config
    from refdesk.shipped import ShippedEntry

    now = dt.datetime(2026, 12, 15, 5, 30, tzinfo=dt.timezone.utc)
    wh = LocalBigQueryClient(now_utc=now)
    try:
        config = dataclasses.replace(load_gateway_config(ACME / "gateway.yaml"), billing_project=wh.project)
        fixture = json.loads((ACME / "sample_feedback_discount_code.json").read_text())
        record = {"event": "feedback", "feedback_id": fixture["id"], **fixture["data"],
                  "requester_email": "asker@example.com", "severity": "INFO", "logger": "refdesk"}
        with wh._lock:
            sink.insert_event(wh._con, wh.project, "mcp_feedback", timestamp=now - dt.timedelta(days=3),
                              insert_id="live-requester", payload=record)
        rows = evidence.fetch_requester_emails(wh, config, [fixture["id"]])
        assert rows == [{"feedback_id": fixture["id"], "requester_email": "asker@example.com",
                         "cluster_key": "dc_434e31678e645ee0"}]
        for entry_id, recipients, dropped in (
            ("dc_434e31678e645ee0", ["asker@example.com"], 0),
            (S.cluster_key("entity:discount_code"), [], 1),
        ):
            entry = ShippedEntry(id=entry_id, shipped=now.date(), change_type="expose_existing_column",
                                 tables=("curated_mart.orders_daily",), column="discount_code",
                                 feedback_ids=(fixture["id"],))
            counts: Counter = Counter()
            assert notify.requester_recipients(entry, rows, counts) == recipients
            assert counts["dropped_cluster_mismatch"] == dropped
        assert wh.faults == []
    finally:
        wh.close()


def test_dm_without_a_slack_user_is_counted(estate, monkeypatch):
    _ship(estate, feedback_ids=[FB_OK])
    monkeypatch.setenv("SLACK_TOKEN", TOKEN)
    result = _run(estate, dm=True, slack_token_env="SLACK_TOKEN", bq_client=FakeBigQuery(_requester_rows()[:1]),
                  http=FakeHttp(user_id=""))
    assert (result["dm"]["sent"], result["dm"]["no_slack_user"], result["dm"]["lookup_failed"]) == (0, 1, 0)
    assert result["status"] == "sent"


@pytest.mark.parametrize("lookup", [
    (200, b'{"ok": false, "error": "invalid_auth"}'),
    (200, b'{"ok": false, "error": "missing_scope"}'),
    (200, b'{"ok": false, "error": "ratelimited"}'),
    (429, b""),
    (0, b""),  # transport failure
    (200, b"not json"),
    (200, b'{"ok": false}'),
    (200, b'{"ok": true, "user": {"id": "not-a-slack-id"}}'),
])
def test_failed_slack_lookups_fail_the_run(estate, monkeypatch, lookup):
    _ship(estate, feedback_ids=[FB_OK])
    monkeypatch.setenv("SLACK_TOKEN", TOKEN)
    http = FakeHttp(lookup=lookup)
    result = _run(estate, dm=True, slack_token_env="SLACK_TOKEN", bq_client=FakeBigQuery(_requester_rows()[:1]),
                  http=http)
    assert result["status"] == "partial_failure"
    assert (result["dm"]["lookup_failed"], result["dm"]["no_slack_user"], result["dm"]["sent"]) == (1, 0, 0)
    assert [url for _, url, _, _ in http.calls] == [notify.SLACK_API + "users.lookupByEmail"]


def test_a_failed_lookup_stops_the_dms_and_exits_nonzero(estate, monkeypatch, capsys):
    from refdesk import cli

    _ship(estate, feedback_ids=[FB_OK])
    _ship(estate, OTHER, feedback_ids=[FB_FORGED])
    monkeypatch.setenv("SLACK_TOKEN", TOKEN)
    http = FakeHttp(lookup=(200, b'{"ok": false, "error": "invalid_auth"}'))
    real = notify.notify_shipped
    monkeypatch.setattr(notify, "notify_shipped", lambda *a, **k: real(*a, **{**k, "http": http}))
    rows = _requester_rows()[:1] + [{"feedback_id": FB_FORGED, "requester_email": "victim@example.com",
                                     "cluster_key": OTHER}]
    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery(rows[:1], rows[1:]))
    with pytest.raises(SystemExit) as exc:
        cli.main(["notify-shipped", "--config", str(estate.gateway), "--base", estate.base, "--dm-requesters",
                  "--slack-token-env", "SLACK_TOKEN"])
    output = capsys.readouterr().out
    assert exc.value.code == 1
    assert json.loads(output)["dm"]["lookup_failed"] == 1 and "@" not in output
    assert len(http.calls) == 1  # the second entry's requester was never looked up


def test_dry_run_sends_nothing_and_needs_no_secrets(estate, monkeypatch):
    _ship(estate, feedback_ids=[FB_OK])
    monkeypatch.delenv("HOOK", raising=False)
    http = FakeHttp()
    result = _run(estate, dry_run=True, slack_webhook_env="HOOK", dm=True, slack_token_env="NOPE",
                  bq_client=FakeBigQuery(_requester_rows()[:1]), http=http)
    assert http.calls == []
    assert result["status"] == "dry_run" and result["dm"]["recipients"] == 1 and result["dm"]["sent"] == 0
    assert result["messages"][0].startswith("Shipped: Column checkout_completes")
    assert "example.com" not in json.dumps(result)


def test_cli_prints_counts_only(estate, monkeypatch, capsys):
    from refdesk import cli

    _ship(estate, feedback_ids=[FB_OK, FB_FORGED])
    monkeypatch.setenv("HOOK", WEBHOOK)
    monkeypatch.setenv("SLACK_TOKEN", TOKEN)
    http = FakeHttp()
    real = notify.notify_shipped
    monkeypatch.setattr(notify, "notify_shipped", lambda *a, **k: real(*a, **{**k, "http": http}))
    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery(_requester_rows()))

    def run(*args):
        with pytest.raises(SystemExit) as exc:
            cli.main(["notify-shipped", "--config", str(estate.gateway), *args])
        captured = capsys.readouterr()
        return exc.value.code, captured.out + captured.err

    code, output = run("--base", estate.base, "--slack-webhook-env", "HOOK", "--dm-requesters",
                       "--slack-token-env", "SLACK_TOKEN")
    assert code == 0, output
    assert json.loads(output)["dm"]["sent"] == 1
    for secret in ("@", WEBHOOK, "secretpart", TOKEN):
        assert secret not in output
    assert run("--base", "0" * 40, "--dry-run")[0] == 2
    assert run("--base", "1" * 40, "--dry-run")[0] == 1
    with pytest.raises(SystemExit) as exc:
        cli.main(["notify-shipped", "--config", str(estate.gateway), "--base", estate.base, "--dm-requesters"])
    assert exc.value.code == 2


def test_visibility_is_judged_at_the_head_commit(estate):
    head = _ship(estate, OTHER)  # staging.customer_events is not visible to the committed default groups
    # A checkout whose gateway.yaml grants the default groups more must not decide what an announcement names.
    estate.edit("gateway.yaml", lambda t: t.replace('"group:default/marketing"', '"group:default/analytics"'))
    for kwargs in ({}, {"head": head}):
        result = _run(estate, dry_run=True, **kwargs)
        assert result["visible_to_default_groups"] == 0, kwargs
        assert result["messages"] == [notify.GENERIC_TEXT]
    # The same holds for a head that differs from the checked-out commit.
    estate.commit("widen the default groups")
    result = _run(estate, dry_run=True, head=head)
    assert result["messages"] == [notify.GENERIC_TEXT] and "customer_events" not in json.dumps(result)
    # And the committed head is what decides: once it grants analytics, the entry is named.
    assert _run(estate, dry_run=True)["visible_to_default_groups"] == 1


def test_dm_client_and_requester_view_use_the_head_config(estate, monkeypatch, capsys):
    from refdesk import cli

    for var in ("REFDESK_BILLING_PROJECT", "REFDESK_LOCATION"):
        monkeypatch.delenv(var, raising=False)
    head = _ship(estate, feedback_ids=[FB_OK])
    estate.edit("gateway.yaml", lambda t: t.replace("acme-analytics-mcp", "checkout-billing").replace('"EU"', '"US"'))
    estate.commit("different checkout billing project and location")
    bq = FakeBigQuery(_requester_rows()[:1])
    clients = []

    def client(**kwargs):
        clients.append(kwargs)
        return bq

    monkeypatch.setattr(cli.bigquery, "Client", client)
    with pytest.raises(SystemExit) as exc:
        cli.main(["notify-shipped", "--config", str(estate.gateway), "--base", estate.base, "--head", head,
                  "--dm-requesters", "--dry-run"])
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out)["dm"]["recipients"] == 1
    assert "acme-analytics-mcp.mcp_feedback.v_feedback_requesters" in bq.calls[0][0]
    assert clients == [{"project": "acme-analytics-mcp", "location": "EU"}]


def test_the_committed_head_config_wins_over_ambient_refdesk_settings(estate, monkeypatch, capsys):
    from refdesk import cli

    head = _ship(estate, feedback_ids=[FB_OK], tables=["acme-analytics.curated_mart.web_sessions_daily"])
    # Settings a runner may carry for other commands: none may steer the head config this command reads.
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "acme-ambient-billing")
    monkeypatch.setenv("REFDESK_LOCATION", "asia-northeast1")
    monkeypatch.setenv("REFDESK_PROJECT_MAP", json.dumps({"acme-analytics": "acme-ambient-dev"}))
    clients: list[dict] = []
    reads: list[FakeBigQuery] = []

    def client(**kwargs):
        clients.append(kwargs)
        reads.append(FakeBigQuery(_requester_rows()[:1]))
        return reads[-1]

    monkeypatch.setattr(notify.bigquery, "Client", client)
    results = [_run(estate, head=head, dm=True, dry_run=True),
               _run(estate, head=head, dm=True, dry_run=True, billing_project="acme-flag-billing")]
    for argv in ([], ["--billing-project", "acme-cli-billing"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(["notify-shipped", "--config", str(estate.gateway), "--base", estate.base, "--head", head,
                      "--dm-requesters", "--dry-run", *argv])
        out, err = capsys.readouterr()
        assert exc.value.code == 0, err
        results.append(json.loads(out))
    projects = ["acme-analytics-mcp", "acme-flag-billing", "acme-analytics-mcp", "acme-cli-billing"]
    assert clients == [{"project": project, "location": "EU"} for project in projects]
    for project, read in zip(projects, reads):
        assert f"`{project}.mcp_feedback.v_feedback_requesters`" in read.calls[0][0]
    for result in results:  # the committed project_map (none), not the ambient one, names the table
        assert result["messages"] == [
            "Shipped: Column checkout_completes is now available on acme-analytics.curated_mart.web_sessions_daily."
        ]
        assert result["visible_to_default_groups"] == 1 and result["dm"]["recipients"] == 1
    assert os.environ["REFDESK_BILLING_PROJECT"] == "acme-ambient-billing"  # the environment is left as it was
    assert json.loads(os.environ["REFDESK_PROJECT_MAP"]) == {"acme-analytics": "acme-ambient-dev"}


def test_concurrent_head_config_reads_never_touch_the_environment(estate, monkeypatch):
    """Two reads in one process at once: neither sees the ambient REFDESK_* settings, and neither changes them for the
    other (popping and restoring os.environ would expose one read's environment to the other)."""
    head = _ship(estate)
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "acme-ambient-billing")
    real_load = notify.load_gateway_config
    both_loading = threading.Barrier(2, timeout=10)
    first_done = threading.Event()
    ambient: dict[str, str | None] = {}
    billing: dict[str, str] = {}

    def load(*args, **kwargs):
        name = threading.current_thread().name
        both_loading.wait()  # both reads are inside config_at_commit, past anything it does before loading
        ambient[name] = os.environ.get("REFDESK_BILLING_PROJECT")
        if name == "second":
            first_done.wait(10)  # the first read has finished and put back anything it changed
        return real_load(*args, **kwargs)

    def read():
        name = threading.current_thread().name
        try:
            with notify.config_at_commit(estate.gateway, head) as config:
                billing[name] = config.billing_project
        finally:
            if name == "first":
                first_done.set()

    monkeypatch.setattr(notify, "load_gateway_config", load)
    threads = [threading.Thread(target=read, name=name) for name in ("first", "second")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert billing == {"first": "acme-analytics-mcp", "second": "acme-analytics-mcp"}
    assert ambient == {"first": "acme-ambient-billing", "second": "acme-ambient-billing"}  # never removed meanwhile
    assert os.environ["REFDESK_BILLING_PROJECT"] == "acme-ambient-billing"


@pytest.mark.parametrize("project_map", [None, {"acme-analytics": "acme-dev"}])
def test_an_entry_on_a_table_a_gateway_yaml_overlay_supersedes_is_announced(estate, project_map):
    """The overlay and the contract it supersedes are one table, judged by the overlay the gateway serves."""
    project = "acme-dev" if project_map else "acme-analytics"
    estate.edit("gateway.yaml", lambda text: text + sessions_overlay("checkout_completes"))
    if project_map:
        estate.edit("gateway.yaml", lambda text: text.replace(
            '  default_dataset: "curated_mart"\n',
            f'  default_dataset: "curated_mart"\n  project_map: {json.dumps(project_map)}\n',
        ))
    # Only the overlay declares checkout_completes: the contract is not edited.
    head = _ship(estate, contract=False, tables=["acme-analytics.curated_mart.web_sessions_daily"])
    result = _run(estate, head=head, dry_run=True)
    assert result["visible_to_default_groups"] == 1
    assert result["messages"] == [
        f"Shipped: Column checkout_completes is now available on {project}.curated_mart.web_sessions_daily."
    ]


@pytest.mark.parametrize("stringline", [False, True])
def test_notification_loads_sibling_instructions_from_head(estate, stringline, monkeypatch):
    _ship(estate)
    config_dir = estate.repo / "config"
    config_dir.mkdir()
    gateway = config_dir / "gateway.yaml"
    layout = "stringline:\n  estate_dir: ../estate\n" if stringline else ""
    gateway.write_text(
        "server:\n  instructions_file: ../docs/instructions.md\n"
        "bigquery:\n  billing_project: head-project\n  default_dataset: curated_mart\n" + layout
    )
    (estate.estate / "shipped.yaml").rename(config_dir / "shipped.yaml")
    instructions = estate.repo / "docs" / "instructions.md"
    instructions.parent.mkdir()
    instructions.write_text("Committed instructions")
    head = estate.commit("gateway with sibling dependencies")
    instructions.write_text("Checkout instructions")
    gateway.write_text("server:\n  instructions_file: ../../outside.md\n")
    result = notify.notify_shipped(gateway, base=estate.base, head=head, dry_run=True)
    assert result["new_entries"] == [KEY]
    with notify.config_at_commit(gateway, head) as config:
        assert config.instructions_extra == "Committed instructions"
        assert bool(config.stringline_root) is stringline

    instructions.write_text("x" * (S._MAX_TREE_FILE + 1))
    gateway.write_text(
        "server:\n  instructions_file: ../docs/instructions.md\n"
        "bigquery:\n  billing_project: head-project\n  default_dataset: curated_mart\n" + layout
    )
    head = estate.commit("oversized sibling instructions")
    calls = []
    real = S.git
    monkeypatch.setattr(S, "git", lambda root, *args, **kwargs: calls.append(args) or real(root, *args, **kwargs))
    with pytest.raises(notify.NotifyError, match="tree_file_too_large"):
        notify.notify_shipped(gateway, base=estate.base, head=head, dry_run=True)
    assert not any(args[0] == "archive" for args in calls)
    assert any(args[0] == "ls-tree" and "-l" in args and "docs/instructions.md" in args for args in calls)


def test_head_instructions_path_cannot_escape_repository(estate, tmp_path):
    _ship(estate)
    outside = tmp_path / "outside.md"
    outside.write_text("not tracked")
    # An absolute file in the user's checkout or elsewhere must never be opened by the head config loader.
    estate.edit("gateway.yaml", lambda t: t.replace("server:\n", f"server:\n  instructions_file: {outside}\n"))
    estate.commit()
    with pytest.raises(notify.NotifyError, match="server.instructions_file points outside the repository"):
        _run(estate, dry_run=True)


def test_head_estate_blob_sizes_are_checked_before_extraction(estate, monkeypatch):
    _ship(estate)
    (estate.estate / "context" / "big.md").write_text("x" * (S._MAX_TREE_FILE + 1))
    head = estate.commit("an oversized file in the estate")
    calls = []
    real = S.git
    monkeypatch.setattr(S, "git", lambda root, *args, **kwargs: calls.append(args) or real(root, *args, **kwargs))
    with pytest.raises(notify.NotifyError, match="tree_file_too_large"):
        _run(estate, dry_run=True)
    assert not any(args[0] == "archive" and head in args for args in calls)


SHIPPED_WITH_ADDRESS = [
    # YAML constructor: an invalid explicitly typed integer raises ValueError with its original value.
    ("issue: !!int victim@example.com\n", "shipped.yaml is not valid YAML"),
    # schema: a table name that is an address
    ("refdesk_shipped_version: 1\nentries:\n  - id: dc_0123456789abcdef\n    shipped: 2026-12-01\n"
     "    change_type: other\n    tables: [victim@example.com]\n", "field entries/0/tables/0: pattern"),
    # schema: an unknown key holding an address
    ("refdesk_shipped_version: 1\nentries:\n  - {id: dc_0123456789abcdef, shipped: 2026-12-01, change_type: other, "
     "tables: [a.b], requester: victim@example.com}\n", "field entries/0: additionalProperties"),
    # YAML syntax: the parser quotes the offending line
    ("refdesk_shipped_version: 1\nentries: [{id: dc_0123456789abcdef, note: victim@example.com: x]\n",
     "yaml_syntax at line 2"),
    # non-ASCII text next to an address
    ("refdesk_shipped_version: 1\nentries:\n  - {id: dc_0123456789abcdef, shipped: 2026-12-01, change_type: other, "
     "tables: [a.b], feedback_ids: [\"victim@example.com\\u00e9\"]}\n", "field entries/0/feedback_ids/0: "
     "not_printable_ascii"),
    # duplicate ids
    ("refdesk_shipped_version: 1\nentries:\n" + "  - {id: dc_0123456789abcdef, shipped: 2026-12-01, "
     "change_type: other, tables: [victim.example]}\n" * 2, "field entries: duplicate_id"),
]


@pytest.mark.parametrize(("text", "reason"), SHIPPED_WITH_ADDRESS)
def test_invalid_shipped_yaml_errors_name_fields_not_values(estate, monkeypatch, capsys, text, reason):
    from refdesk import cli

    (estate.estate / "shipped.yaml").write_text(text)
    estate.commit()
    with pytest.raises(notify.NotifyError) as exc:
        notify.new_shipped_entries(estate.gateway, base=estate.base)
    message = str(exc.value)
    assert "victim" not in message and "example" not in message, message
    assert reason in message, message

    monkeypatch.setattr(cli.bigquery, "Client", lambda **kwargs: FakeBigQuery())
    for extra in ((), ("--dm-requesters",)):
        with pytest.raises(SystemExit) as code:
            cli.main(["notify-shipped", "--config", str(estate.gateway), "--base", estate.base, "--dry-run", *extra])
        captured = capsys.readouterr()
        assert code.value.code == 1, extra
        assert "victim" not in captured.out + captured.err and "example" not in captured.out + captured.err


def test_no_redirect_handler_refuses_redirects():
    assert notify._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example/") is None


def test_notify_bool_tag_yaml_error_redacts_email(estate, capsys):
    from refdesk.cli import main

    (estate.estate / "shipped.yaml").write_text("refdesk_shipped_version: 1\nentries:\n  - issue: !!bool victim@example.com\n")
    head = estate.commit("bad-bool")
    with pytest.raises(SystemExit) as exc:
        main(["notify-shipped", "--config", str(estate.gateway), "--base", estate.base, "--head", head, "--dry-run"])
    assert exc.value.code == 1
    out = capsys.readouterr()
    assert "victim@example.com" not in (out.out + out.err)


def test_cli_billing_project_override_precedence_and_validation(estate, monkeypatch, capsys):
    from refdesk import cli

    # Flag overrides both gateway.yaml and REFDESK_BILLING_PROJECT without changing data_project.
    monkeypatch.setenv("REFDESK_BILLING_PROJECT", "env-billing-proj")
    with pytest.raises(SystemExit) as exc:
        cli.main(["inspect", "--config", str(estate.gateway), "--billing-project", "flag-billing-proj"])
    assert exc.value.code == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["billing_project"] == "flag-billing-proj"
    assert inspected["data_project"] == "acme-analytics"

    # Without flag, REFDESK_BILLING_PROJECT still applies.
    with pytest.raises(SystemExit) as exc:
        cli.main(["inspect", "--config", str(estate.gateway)])
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out)["billing_project"] == "env-billing-proj"

    # Invalid GCP project ID fails closed at argument parsing.
    with pytest.raises(SystemExit) as exc:
        cli.main(["demand", "--config", str(estate.gateway), "--billing-project", "bad`proj"])
    assert exc.value.code == 2
    assert "valid GCP project ID" in capsys.readouterr().err

    # --billing-project is refused on spec-check --stage post (must compare committed configs).
    with pytest.raises(SystemExit) as exc:
        cli.main([
            "spec-check", "--config", str(estate.gateway), "--spec", "x.json",
            "--stage", "post", "--base", estate.base, "--billing-project", "flag-billing-proj",
        ])
    assert exc.value.code == 2
    assert "--stage pre" in capsys.readouterr().err


def test_notify_shipped_billing_project_override_and_validation(estate, monkeypatch):
    _ship(estate, feedback_ids=[FB_OK])
    head = estate.commit("shipped")
    seen_projects: list[str] = []
    bq = FakeBigQuery([])

    def fake_client(**kwargs):
        seen_projects.append(kwargs["project"])
        return bq

    monkeypatch.setattr(notify.bigquery, "Client", fake_client)
    res = notify.notify_shipped(
        estate.gateway, base=estate.base, head=head, dm=True, dry_run=True, billing_project="split-billing-proj",
    )
    assert res["status"] == "dry_run"
    assert seen_projects == ["split-billing-proj"]
    assert "`split-billing-proj.mcp_feedback.v_feedback_requesters`" in bq.calls[0][0]

    with pytest.raises(notify.NotifyError, match="valid GCP project ID"):
        notify.notify_shipped(
            estate.gateway, base=estate.base, head=head, dm=True, dry_run=True, billing_project="bad`proj",
        )
