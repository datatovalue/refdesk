"""Tests for Stringline loader, standalone YAML mode, Cedar/YAML PolicyEngine, QueryGuard, SemanticEngine, and FeedbackGuard."""
from __future__ import annotations

import json
import re
import shlex
import shutil
from dataclasses import replace
from pathlib import Path

import jsonschema
import pytest
import yaml

from refdesk.auth import authenticate_headers, parse_keys_json
from refdesk.config import (
    DemandConfig,
    FeedbackConfig,
    QueryLimits,
    TableSpec,
    load_gateway_config,
    parse_freshness_sla_seconds,
)
from refdesk.feedback import FeedbackRejected, RateLimiter, build_feedback_event
from refdesk.policy import PolicyEngine
from refdesk.query_guard import (
    DryRunFacts,
    QueryRejected,
    analyze_sql_ast,
    check_ast_and_policies,
    check_dry_run,
    check_sql_text,
    classify_error,
    sql_fingerprint,
)
from refdesk.semantic import SemanticEngine

ROOT = Path(__file__).resolve().parents[1]
OBS_CONFIG = ROOT / "tests" / "fixtures" / "acme-observatory" / "gateway.yaml"
STANDALONE_CONFIG = ROOT / "examples" / "standalone" / "gateway.yaml"
SCHEMAS_DIR = ROOT / "schemas"


def test_stringline_loader_reads_acme_observatory_estate():
    cfg = load_gateway_config(OBS_CONFIG)
    assert cfg.org == "acme"
    assert cfg.data_project == "acme-observatory"
    assert cfg.location == "EU"
    assert len(cfg.tables) == 4
    assert len(cfg.metrics) == 5
    assert len(cfg.concepts) == 3
    assert len(cfg.policies) == 7

    pe_tbl = cfg.find_table("obs_telemetry.page_events_dedup")
    assert pe_tbl is not None
    assert pe_tbl.column_map()["client_id"].personal_data == "indirect"


def test_standalone_yaml_mode_works_without_stringline():
    cfg = load_gateway_config(STANDALONE_CONFIG)
    assert cfg.stringline_root == ""
    assert len(cfg.tables) == 1
    assert len(cfg.metrics) == 1

    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    metric = sem.get_metric_detail("conversion rate")
    assert metric is not None
    assert metric["name"] == "conversion_rate"
    assert "SAFE_DIVIDE(SUM(orders), SUM(sessions))" in metric["canonical_sql"]


def _standalone_with_limits(tmp_path: Path, **limits) -> Path:
    doc = yaml.safe_load(STANDALONE_CONFIG.read_text(encoding="utf-8"))
    doc["bigquery"]["limits"] = {**doc["bigquery"]["limits"], **limits}
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


def test_gateway_yaml_default_rows_is_loaded_validated_and_never_exceeds_max_rows(tmp_path: Path):
    assert load_gateway_config(OBS_CONFIG).limits.default_rows == 200  # set in YAML
    assert load_gateway_config(STANDALONE_CONFIG).limits.default_rows == 200  # omitted: documented default
    assert load_gateway_config(_standalone_with_limits(tmp_path, default_rows=25)).limits.default_rows == 25
    # Omitted under a lower max_rows: the default follows max_rows instead of failing the load.
    assert load_gateway_config(_standalone_with_limits(tmp_path, max_rows=50)).limits.default_rows == 50
    for bad in (True, "200", 200.5, 0, 1001):
        with pytest.raises(ValueError, match="default_rows"):
            load_gateway_config(_standalone_with_limits(tmp_path, default_rows=bad))


def test_result_cache_s_defaults_to_five_minutes():
    assert QueryLimits().result_cache_s == 300
    assert load_gateway_config(STANDALONE_CONFIG).limits.result_cache_s == 300


@pytest.mark.parametrize("seconds", [0, 300, 3600])
def test_result_cache_s_accepts_whole_seconds_up_to_an_hour(tmp_path: Path, seconds):
    assert QueryLimits(result_cache_s=seconds).result_cache_s == seconds
    assert load_gateway_config(_standalone_with_limits(tmp_path, result_cache_s=seconds)).limits.result_cache_s == seconds


@pytest.mark.parametrize("bad", [-1, 3601, True, 2.5, "300", None])
def test_result_cache_s_rejects_anything_but_whole_seconds_up_to_an_hour(tmp_path: Path, bad):
    with pytest.raises(ValueError, match="result_cache_s"):
        QueryLimits(result_cache_s=bad)
    with pytest.raises(ValueError, match="result_cache_s"):
        load_gateway_config(_standalone_with_limits(tmp_path, result_cache_s=bad))


@pytest.mark.parametrize(
    "raw, seconds",
    [
        ("24h", 86_400),
        ("24h on order_date", 86_400),
        ("4h", 14_400),
        ("30m", 1_800),
        ("1d", 86_400),
        ("  48 Hours on data_date", 172_800),
        ("15min", 900),
        ("2 days", 172_800),
        ("0h", None),
        ("nightly", None),
        ("", None),
        ("h24", None),
        ("24hx", None),
        ("1y", None),
        ("-1h", None),
        ("9999999999h", None),  # more than 9 digits: not a bounded duration
        (None, None),
        (24, None),
    ],
)
def test_parse_freshness_sla_seconds(raw, seconds):
    assert parse_freshness_sla_seconds(raw) == seconds


def test_table_freshness_sla_seconds_comes_from_the_contract_sla():
    cfg = load_gateway_config(OBS_CONFIG)
    views = cfg.find_table("obs_curated.granted_page_views_daily")
    gsc = cfg.find_table("obs_curated.gsc_site_impressions_daily")
    assert views is not None and gsc is not None
    assert (views.freshness, views.freshness_sla_seconds) == ("24h on granted_page_views_daily.observation_date", 86_400)
    assert gsc.freshness_sla_seconds == 172_800
    assert TableSpec("ds.t", "p", "ds", "t").freshness_sla_seconds is None


def test_config_digest_is_deterministic_and_changes_with_any_query_relevant_setting():
    cfg = load_gateway_config(OBS_CONFIG)
    digest = cfg.config_digest
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert load_gateway_config(OBS_CONFIG).config_digest == digest
    assert replace(cfg, server_name="renamed").config_digest == digest  # not a setting queries depend on

    table, policy = cfg.tables[0], cfg.policies[0]
    changed = [
        replace(cfg, tables=cfg.tables[1:]),
        replace(cfg, tables=(replace(table, columns=table.columns[:-1]), *cfg.tables[1:])),
        replace(cfg, tables=(replace(table, require_partition_filter=not table.require_partition_filter), *cfg.tables[1:])),
        replace(cfg, policies=cfg.policies[1:]),
        replace(cfg, policies=(replace(policy, unless_groups=(*policy.unless_groups, "group:default/other")), *cfg.policies[1:])),
        replace(cfg, limits=replace(cfg.limits, max_rows=cfg.limits.max_rows - 1)),
        replace(cfg, limits=replace(cfg.limits, result_cache_s=0)),
        replace(cfg, limits=replace(cfg.limits, max_partition_span_days=90)),
        replace(cfg, allowed_datasets=cfg.allowed_datasets[:1]),
        replace(cfg, authorized_view_upstream_datasets=()),
        replace(cfg, billing_project="other-billing"),
        replace(cfg, data_project="other-data"),
        replace(cfg, default_dataset="other_dataset"),
        replace(cfg, location="US"),
        replace(cfg, org="other"),
        replace(cfg, default_allow_dataset=True),
        replace(cfg, stringline_root=""),
    ]
    digests = [c.config_digest for c in changed]
    assert digest not in digests
    assert len(set(digests)) == len(digests)


def test_policy_differentiates_editorial_analytics_and_privacy_groups():
    cfg = load_gateway_config(OBS_CONFIG)
    pe = PolicyEngine(cfg)

    pv_tbl = cfg.find_table("obs_curated.granted_page_views_daily")
    req_tbl = cfg.find_table("obs_curated.request_activity_daily")
    ev_tbl = cfg.find_table("obs_telemetry.page_events_dedup")
    assert pv_tbl and req_tbl and ev_tbl

    # Editorial: allowed on page_views, DENIED on request_activity and page_events_dedup
    assert pe.can_access_table(["group:default/editorial"], pv_tbl).allowed is True
    assert pe.can_access_table(["group:default/editorial"], req_tbl).allowed is False
    assert pe.can_access_table(["group:default/editorial"], ev_tbl).allowed is False

    # Analytics: allowed on page_events_dedup, allowed on page_path, DENIED on personalData column client_id
    assert pe.can_access_table(["group:default/analytics"], ev_tbl).allowed is True
    assert pe.can_access_column(["group:default/analytics"], ev_tbl, ev_tbl.column_map()["page_path"]).allowed is True
    col_dec = pe.can_access_column(["group:default/analytics"], ev_tbl, ev_tbl.column_map()["client_id"])
    assert col_dec.allowed is False
    assert col_dec.rule_id == "global.personal_data_restricted"

    # Privacy + Analytics: allowed on client_id
    assert pe.can_access_column(["group:default/analytics", "group:default/privacy"], ev_tbl, ev_tbl.column_map()["client_id"]).allowed is True


@pytest.mark.parametrize(
    "bad_sql,expected_class",
    [
        ("DELETE FROM granted_page_views_daily WHERE 1=1", "non_select"),
        ("DROP TABLE granted_page_views_daily", "non_select"),
        ("CREATE TEMP FUNCTION f() AS (1); SELECT f()", "non_select"),
        ("SELECT AI.FORECAST(TABLE granted_page_views_daily)", "blocked_function"),
        ("SELECT AI/*bypass*/.FORECAST(TABLE granted_page_views_daily)", "blocked_function"),
        ("SELECT `AI`.FORECAST(TABLE granted_page_views_daily)", "blocked_function"),
        ("SELECT ML.PREDICT(MODEL m, TABLE granted_page_views_daily)", "blocked_function"),
        ("SELECT EXTERNAL_QUERY('conn', 'SELECT 1')", "blocked_function"),
        ("SELECT * FROM `acme-observatory.obs_raw.cloudflare_http_requests`", "outside_dataset"),
        ("SELECT * FROM `bigquery-public-data.samples.shakespeare`", "outside_dataset"),
        ("SELECT * FROM `acme-observatory.obs_curated.INFORMATION_SCHEMA.TABLES`", "wildcard_or_metadata"),
    ],
)
def test_query_guard_blocks_dangerous_queries(bad_sql: str, expected_class: str):
    cfg = load_gateway_config(OBS_CONFIG)
    pe = PolicyEngine(cfg)
    with pytest.raises(QueryRejected) as exc_info:
        check_sql_text(bad_sql)
        ast = analyze_sql_ast(bad_sql, cfg.data_project, cfg.default_dataset)
        check_ast_and_policies(ast, cfg, pe, ["group:default/analytics"])
    assert exc_info.value.error_class == expected_class


def test_query_guard_blocks_select_star_and_restricted_column_on_personal_data_table():
    cfg = load_gateway_config(OBS_CONFIG)
    pe = PolicyEngine(cfg)

    # SELECT * blocked for analytics because client_id is restricted
    sql_star = "SELECT * FROM `acme-observatory.obs_telemetry.page_events_dedup` WHERE event_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)"
    with pytest.raises(QueryRejected) as exc_info:
        check_sql_text(sql_star)
        ast = analyze_sql_ast(sql_star, cfg.data_project, cfg.default_dataset)
        check_ast_and_policies(ast, cfg, pe, ["group:default/analytics"])
    assert exc_info.value.error_class == "select_star_restricted"

    # Explicit client_id blocked for analytics
    sql_pii = "SELECT event_id, client_id FROM `acme-observatory.obs_telemetry.page_events_dedup`"
    with pytest.raises(QueryRejected) as exc_info2:
        check_sql_text(sql_pii)
        ast = analyze_sql_ast(sql_pii, cfg.data_project, cfg.default_dataset)
        check_ast_and_policies(ast, cfg, pe, ["group:default/analytics"])
    assert exc_info2.value.error_class == "policy_denied"

    # Explicit safe columns ALLOWED for analytics
    sql_safe = "SELECT event_id, page_path, language FROM `acme-observatory.obs_telemetry.page_events_dedup`"
    check_sql_text(sql_safe)
    ast = analyze_sql_ast(sql_safe, cfg.data_project, cfg.default_dataset)
    check_ast_and_policies(ast, cfg, pe, ["group:default/analytics"])

    # Privacy group ALLOWED to query client_id
    check_ast_and_policies(
        analyze_sql_ast(sql_pii, cfg.data_project, cfg.default_dataset),
        cfg,
        pe,
        ["group:default/analytics", "group:default/privacy"],
    )


def test_query_guard_requires_partition_filter_and_enforces_bytes_cap():
    cfg = load_gateway_config(OBS_CONFIG)
    pe = PolicyEngine(cfg)

    # Missing partition filter on request_activity_daily rejected
    sql_no_part = "SELECT provider_category, SUM(request_count) FROM request_activity_daily GROUP BY 1"
    with pytest.raises(QueryRejected) as exc_info:
        ast = analyze_sql_ast(sql_no_part, cfg.data_project, cfg.default_dataset)
        check_ast_and_policies(ast, cfg, pe, ["group:default/analytics"])
    assert exc_info.value.error_class == "missing_partition_filter"

    # With partition filter passes AST + policy, but huge bytes_processed fails dry-run cap
    sql_ok = "SELECT provider_category, SUM(request_count) FROM request_activity_daily WHERE observation_date >= DATE '2026-11-01' GROUP BY 1"
    ast_ok = analyze_sql_ast(sql_ok, cfg.data_project, cfg.default_dataset)
    check_ast_and_policies(ast_ok, cfg, pe, ["group:default/analytics"])

    with pytest.raises(QueryRejected) as cap_exc:
        check_dry_run(
            DryRunFacts(
                statement_type="SELECT",
                referenced_tables=[("acme-observatory", "obs_curated", "request_activity_daily")],
                referenced_routines=[],
                bytes_processed=20 * 2**30,  # 20 GiB > 5 GiB limit
            ),
            cfg,
            ast_facts=ast_ok,
        )
    assert cap_exc.value.error_class == "bytes_cap"


def test_authorized_view_upstream_dataset_allowed_only_via_approved_view():
    cfg = load_gateway_config(OBS_CONFIG)
    sql = "SELECT data_date, SAFE_DIVIDE(SUM(clicks), SUM(impressions)) FROM gsc_site_impressions_daily WHERE data_date >= '2026-11-01' GROUP BY 1"
    ast = analyze_sql_ast(sql, cfg.data_project, cfg.default_dataset)

    # A dry run lists the base tables behind the view, not the view itself. The upstream
    # obs_searchconsole table is permitted because the direct AST only touched obs_curated.
    check_dry_run(
        DryRunFacts(
            statement_type="SELECT",
            referenced_tables=[
                ("acme-observatory", "obs_searchconsole", "searchdata_site_impression"),
            ],
            referenced_routines=[],
            bytes_processed=1024,
        ),
        cfg,
        ast_facts=ast,
    )

    # Direct query to obs_searchconsole is STILL blocked!
    direct_sql = "SELECT * FROM `acme-observatory.obs_searchconsole.searchdata_site_impression`"
    direct_ast = analyze_sql_ast(direct_sql, cfg.data_project, cfg.default_dataset)
    with pytest.raises(QueryRejected) as exc_info:
        check_ast_and_policies(direct_ast, cfg, PolicyEngine(cfg), ["group:default/analytics"])
    assert exc_info.value.error_class == "outside_dataset"


def test_sql_fingerprint_clusters_same_shape_and_strips_literals():
    q1 = "SELECT page_path, SUM(granted_page_view_count) FROM granted_page_views_daily WHERE observation_date >= '2026-11-01' LIMIT 10"
    q2 = "select page_path, sum(granted_page_view_count) from granted_page_views_daily where observation_date >= '2026-12-01' limit 50"
    assert sql_fingerprint(q1) == sql_fingerprint(q2)
    assert len(sql_fingerprint(q1)) == 16
    assert classify_error("Unrecognized name: language at [1:20]") == "missing_column"


def test_semantic_synonym_lookup_and_skill_export():
    cfg = load_gateway_config(OBS_CONFIG)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))

    ctr = sem.get_metric_detail("click through rate")
    assert ctr is not None
    assert ctr["metric_id"] == "metric:observatory/organic_ctr"
    assert ctr["canonical_sql"] == "SAFE_DIVIDE(SUM(clicks), SUM(impressions))"
    assert ctr["concept"]["concept_id"] == "concept:observatory/search_performance"

    skill_md = sem.export_claude_skill()
    assert "metric:observatory/organic_ctr" in skill_md
    assert "SAFE_DIVIDE(SUM(clicks), SUM(impressions))" in skill_md
    assert "Never add `legacy_page_view_count`" in skill_md


def test_feedback_guard_validates_cloudevent_blocks_pii_and_rate_limits():
    cfg = load_gateway_config(OBS_CONFIG)
    schema = json.loads((SCHEMAS_DIR / "feedback.v1.schema.json").read_text(encoding="utf-8"))
    limiter = RateLimiter(max_per_hour=2)

    fb = build_feedback_event(
        config=cfg,
        rate_limiter=limiter,
        client="claude_ai",
        actor_id="a_1234567890abcdef",
        actor_groups=("group:default/editorial",),
        rid="abcdef123456",
        kind="data_gap",
        summary="Editorial needs browser language breakdown on granted_page_views_daily.",
        missing_entity="language",
        related_tables=["obs_curated.granted_page_views_daily"],
        now_monotonic=100.0,
    )
    jsonschema.validate(fb.cloudevent, schema)

    # Email blocked
    with pytest.raises(FeedbackRejected):
        build_feedback_event(
            config=cfg,
            rate_limiter=limiter,
            client="claude_ai",
            actor_id="a_1234567890abcdef",
            actor_groups=(),
            rid="",
            kind="data_gap",
            summary="Contact alice@example.com about missing column",
            now_monotonic=101.0,
        )

    # Table dump blocked
    with pytest.raises(FeedbackRejected):
        build_feedback_event(
            config=cfg,
            rate_limiter=limiter,
            client="claude_ai",
            actor_id="a_1234567890abcdef",
            actor_groups=(),
            rid="",
            kind="data_gap",
            summary="a | b | c | d | e | f",
            now_monotonic=102.0,
        )

    # 2nd valid succeeds, 3rd hits rate limit
    build_feedback_event(
        config=cfg,
        rate_limiter=limiter,
        client="claude_ai",
        actor_id="a_1234567890abcdef",
        actor_groups=(),
        rid="",
        kind="missing_metric",
        summary="Need canonical metric for engaged reader conversion rate.",
        now_monotonic=103.0,
    )
    with pytest.raises(FeedbackRejected):
        build_feedback_event(
            config=cfg,
            rate_limiter=limiter,
            client="claude_ai",
            actor_id="a_1234567890abcdef",
            actor_groups=(),
            rid="",
            kind="frustration",
            summary="Third submission inside the same hour should rate-limit.",
            now_monotonic=104.0,
        )


def test_auth_bearer_binds_each_key_to_its_groups():
    entries = parse_keys_json(
        json.dumps(
            {
                "claude_editorial": {"key": "secret-ed", "groups": ["group:default/editorial"]},
                "bot_default": "secret-bot",
            }
        ),
        default_groups=("group:default/analytics",),
    )
    ed = authenticate_headers({"authorization": "Bearer secret-ed"}, entries)
    assert ed is not None and ed.name == "claude_editorial" and ed.groups == ("group:default/editorial",)
    bot = authenticate_headers({"authorization": "Bearer secret-bot"}, entries)
    assert bot is not None and bot.name == "bot_default" and bot.groups == ("group:default/analytics",)
    assert "secret-ed" not in repr(ed)

    # Trusted-proxy headers never change identity or groups: static keys authenticate by Bearer token only.
    spoofed = authenticate_headers(
        {"authorization": "Bearer secret-bot", "x-mcp-actor": "someone", "x-mcp-groups": "group:default/privacy"},
        entries,
    )
    assert spoofed == bot
    for header in (None, "", "secret-bot", "Basic secret-bot", "Bearer secret-be", "Bearer secret-bot-x"):
        assert authenticate_headers({"authorization": header} if header is not None else {}, entries) is None


@pytest.mark.parametrize(
    "raw,match",
    [
        ("{not json", "not valid JSON"),
        ('["secret"]', "JSON object"),
        ('{"a": {"key": "k1", "groups": []}}', "non-empty list"),
        ('{"a": {"key": "k1", "groups": "group:default/editorial"}}', "non-empty list"),
        ('{"a": {"key": "k1", "groups": [""]}}', "non-empty list"),
        ('{"a": {"key": "k1", "groups": null}}', "non-empty list"),
        (json.dumps({"a": {"key": "k1", "groups": ["g" * 129]}}), "non-empty list"),
        (json.dumps({"n" * 65: "k1"}), "client names"),
        ('{"a": {"key": "k1", "group": ["group:default/editorial"]}}', "unknown fields"),
        ('{"a": "shared", "b": {"key": "shared", "groups": ["group:default/editorial"]}}', "same key"),
        ('{"a": "k1", "a": "k2"}', "repeats the name"),
        ('{"a": ""}', "empty, non-string"),
        ('{"a": "   "}', "empty, non-string"),
        ('{"a": " padded-key"}', "whitespace-padded key"),
        ('{"a": {"groups": ["group:default/editorial"]}}', "empty, non-string"),
        ('{"a": {"key": 123}}', "empty, non-string"),
        ('{"a": 123}', "key string or an object"),
        ('{"": "k1"}', "client names"),
    ],
)
def test_parse_keys_json_rejects_unenforceable_key_sets(raw, match):
    with pytest.raises(ValueError, match=match):
        parse_keys_json(raw, default_groups=("group:default/analytics",))


@pytest.mark.parametrize(
    "secret",
    [
        "line-one\nline-two-secret",   # interior newline: cannot travel in an HTTP header
        "secret\r\nX-Injected: 1",
        "two words-secret",            # interior space
        "tab\there-secret",
        "café-secret",            # non-ASCII
        "nul\x00-secret",
        "del\x7f-secret",
    ],
)
def test_parse_keys_json_rejects_keys_an_http_header_cannot_carry(secret):
    with pytest.raises(ValueError, match="'claude_ops'.*RFC 6750") as exc_info:
        parse_keys_json(json.dumps({"claude_ops": {"key": secret}}), default_groups=("group:default/analytics",))
    message = str(exc_info.value)
    assert secret not in message and "secret" not in message.replace("claude_ops", "")


def test_parse_keys_json_accepts_every_rfc6750_bearer_token_character():
    token = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/=="
    (entry,) = parse_keys_json(json.dumps({"a": token}), default_groups=("g",))
    assert authenticate_headers({"authorization": f"Bearer {token}"}, [entry]) == entry


def test_readme_documents_the_live_inbox_and_a_quickstart_zsh_can_run():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "coming next" not in readme
    assert all(text in readme for text in ("refdesk triage", "--latest", "--feedback-id", "--live-bq"))
    shell = readme.split("## Quickstart", 1)[1].split("```bash", 1)[1].split("```", 1)[0]
    # An unquoted `<` or `>` is a shell redirection, so a placeholder like <token> never reaches the command.
    assert not [t for t in shlex.shlex(shell, posix=True, punctuation_chars=True) if t and not t.strip("<>")]
    lines = shell.splitlines()
    serve = next(line for line in lines if "REFDESK_KEYS=" in line)
    smoke = next(line for line in lines if "REFDESK_KEY=" in line)
    assert "\"local-example-key\"" in serve and "REFDESK_KEY='local-example-key'" in smoke
    assert "second terminal" in lines[lines.index(smoke) - 1]


def test_the_homepage_gateway_yaml_loads_and_governs_as_advertised(tmp_path):
    landing = (ROOT / "site" / "src" / "pages" / "index.astro").read_text(encoding="utf-8")
    (literal,) = re.findall(r"const gatewayYaml = `(.*?)`;", landing, flags=re.S)
    path = tmp_path / "gateway.yaml"
    path.write_text(literal, encoding="utf-8")
    cfg = load_gateway_config(path)
    (table,) = cfg.tables
    assert table.fq_name == "acme-dwh.curated.orders_daily"
    engine = PolicyEngine(cfg)
    analytics, privacy, other = ("group:default/analytics",), ("group:default/analytics", "group:default/privacy"), ("group:default/sales",)
    assert engine.can_access_table(analytics, table).allowed
    assert not engine.can_access_table(other, table).allowed
    assert not engine.can_access_table((), table).allowed
    email_hash = next(c for c in table.columns if c.name == "buyer_email_hash")
    assert not engine.can_access_column(analytics, table, email_hash).allowed
    assert engine.can_access_column(privacy, table, email_hash).allowed
    semantic = SemanticEngine(cfg, engine)
    assert [m["name"] for m in semantic.list_metrics(analytics)] == ["conversion_rate"]
    assert semantic.list_metrics(other) == []


def test_security_policy_supports_the_running_release_series():
    from refdesk import __version__

    major, minor = __version__.split(".")[:2]
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert re.findall(r"The latest (\d+\.\d+)\.x release gets security fixes\.", text) == [f"{major}.{minor}"]


def test_release_version_and_pypi_install_agree_across_package_site_docs_and_release_workflow():
    from refdesk import __version__

    tag = f"v{__version__}"
    pin = f"refdesk=={__version__}"
    assert json.loads((ROOT / "site" / "package.json").read_text(encoding="utf-8"))["version"] == __version__
    landing = (ROOT / "site" / "src" / "pages" / "index.astro").read_text(encoding="utf-8")
    assert f'const version = "{__version__}";' in landing and "const tag = `v${version}`;" in landing
    assert "uv tool install refdesk=={version}" in landing and "pip install refdesk=={version}" in landing
    assert "git clone --branch {tag} " in landing
    docs = ROOT / "site" / "src" / "content" / "docs" / "docs"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for text in (readme, (docs / "getting-started.mdx").read_text(encoding="utf-8")):
        assert f"uv tool install {pin}\nrefdesk --version\n" in text and f"pip install {pin}" in text
        assert f"{pin} --hash=sha256:" in text and "pip install --require-hashes -r requirements.txt" in text
        # The Git tag stays as the source install, and the clone for the bundled examples and tests.
        assert f"uv tool install --from git+https://github.com/datatovalue/refdesk@{tag} refdesk" in text
        assert f"git clone --branch {tag} " in text and 'uv pip install --python .venv/bin/python -e ".[dev,eval]"' in text
        assert "not on PyPI" not in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"uv tool install {pin}" in changelog and f"pip install {pin}" in changelog
    assert f"_TAG={tag}" in (docs / "deploy-gcp.mdx").read_text(encoding="utf-8")
    # Every recipe pins exactly this PyPI release.
    pins = {}
    for path in (ROOT / "examples").rglob("*"):
        if path.is_file() and path.suffix in (".md", ".yml", ".yaml") and "node_modules" not in path.parts:
            text = path.read_text(encoding="utf-8")
            assert "not on PyPI" not in text, path
            for found in re.findall(r"refdesk==([^\s\"'`]+)", text):
                pins.setdefault(found, set()).add(path.relative_to(ROOT).as_posix())
    assert set(pins) == {__version__}, pins
    assert {"examples/archon-factory/README.md", "examples/archon-factory/github-required-check.yml",
            "examples/notify-shipped/README.md", "examples/notify-shipped/notify-shipped.yml"} <= pins[__version__]
    # The release workflow publishes only a tag that matches this version, to the project these docs install.
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert 'Path("src/refdesk/__init__.py")' in release and 'f"v{version}"' in release
    assert "url: https://pypi.org/p/refdesk\n" in release


def test_direct_idp_terraform_recipes_set_the_resource_their_host_check_needs():
    # Terraform admits only an explicit oauth_resource's host in REFDESK_ALLOWED_HOSTS, never one copied from the
    # audience (behind the Worker that host is the Worker's), so a direct-IdP recipe without one gets 421 on its host.
    text = (ROOT / "site" / "src" / "content" / "docs" / "docs" / "deploy-gcp.mdx").read_text(encoding="utf-8")
    section = text.split("\n## Per-user OAuth\n", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"```hcl\n(.*?)```", section, re.S)
    recipes = [block for block in blocks if re.search(r"^oauth_require_group_map\s+= true$", block, re.M)]
    assert len(recipes) == 2  # Entra ID and Okta
    for block in recipes:
        assert re.search(r'^oauth_resource\s+= "https://[^"]+"$', block, re.M), block


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_cli_version_flag_prints_the_package_version(capsys, flag):
    from refdesk import __version__
    from refdesk.cli import main

    with pytest.raises(SystemExit) as exc:
        main([flag])
    assert exc.value.code == 0
    assert capsys.readouterr().out == f"refdesk {__version__}\n" == "refdesk 0.3.3\n"


def test_docs_site_ships_crawl_share_and_not_found_settings():
    site = ROOT / "site"
    # Pagefind, Starlight, Astro, Tailwind and Expressive Code ship code in dist/, so their notices must too.
    scripts = json.loads((site / "package.json").read_text(encoding="utf-8"))["scripts"]
    assert scripts["postbuild"] == "node scripts/write-third-party-licenses.mjs"
    notices = (site / "scripts" / "write-third-party-licenses.mjs").read_text(encoding="utf-8")
    for pkg in ('"pagefind"', '"@astrojs/starlight"', '"astro"', '"tailwindcss"', "THIRD_PARTY_LICENSES.txt", '"pagefind/LICENSE"'):
        assert pkg in notices, pkg
    robots = (site / "public" / "robots.txt").read_text(encoding="utf-8")
    assert "Sitemap: https://refdesk.dev/sitemap-index.xml" in robots
    assert (site / "public" / "og.png").read_bytes()[16:24] == (1200).to_bytes(4, "big") + (630).to_bytes(4, "big")
    wrangler = json.loads((site / "wrangler.jsonc").read_text(encoding="utf-8"))
    assert wrangler["assets"]["not_found_handling"] == "404-page"
    assert wrangler["preview_urls"] is False and wrangler["workers_dev"] is False
    assert '<meta name="robots" content="noindex" />' in (site / "src" / "pages" / "404.astro").read_text(encoding="utf-8")
    landing = (site / "src" / "pages" / "index.astro").read_text(encoding="utf-8")
    for tag in ('rel="canonical" href="https://refdesk.dev/"', 'content="https://refdesk.dev/og.png"', 'content="summary_large_image"'):
        assert tag in landing
    astro = (site / "astro.config.mjs").read_text(encoding="utf-8")
    assert "disable404Route: true" in astro and "https://refdesk.dev/og.png" in astro
    assert '"docs/connect"' in astro and (site / "src" / "content" / "docs" / "docs" / "connect.mdx").is_file()
    llms = (site / "src" / "pages" / "llms.txt.ts").read_text(encoding="utf-8")
    assert 'getCollection("docs")' in llms and '"https://refdesk.dev"' in llms
    for doc_file in (site / "src" / "content" / "docs" / "docs").glob("*.mdx"):
        slug = "docs" if doc_file.stem == "index" else f"docs/{doc_file.stem}"
        assert f'"{slug}"' in llms, slug
    for schema in ("telemetry", "feedback", "ticket", "spec", "shipped"):
        assert f'"{schema}.v1.schema.json"' in llms, schema


def test_dockerfile_pins_its_base_and_runs_as_a_dedicated_user():
    lines = (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert re.fullmatch(r"FROM python:3\.12-slim@sha256:[0-9a-f]{64}", lines[0])
    assert 'org.opencontainers.image.source="https://github.com/datatovalue/refdesk"' in "\n".join(lines)
    users = [line.split()[1] for line in lines if line.startswith("USER ")]
    assert users == ["refdesk"]  # set once, after the root-owned install
    assert lines.index("USER refdesk") > max(i for i, line in enumerate(lines) if line.startswith(("RUN ", "COPY ")))
    ignored = set((ROOT / ".dockerignore").read_text(encoding="utf-8").split())
    assert {".git", ".github/", "tests/", "evals/", ".eval-runs/", "scripts/", "**/*.tfvars", "**/.env"} <= ignored
    # A local `docker build` copies the estate into the image: keep keys and .env files out, as Cloud Build does.
    assert {"**/keys.json", "**/*.key.json", "**/.env.*"} <= ignored


@pytest.mark.parametrize("bad_max_rows", ["true", "2.9", "0", "'500'"])
def test_load_gateway_config_rejects_non_integer_max_rows(tmp_path, bad_max_rows):
    base = (ROOT / "examples" / "standalone" / "gateway.yaml").read_text(encoding="utf-8")
    mutated = re.sub(r"max_rows:\s*\d+", f"max_rows: {bad_max_rows}", base, count=1)
    assert mutated != base
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(mutated, encoding="utf-8")
    with pytest.raises(ValueError, match="max_rows"):
        load_gateway_config(cfg_path)


def test_a_mistyped_cost_cap_fails_the_load_instead_of_keeping_the_10_gib_default(tmp_path):
    path = _standalone_edited(tmp_path, lambda doc: doc["bigquery"]["limits"].update(
        {"max_bytes_billed_gb": 1}) or doc["bigquery"]["limits"].pop("max_bytes_billed_gib"))
    with pytest.raises(ValueError, match=r"Unknown `bigquery\.limits` keys: \['max_bytes_billed_gb'\]") as exc:
        load_gateway_config(path)
    assert "`max_bytes_billed_gb` -> `max_bytes_billed_gib`" in str(exc.value)


def _blank(path: tuple[str, ...]):
    def edit(doc):
        node = doc
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = None
    return edit


def _drop(path: tuple[str, ...]):
    def edit(doc):
        node = doc
        for part in path[:-1]:
            node = node[part]
        node.pop(path[-1], None)
    return edit


@pytest.mark.parametrize(("path", "where"), [
    (("bigquery",), "bigquery"),
    (("bigquery", "limits"), "bigquery.limits"),
    (("server",), "server"),
    (("feedback",), "feedback"),
    (("telemetry",), "telemetry"),
    (("auth",), "auth"),
])
def test_a_blanked_section_fails_the_load_instead_of_switching_its_defaults_back_on(tmp_path, path, where):
    """`limits:` with nothing under it would otherwise mean a 10 GiB cap and no span or request limit, and a
    blank `server:` would re-enable `run_query`; only leaving the section out means "use the defaults"."""
    with pytest.raises(ValueError, match=rf"^`{re.escape(where)}` must be a mapping \(got None\)"):
        load_gateway_config(_standalone_edited(tmp_path, _blank(path)))


@pytest.mark.parametrize("path", [("bigquery", "limits"), ("server",), ("feedback",), ("telemetry",), ("auth",)])
def test_an_omitted_optional_section_still_loads_with_its_defaults(tmp_path, path):
    cfg = load_gateway_config(_standalone_edited(tmp_path, _drop(path)))
    if path == ("bigquery", "limits"):
        assert (cfg.limits.max_bytes_billed, cfg.limits.max_rows) == (10 * 2**30, 1000)
    if path == ("server",):
        assert cfg.disable_run_query is False


def _put(path: tuple, key: str):
    def edit(doc):
        node = doc
        for part in path:
            node = node.setdefault(part, {}) if isinstance(part, str) else node[part]
        node[key] = 1
    return edit


@pytest.mark.parametrize(("path", "key", "where"), [
    ((), "bigqeury", "gateway.yaml"),
    ((), "feedbacks", "gateway.yaml"),
    (("server",), "disable_run_querry", "server"),
    (("bigquery",), "strict_flat_schemas", "bigquery"),
    (("bigquery", "limits"), "max_rows_per_query", "bigquery.limits"),
    (("bigquery", "limits"), "result_cache_seconds", "bigquery.limits"),
    (("auth",), "default_group", "auth"),
    (("telemetry",), "log_refused_sqls", "telemetry"),
    (("feedback",), "enable", "feedback"),
    (("triage",), "max_bytes_billed_gb", "triage"),
    (("demand",), "issue_repository", "demand"),
    (("whats_new",), "max_age", "whats_new"),
    (("tables", 0), "partition_column", r"tables\[1\]"),
    (("tables", 0, "columns", 4), "personal", r"tables\[1\]\.columns\[5\]"),
    (("metrics", 0), "sql_expression", r"metrics\[1\]"),
    (("policies", 1), "unless_group", r"policies\[2\]"),
])
def test_unknown_gateway_keys_fail_the_load_naming_their_section(tmp_path, path, key, where):
    with pytest.raises(ValueError, match=rf"Unknown `{where}` keys: \['{key}'\]"):
        load_gateway_config(_standalone_edited(tmp_path, _put(path, key)))


@pytest.mark.parametrize(("section", "extra", "where"), [
    ("concepts", [{"title": "Order", "descriptoin": "x"}], r"concepts\[1\]"),
    ("bigquery", {"allowed_datasets": [{"project": "acme-dwh", "dataset": "curated", "region": "EU"}]},
     r"bigquery\.allowed_datasets\[1\]"),
])
def test_unknown_keys_in_list_entries_fail_the_load(tmp_path, section, extra, where):
    def edit(doc):
        if section == "bigquery":
            doc["bigquery"].update(extra)
        else:
            doc[section] = extra
    with pytest.raises(ValueError, match=rf"Unknown `{where}` keys"):
        load_gateway_config(_standalone_edited(tmp_path, edit))


def test_stringline_section_rejects_unknown_keys(tmp_path):
    root = tmp_path / "acme"
    shutil.copytree(ROOT / "examples" / "acme-commerce", root)
    gateway = root / "gateway.yaml"
    gateway.write_text(gateway.read_text(encoding="utf-8").replace(
        'estate_dir: "."', 'estate_dir: "."\n  dataset_maps: {}'), encoding="utf-8")
    with pytest.raises(ValueError, match=r"Unknown `stringline` keys: \['dataset_maps'\]"):
        load_gateway_config(gateway)


def test_every_shipped_gateway_yaml_uses_only_known_keys(tmp_path):
    # Only the directories the repo ships: an operator's own `estate/gateway.yaml` (deploy guide) is not ours to load.
    configs = sorted(p for top in ("examples", "tests/fixtures", "evals") for p in (ROOT / top).rglob("gateway*.yaml")
                     if not {"node_modules", ".venv", "dist"} & set(p.parts))
    assert {p.relative_to(ROOT).as_posix() for p in configs} >= {
        "examples/standalone/gateway.yaml", "examples/acme-commerce/gateway.yaml", "evals/estate/gateway.yaml",
        "tests/fixtures/acme-observatory/gateway.yaml",
    }
    for path in configs:
        load_gateway_config(path)
    landing = (ROOT / "site" / "src" / "pages" / "index.astro").read_text(encoding="utf-8")
    (literal,) = re.findall(r"const gatewayYaml = `(.*?)`;", landing, flags=re.S)
    (tmp_path / "gateway.yaml").write_text(literal, encoding="utf-8")
    load_gateway_config(tmp_path / "gateway.yaml")


def test_inspect_prints_the_effective_limits(tmp_path, capsys):
    from refdesk.cli import main

    def inspect(path) -> dict:
        with pytest.raises(SystemExit) as exc:
            main(["inspect", "--config", str(path)])
        assert exc.value.code == 0
        return json.loads(capsys.readouterr().out)["effective_limits"]

    assert inspect(STANDALONE_CONFIG) == {
        "max_bytes_billed_gib": 10.0, "max_bytes_billed": 10 * 2**30, "max_dry_run_bytes": None,
        "max_rows": 1000, "default_rows": 200, "query_timeout_s": 60.0, "max_sql_chars": 100_000,
        "result_cache_s": 300, "max_partition_span_days": None, "actor_requests_per_minute": None,
        "strict_flat_schema": False, "disable_run_query": False,
    }
    tuned = _standalone_edited(tmp_path, lambda doc: (
        doc["bigquery"]["limits"].update(max_bytes_billed_gib=0.5, max_dry_run_bytes=2**28, max_rows=50,
                                         result_cache_s=0, max_partition_span_days=31, actor_requests_per_minute=20),
        doc["bigquery"].update(strict_flat_schema=True), doc["server"].update(disable_run_query=True)))
    assert inspect(tuned) == {
        "max_bytes_billed_gib": 0.5, "max_bytes_billed": 2**29, "max_dry_run_bytes": 2**28,
        "max_rows": 50, "default_rows": 50, "query_timeout_s": 60.0, "max_sql_chars": 100_000,
        "result_cache_s": 0, "max_partition_span_days": 31, "actor_requests_per_minute": 20,
        "strict_flat_schema": True, "disable_run_query": True,
    }


def test_gcloudignore_keeps_connector_keys_out_of_the_cloud_build_upload(tmp_path):
    # gcloud reads .gcloudignore with .gitignore syntax and then ignores .gitignore, so check it with git's matcher.
    import subprocess

    (tmp_path / ".gitignore").write_text((ROOT / ".gcloudignore").read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    candidates = [
        "keys.json", "terraform/keys.json", "estate/keys.json", "examples/acme-commerce/keys.json",
        "refdesk.key.json", "terraform/prod.key.json", ".env", "terraform/.env.local",
        "Dockerfile", "cloudbuild.yaml", "pyproject.toml", "src/refdesk/cli.py", "estate/gateway.yaml",
        "examples/acme-commerce/gateway.yaml", "terraform/main.tf",
    ]
    result = subprocess.run(["git", "-C", str(tmp_path), "check-ignore", "--no-index", "--stdin"],
                            input="\n".join(candidates), capture_output=True, text=True, check=False)
    assert set(result.stdout.split()) == set(candidates[:8])
    assert {"keys.json", "*.key.json"} <= set((ROOT / ".gitignore").read_text(encoding="utf-8").split())


DEPLOY_GUIDE = ROOT / "site" / "src" / "content" / "docs" / "docs" / "deploy-gcp.mdx"


def test_deploy_guide_stages_connector_keys_in_a_private_unique_temp_file():
    # A fixed /tmp name can be pre-created or shared by two rollouts; mktemp makes a new 0600 file each time.
    guide = DEPLOY_GUIDE.read_text(encoding="utf-8")
    for line in ('KEYS_FILE="$(mktemp)"', '${EDITOR:-vi} "$KEYS_FILE" && test -s "$KEYS_FILE" &&',
                 '--data-file="$KEYS_FILE"', 'rm -f "$KEYS_FILE"'):
        assert line in guide
    assert "/tmp/refdesk-keys.json" not in guide and "umask" not in guide


_FAKE_EDITORS = {
    "vi": 'printf \'{"acme": {"key": "k"}}\' > "$1"',  # EDITOR unset
    "code": '[ "$1" = --wait ] && shift; printf \'{"acme": {"key": "k"}}\' > "$1"',  # EDITOR='code --wait'
    "quit-unsaved": "exit 0",
    "crash": 'printf \'{"acme": \' > "$1"; exit 1',
}


@pytest.mark.parametrize(("editor", "uploaded"), [
    (None, True), ("code --wait", True), ("quit-unsaved", False), ("crash", False),
])
def test_deploy_guide_uploads_connector_keys_only_after_a_clean_edit_and_always_deletes_them(tmp_path, editor, uploaded):
    """The guide's own snippet, run by bash with stand-in editors and gcloud: an unset EDITOR falls back to vi, an
    EDITOR with arguments works, an empty or failed edit uploads nothing, and the keys file never outlives it."""
    import os
    import subprocess

    guide = DEPLOY_GUIDE.read_text(encoding="utf-8")
    snippet = re.search(r'```bash\n(KEYS_FILE="\$\(mktemp\)".*?)```', guide, re.S).group(1)
    bin_dir, temp_dir, log = tmp_path / "bin", tmp_path / "tmp", tmp_path / "gcloud.log"
    bin_dir.mkdir()
    temp_dir.mkdir()
    stand_ins = {
        **_FAKE_EDITORS,
        # Logs its arguments, then the file its last one (--data-file) names.
        "gcloud": f'printf "%s\\n" "$@" > {shlex.quote(str(log))}; for a; do :; done; cat "${{a#--data-file=}}" >> {shlex.quote(str(log))}',
        # The real mktemp, in a directory this test can inspect (macOS's ignores TMPDIR).
        "mktemp": f'exec /usr/bin/mktemp {shlex.quote(str(temp_dir))}/tmp.XXXXXXXX',
    }
    for name, body in stand_ins.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    env = {"PATH": f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin"}
    if editor:
        env["EDITOR"] = editor
    subprocess.run(["bash", "-c", snippet], env=env, check=False, capture_output=True, timeout=30)
    assert log.exists() is uploaded
    if uploaded:
        assert re.fullmatch(rf'secrets\nversions\nadd\nrefdesk-keys\n--project=acme-analytics-mcp\n'
                            rf'--data-file={re.escape(str(temp_dir))}/tmp\.\w+\n{{"acme": {{"key": "k"}}}}',
                            log.read_text(encoding="utf-8"))
    assert list(temp_dir.iterdir()) == []


def _standalone_with(tmp_path: Path, **sections) -> Path:
    doc = yaml.safe_load(STANDALONE_CONFIG.read_text(encoding="utf-8"))
    doc.update(sections)
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


def test_demand_settings_default_safely_and_every_example_loads():
    for example in ("standalone", "acme-commerce", "acme-observatory"):
        estate = OBS_CONFIG.parent if example == "acme-observatory" else ROOT / "examples" / example
        cfg = load_gateway_config(estate / "gateway.yaml")
        expected_identity = "email" if example == "acme-observatory" else "hashed"
        assert cfg.feedback.requester_identity == expected_identity
        if example == "acme-commerce":  # the sample estate configures the demand loop and ships a shipped.yaml
            assert cfg.demand == DemandConfig(issue_repo="acme/commerce-estate", allow_expose_columns=("discount_code",))
            assert cfg.shipped
            continue
        assert cfg.demand == DemandConfig()
        assert (cfg.demand.issue_repo, cfg.demand.auto_factory_ready) == ("", False)
        assert cfg.demand.tier_a_change_types == ("expose_existing_column", "add_canonical_metric")
        if example == "acme-observatory":
            assert cfg.shipped
        else:
            assert cfg.shipped == ()


def test_demand_and_requester_identity_load_without_changing_the_config_digest(tmp_path: Path):
    digest = load_gateway_config(STANDALONE_CONFIG).config_digest
    cfg = load_gateway_config(_standalone_with(
        tmp_path,
        feedback={"requester_identity": "email"},
        demand={
            "issue_repo": "acme/data-requests", "auto_factory_ready": True,
            "tier_a_change_types": ["expose_existing_column"], "allow_expose_columns": ["discount_code", "discount_code"],
        },
        whats_new={"max_age_days": 30, "max_entries": 3},
    ))
    assert cfg.feedback.requester_identity == "email"
    assert cfg.demand == DemandConfig("acme/data-requests", True, ("expose_existing_column",), ("discount_code",))
    assert cfg.config_digest == digest
    assert load_gateway_config(_standalone_with(tmp_path, demand={"issue_repo": None, "tier_a_change_types": None})).demand == (
        DemandConfig(tier_a_change_types=())
    )


@pytest.mark.parametrize(("demand", "match"), [
    ("acme/data-requests", "`demand` must be a mapping"),
    ({"issue_repository": "acme/data"}, "Unknown `demand` keys"),
    ({"labels": ["x"]}, "Unknown `demand` keys"),
    ({"issue_repo": "acme"}, "issue_repo"),
    ({"issue_repo": "acme/data/requests"}, "issue_repo"),
    ({"issue_repo": "../.."}, "issue_repo"),
    ({"issue_repo": "acme/.."}, "issue_repo"),
    ({"issue_repo": "https://github.com/acme/data"}, "issue_repo"),
    ({"issue_repo": "acme/data\n"}, "issue_repo"),
    ({"issue_repo": "acme/da ta"}, "issue_repo"),
    ({"issue_repo": 12}, "issue_repo"),
    ({"auto_factory_ready": "yes"}, "auto_factory_ready"),
    ({"auto_factory_ready": 1}, "auto_factory_ready"),
    ({"tier_a_change_types": ["materialize_recurring_query"]}, "materialize_recurring_query is always Tier B"),
    ({"tier_a_change_types": ["expose_existing_column", "drop_table"]}, "tier_a_change_types"),
    ({"tier_a_change_types": "expose_existing_column"}, "tier_a_change_types"),
    ({"allow_expose_columns": ["discount-code"]}, "allow_expose_columns"),
    ({"allow_expose_columns": ["1st_order"]}, "allow_expose_columns"),
    ({"allow_expose_columns": ["orders.discount_code"]}, "allow_expose_columns"),
    ({"allow_expose_columns": ["discount_code\n"]}, "allow_expose_columns"),
    ({"allow_expose_columns": ["a" * 301]}, "allow_expose_columns"),
    ({"allow_expose_columns": [7]}, "allow_expose_columns"),
])
def test_demand_settings_fail_closed(tmp_path: Path, demand, match):
    with pytest.raises(ValueError, match=match):
        load_gateway_config(_standalone_with(tmp_path, demand=demand))


@pytest.mark.parametrize("mode", ["", "Email", "raw", "hash", None, True])
def test_requester_identity_rejects_unknown_modes(tmp_path: Path, mode):
    with pytest.raises(ValueError, match="requester_identity"):
        FeedbackConfig(requester_identity=mode)
    with pytest.raises(ValueError, match="requester_identity"):
        load_gateway_config(_standalone_with(tmp_path, feedback={"requester_identity": mode}))


@pytest.mark.parametrize("mode", ["none", "raw", "", None])
def test_actor_id_mode_supports_only_hashed_at_load(tmp_path: Path, mode):
    with pytest.raises(ValueError, match="actor_id_mode"):
        load_gateway_config(_standalone_with(tmp_path, telemetry={"actor_id_mode": mode}))
    assert load_gateway_config(_standalone_with(tmp_path, telemetry={"actor_id_mode": "hashed"})).telemetry.actor_id_mode == "hashed"


# --- Strict gateway booleans ---------------------------------------------------------------------------------------

GATEWAY_BOOLEANS = [
    ("feedback", "enabled", True),
    ("telemetry", "enabled", True),
    ("telemetry", "log_refused_sql", False),
    ("telemetry", "log_sql_fingerprint", True),
    ("auth", "allow_static_keys_with_oauth", False),
]


def _standalone_edited(tmp_path: Path, edit) -> Path:
    doc = yaml.safe_load(STANDALONE_CONFIG.read_text(encoding="utf-8"))
    edit(doc)
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


@pytest.mark.parametrize(("section", "key", "default"), GATEWAY_BOOLEANS)
@pytest.mark.parametrize("bad", ["false", "true", "no", 0, 1, None, [], {}, 1.0])
def test_gateway_booleans_accept_only_yaml_booleans(tmp_path, section, key, default, bad):
    path = _standalone_edited(tmp_path, lambda doc: doc.update({section: {**(doc.get(section) or {}), key: bad}}))
    with pytest.raises(ValueError, match=rf"`{section}\.{key}` must be true or false"):
        load_gateway_config(path)


@pytest.mark.parametrize(("section", "key", "default"), GATEWAY_BOOLEANS)
def test_gateway_booleans_keep_true_false_and_default_only_when_omitted(tmp_path, section, key, default):
    def read(cfg):
        return getattr(cfg, key) if section == "auth" else getattr(getattr(cfg, section), key)

    for value in (True, False):
        path = _standalone_edited(tmp_path, lambda doc: doc.update({section: {**(doc.get(section) or {}), key: value}}))
        assert read(load_gateway_config(path)) is value
    omitted = _standalone_edited(tmp_path, lambda doc: (doc.get(section) or {}).pop(key, None))
    assert read(load_gateway_config(omitted)) is default


@pytest.mark.parametrize("section", ["feedback", "telemetry", "auth"])
@pytest.mark.parametrize("bad", [None, False, "off", ["enabled"], 0])
def test_a_present_non_mapping_section_fails_the_load(tmp_path, section, bad):
    # `feedback: null` failed the 0.2.0 load too; it must not quietly turn collection on with the defaults.
    with pytest.raises(ValueError, match=rf"`{section}` must be a mapping"):
        load_gateway_config(_standalone_edited(tmp_path, lambda doc: doc.update({section: bad})))


@pytest.mark.parametrize("section", ["feedback", "telemetry", "auth"])
@pytest.mark.parametrize("edit", ["omitted", "empty"])
def test_an_omitted_or_empty_section_is_all_defaults(tmp_path, section, edit):
    def change(doc):
        if edit == "omitted":
            doc.pop(section, None)
        else:
            doc[section] = {}

    cfg = load_gateway_config(_standalone_edited(tmp_path, change))
    assert cfg.feedback.enabled is True and cfg.telemetry.log_refused_sql is False
    assert cfg.allow_static_keys_with_oauth is False


def test_table_require_partition_filter_is_strict(tmp_path):
    def set_flag(value):
        return lambda doc: doc["tables"][0].update(require_partition_filter=value)

    for bad in ("false", "true", 0, 1, None):
        with pytest.raises(ValueError, match=r"`tables\[1\]\.require_partition_filter` must be true or false"):
            load_gateway_config(_standalone_edited(tmp_path, set_flag(bad)))
    for value in (True, False):
        assert load_gateway_config(_standalone_edited(tmp_path, set_flag(value))).tables[0].require_partition_filter is value
    omitted = _standalone_edited(tmp_path, lambda doc: doc["tables"][0].pop("require_partition_filter", None))
    assert load_gateway_config(omitted).tables[0].require_partition_filter is False


def _acme_with_partition_flag(tmp_path: Path, value: str | None) -> Path:
    root = tmp_path / "acme"
    shutil.copytree(ROOT / "examples/acme-commerce", root)
    contract = root / "contracts/commerce/orders_daily.odcs.yaml"
    line = '  - {property: requirePartitionFilter, value: "true", vendor: acme}\n'
    text = contract.read_text(encoding="utf-8")
    assert text.count(line) == 1
    replacement = "" if value is None else f"  - {{property: requirePartitionFilter, value: {value}, vendor: acme}}\n"
    contract.write_text(text.replace(line, replacement), encoding="utf-8")
    return root / "gateway.yaml"


def _orders_daily(cfg):
    return next(t for t in cfg.tables if t.table == "orders_daily")


@pytest.mark.parametrize(("value", "expected"), [
    ('"true"', True), ('"false"', False), ("true", True), ("false", False), ('"TRUE"', True), ('"False"', False),
    (None, False),
])
def test_odcs_require_partition_filter_keeps_strings_and_booleans(tmp_path, value, expected):
    assert _orders_daily(load_gateway_config(_acme_with_partition_flag(tmp_path, value))).require_partition_filter is expected


@pytest.mark.parametrize("value", ['"yes"', '"ture"', "1", "0", "null", '""', '" true"', "[true]"])
def test_odcs_require_partition_filter_rejects_any_other_value(tmp_path, value):
    with pytest.raises(ValueError, match=r"orders_daily\.odcs\.yaml.*requirePartitionFilter"):
        load_gateway_config(_acme_with_partition_flag(tmp_path, value))


# --- Static keys alongside OAuth, proxy trust ----------------------------------------------------------------------


def test_static_keys_with_oauth_is_a_reviewed_config_field(tmp_path):
    from refdesk import spec as spec_mod

    assert "allow_static_keys_with_oauth" in spec_mod._CONFIG_FIELDS
    base = load_gateway_config(STANDALONE_CONFIG)
    head = load_gateway_config(_standalone_edited(tmp_path, lambda doc: doc.update({"auth": {"allow_static_keys_with_oauth": True}})))
    assert head.allow_static_keys_with_oauth is True
    reasons = spec_mod._semantic_diff({}, base, head, None)
    assert "changed:allow_static_keys_with_oauth" in reasons


def test_serve_trusts_forwarded_headers_from_loopback_unless_configured(monkeypatch):
    import argparse

    import uvicorn

    from refdesk import cli

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.setattr("refdesk.server.build_asgi_app", lambda cfg: (object(), None))
    args = argparse.Namespace(config=str(STANDALONE_CONFIG), host="127.0.0.1", port=8080)
    monkeypatch.delenv("REFDESK_FORWARDED_ALLOW_IPS", raising=False)
    cli.cmd_serve(args)
    monkeypatch.setenv("REFDESK_FORWARDED_ALLOW_IPS", "10.0.0.0/8")
    cli.cmd_serve(args)
    assert [(call["proxy_headers"], call["forwarded_allow_ips"]) for call in calls] == [(True, "127.0.0.1"), (True, "10.0.0.0/8")]


@pytest.mark.parametrize(("env", "expected"), [
    ({}, ["--port", "8080", "--forwarded-allow-ips", "*"]),
    ({"PORT": "9000", "REFDESK_FORWARDED_ALLOW_IPS": "169.254.1.1, 10.0.0.0/8"},
     ["--port", "9000", "--forwarded-allow-ips", "169.254.1.1, 10.0.0.0/8"]),
])
def test_dockerfile_cmd_quotes_its_expansions(tmp_path, env, expected):
    import os
    import subprocess

    (tmp_path / "a-file-a-glob-would-match").write_text("", encoding="utf-8")
    cmd = next(line for line in (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines() if line.startswith("CMD "))
    script = cmd.removeprefix("CMD ").replace("exec uvicorn", "printf '%s\\n'", 1)
    clean = {k: v for k, v in os.environ.items() if k not in ("PORT", "REFDESK_FORWARDED_ALLOW_IPS")}
    argv = subprocess.run(
        ["/bin/sh", "-c", script], cwd=tmp_path, env={**clean, **env}, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert argv[argv.index("--port"):argv.index("--port") + 2] == expected[:2]
    assert argv[argv.index("--forwarded-allow-ips"):] == expected[2:]
    assert "--proxy-headers" in argv
