"""Tests for `server.covers`: validation, tool descriptions, instructions, skills, and `refdesk inspect` hints."""
from __future__ import annotations

import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from mcp.extensions.skills.catalog import SkillCatalog
from starlette.testclient import TestClient

from refdesk import cli
from refdesk.config import ColumnSpec, GatewayConfig, MetricSpec, PolicyRule, TableSpec, load_gateway_config
from refdesk.policy import PolicyEngine
from refdesk.semantic import SemanticEngine
from refdesk.server import build_asgi_app, create_mcp_server
from test_mcp_contract import ACME, ACME_CONFIG, GATEWAY_KEYS_JSON, MAX_DESCRIPTION_CHARS, MODERN, HttpWire
from test_server_and_triage import FakeBQClient

COVERS_SAMPLE = "Acme's orders, repairs, stock and ads"
ENTRY_TOOLS = {"list_tables", "list_metrics", "get_metric"}
MARKETING, ANALYTICS = "group:default/marketing", "group:default/analytics"


def _write_acme_copy(tmp_path: Path, *, covers: object = ..., omit_covers: bool = False) -> Path:
    dest = tmp_path / "estate"
    shutil.copytree(ACME_CONFIG.parent, dest)
    gw = dest / "gateway.yaml"
    doc = yaml.safe_load(gw.read_text(encoding="utf-8"))
    if omit_covers:
        doc.setdefault("server", {}).pop("covers", None)
    elif covers is not ...:
        doc.setdefault("server", {})["covers"] = covers
    gw.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return gw


def _tools_list(config: GatewayConfig) -> tuple[bytes, dict[str, dict]]:
    app, _ = build_asgi_app(config, bq_client=FakeBQClient(), keys_json=GATEWAY_KEYS_JSON)
    with TestClient(app) as client:
        reply = HttpWire(client, MODERN).send("tools/list", {})
    assert reply.status == 200
    tools = {t["name"]: t for t in reply.message["result"]["tools"]}
    return reply.raw, tools


def test_unset_covers_is_byte_for_byte_identical_across_all_surfaces(tmp_path):
    """Must-not-change: when `server.covers` is omitted or null, nothing changes byte for byte."""
    base_cfg = load_gateway_config(_write_acme_copy(tmp_path / "omit", omit_covers=True))
    null_cfg = load_gateway_config(_write_acme_copy(tmp_path / "null", covers=None))

    assert base_cfg.covers == ""
    assert null_cfg.covers == ""

    raw_base, tools_base = _tools_list(base_cfg)
    raw_null, tools_null = _tools_list(null_cfg)
    assert raw_base == raw_null
    for name, tool in tools_base.items():
        assert len(tool["description"]) < MAX_DESCRIPTION_CHARS, (name, len(tool["description"]))

    sem_base = SemanticEngine(base_cfg, PolicyEngine(base_cfg))
    sem_null = SemanticEngine(null_cfg, PolicyEngine(null_cfg))
    assert sem_base.build_server_instructions() == sem_null.build_server_instructions()
    assert "Covers:" not in sem_base.build_server_instructions()
    assert sem_base.export_claude_skill() == sem_null.export_claude_skill()
    assert sem_base.skill_description() == sem_null.skill_description()
    b_base, b_null = sem_base.build_skill_bundle(), sem_null.build_skill_bundle()
    assert b_base is not None and b_null is not None
    c_base, c_null = SkillCatalog(b_base), SkillCatalog(b_null)
    assert c_base.files == c_null.files
    assert c_base.skills == c_null.skills


def test_covers_prefixes_only_entry_tools_and_preserves_other_tools_byte_for_byte():
    base_cfg = replace(ACME, shipped=())
    covered_cfg = replace(base_cfg, covers=COVERS_SAMPLE)

    _, base_tools = _tools_list(base_cfg)
    _, covered_tools = _tools_list(covered_cfg)
    assert set(base_tools) == set(covered_tools)

    for name in base_tools:
        base_desc = base_tools[name]["description"]
        cov_desc = covered_tools[name]["description"]
        assert "\n" not in cov_desc, name
        if name in ENTRY_TOOLS:
            assert cov_desc.startswith(f"{COVERS_SAMPLE}. "), (name, cov_desc)
            assert cov_desc.endswith(base_desc), (name, cov_desc)
            low = cov_desc.lower()
            assert "how the business is doing" in low, (name, cov_desc)
            assert "not named" in low, (name, cov_desc)
            assert "claim" in low and "before writing it down" in low, (name, cov_desc)
            # Built-in suffix remains under the 250-char limit; covers adds one bounded prefix.
            assert len(base_desc) < MAX_DESCRIPTION_CHARS
        else:
            assert cov_desc == base_desc, (name, cov_desc)


def test_covers_trailing_period_does_not_double_dot():
    cfg = replace(ACME, shipped=(), covers=f"{COVERS_SAMPLE}.")
    _, tools = _tools_list(cfg)
    desc = tools["list_tables"]["description"]
    assert desc.startswith(f"{COVERS_SAMPLE}. ")
    assert ".." not in desc


def test_covers_appears_in_server_instructions_and_generated_skills():
    cfg = replace(ACME, shipped=(), covers=COVERS_SAMPLE)
    sem = SemanticEngine(cfg, PolicyEngine(cfg))

    instructions = sem.build_server_instructions()
    assert COVERS_SAMPLE in instructions
    assert "before writing it down" in instructions.lower()

    exported = sem.export_claude_skill()
    assert COVERS_SAMPLE in exported
    assert "before writing it down" in exported.lower()

    served_desc = sem.skill_description()
    assert COVERS_SAMPLE in served_desc
    assert "before writing it down" in served_desc.lower()

    bundle = sem.build_skill_bundle()
    assert bundle is not None
    skill_md = SkillCatalog(bundle).files[f"{bundle.name}/SKILL.md"]
    assert COVERS_SAMPLE in skill_md
    assert "before writing it down" in skill_md.lower()

    # Ampersands or special frontmatter characters in covers still pass skill frontmatter checks at server boot.
    amp_cfg = replace(cfg, covers="Acme's orders, ads & shops")
    create_mcp_server(amp_cfg, bq_client=FakeBQClient())


@pytest.mark.parametrize(
    ("bad_value", "expected_fragment"),
    [
        ("Line one\nLine two", "single line"),
        ("Line one\rLine two", "single line"),
        ("Line one\u2028Line two", "single line"),
        ("Line one\u2029Line two", "single line"),
        ("Orders\tand ads", "control"),
        ("Orders\x00and ads", "control"),
        ("Orders\x1band ads", "control"),
        ("Orders\u200band ads", "control"),
        ("Orders\u202eand ads", "control"),
        ("a" * 121, "120"),
        ("\U0001f4ca" * 21, "240 bytes"),  # 21 characters, 252 bytes escaped
        ("\u754c" * 41, "240 bytes"),
        ("\U0001f4ca" * 120, "240 bytes"),
        ("\u3164", "invisible"),  # Hangul filler
        ("\u115f" * 120, "invisible"),
        ("\u034f", "invisible"),  # combining grapheme joiner
        ("Acme\u3164orders", "invisible"),
        ("\ufe0f", "visible text"),  # a variation selector alone
        ("\u200d\u200d", "visible text"),
        ("\u0301", "visible text"),  # a combining accent alone
        ("\u2800\u2800\u2800", "visible text"),  # braille pattern blank, a symbol that shows nothing
        ("\u2800" * 40, "visible text"),
        ("\U00020bb7" * 40, "240 bytes"),  # one code point beyond the BMP: 12 bytes each, 480 in all
        ("\U0001f469\u200d\U0001f4bb" * 9, "240 bytes"),  # 12 + 6 + 12 = 30 bytes a sequence, 270 in all
        ("", "blank"),
        ("   ", "blank"),
        ("\u00a0\u3000", "blank"),
        (123, "single line of text"),
        (True, "single line of text"),
        (["orders", "ads"], "single line of text"),
    ],
)
def test_invalid_covers_refused_at_startup_and_by_inspect(tmp_path, bad_value, expected_fragment):
    gw = _write_acme_copy(tmp_path, covers=bad_value)
    with pytest.raises(ValueError) as exc_info:
        load_gateway_config(gw)
    msg = str(exc_info.value)
    assert "server.covers" in msg
    assert expected_fragment in msg.lower(), msg

    # `refdesk inspect` refuses the same config with the same error.
    with pytest.raises(ValueError) as inspect_exc:
        cli.main(["inspect", "--config", str(gw)])
    assert "server.covers" in str(inspect_exc.value)


@pytest.mark.parametrize("field", ["name", "covers"])
def test_an_unpaired_surrogate_fails_the_load_naming_its_field(tmp_path, field):
    """YAML's `"\\uD800"` loads as a lone surrogate, which no UTF-8 text holds: a 2025-06-18 `initialize` would fail."""
    gw = _write_acme_copy(tmp_path)
    doc = yaml.safe_load(gw.read_text(encoding="utf-8"))
    doc["server"][field] = "Acme \ud800 orders"
    gw.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    assert "\\uD800" in gw.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match=rf"`server\.{field}` must be valid Unicode text \(found the unpaired surrogate U\+D800\)"):
        load_gateway_config(gw)


@pytest.mark.parametrize(
    "value",
    [
        "Acme\u00a0orders, repairs and stock",  # no-break space
        "Acme 👩\u200d💻 support and 👨\u200d👩\u200d👧 households",  # joined emoji
        "Acme ❤\ufe0f bikes",  # variation selector
        "Acme's café, cliënt and Straße orders",
        "\u754c" * 40,  # 240 bytes escaped
        "\U0001f4ca" * 20,  # 240 bytes escaped
        '"' * 120,  # 240 bytes escaped
        "\U0001f469\u200d\U0001f4bb" * 8,  # 240 bytes escaped
        "\U00020bb7" * 20,  # 240 bytes escaped
        "Acme\u2800orders",  # a blank symbol beside visible text
    ],
)
def test_visible_unicode_covers_within_the_byte_budget_is_accepted(tmp_path, value):
    cfg = load_gateway_config(_write_acme_copy(tmp_path, covers=value))
    assert cfg.covers == value
    _, tools = _tools_list(cfg)
    assert tools["list_tables"]["description"].startswith(value)


def _payroll_engine(covers: str, display_name: str = "Payroll", visible_text: str = "") -> SemanticEngine:
    """Acme with a payroll metric on a `payroll_daily` table that marketing may not see; `visible_text`, when given,
    describes the `aov` metric and the `orders_daily` table, which marketing does see."""
    payroll = TableSpec(
        dataset_id="dataset:commerce/payroll_daily", project="acme-analytics", dataset="curated_mart", table="payroll_daily",
        columns=(ColumnSpec("wages", "NUMERIC", personal_data="none"),),
    )
    analytics_only = PolicyRule(
        rule_id="acme.analytics_payroll", effect="permit", resource_kind="dataset",
        resource_id="dataset:commerce/payroll_daily", principal_groups=(ANALYTICS,),
    )
    metric = MetricSpec(
        metric_id="metric:acme/payroll", name="payroll", display_name=display_name, description="Wages paid.",
        sql_expression="SUM(wages)", source_tables=("acme-analytics.curated_mart.payroll_daily",),
    )
    metrics, tables = ACME.metrics, ACME.tables
    if visible_text:
        metrics = tuple(replace(m, description=visible_text) if m.name == "aov" else m for m in metrics)
        tables = tuple(
            replace(t, description=visible_text, instructions=visible_text) if t.table == "orders_daily" else t
            for t in tables
        )
    cfg = replace(
        ACME, shipped=(), covers=covers, tables=(*tables, payroll),
        metrics=(*metrics, metric), policies=(*ACME.policies, analytics_only),
    )
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    assert not sem.is_metric_visible(metric, (MARKETING,)) and sem.is_metric_visible(metric, (ANALYTICS,))
    return sem


def _served_files(sem: SemanticEngine, groups: str) -> dict[str, str]:
    bundle = sem.build_skill_bundle((groups,))
    assert bundle is not None
    return {path.split("/", 1)[1]: text for path, text in SkillCatalog(bundle).files.items()}


@pytest.mark.parametrize(("covers", "display_name"), [
    ("Acme's customers and payroll", "Payroll"),
    ("給与", "給与"),
    ("Acme 給与 and orders", "給与"),
    ("Acme's Straße orders", "STRASSE"),
    ("Acme's STRASSE orders", "Straße"),
    ("Acme Umsätze", "Umsa\u0308tze"),  # composed subject, decomposed name
    ("Acme Umsa\u0308tze", "Umsätze"),
])
def test_covers_naming_a_hidden_metric_is_left_out_of_that_caller_s_skill_body(covers, display_name):
    """`covers` follows the skill description's hidden-name rule in the body too, case and Unicode form aside: marketing
    may not see the payroll metric, whatever script or spelling names it."""
    sem = _payroll_engine(covers, display_name)
    marketing = sem.export_claude_skill(actor_groups=(MARKETING,))
    assert "Covers:" not in marketing and covers not in marketing and "payroll" not in marketing.lower()
    assert f"Covers: {covers}" in sem.export_claude_skill(actor_groups=(ANALYTICS,))
    # The served description is the same for every caller (like the tool descriptions); the body is per caller.
    assert "Covers:" not in _served_files(sem, MARKETING)["SKILL.md"]
    assert f"Covers: {covers}" in _served_files(sem, ANALYTICS)["SKILL.md"]


@pytest.mark.parametrize("text", [
    "payrollテーブルと結合した顧客数。", "payroll_dailyから集計。", "payroll를 제외한 고객 수.", "与payroll表关联的客户数。",
    "Customers joined with payroll\ufe0f.", "payrollと顧客",
])
def test_an_ascii_hidden_name_touching_other_text_is_left_out_of_that_caller_s_skill(text):
    """An ASCII name of something hidden is found whatever touches it: Japanese, Chinese or Korean written without a
    space, or a variation selector. Marketing may not see the payroll metric or its `payroll_daily` table; the text is
    the subject (`Covers:`) and the description of a metric and a table marketing does see."""
    sem = _payroll_engine(text, visible_text=text)
    assert "payroll" not in sem.export_claude_skill(actor_groups=(MARKETING,)).lower()
    served = _served_files(sem, MARKETING)
    assert "Covers:" not in served["SKILL.md"]
    assert "payroll" not in served["references/metrics.md"].lower()
    assert "payroll" not in served["references/tables.md"].lower()
    # Analytics may see payroll: every line stays.
    assert f"Covers: {text}" in sem.export_claude_skill(actor_groups=(ANALYTICS,))
    served = _served_files(sem, ANALYTICS)
    assert f"Covers: {text}" in served["SKILL.md"]
    assert text in served["references/metrics.md"] and text in served["references/tables.md"]


@pytest.mark.parametrize("text", ["売上・給与 の表", "売上･給与 の表", "給与・売上", "売上゠給与", "顧客・給与"])
def test_a_hidden_japanese_name_beside_kana_punctuation_is_left_out_of_that_caller_s_skill(text):
    """`・` (and halfwidth `･`) and `゠` part Japanese words as a space does: marketing may not see the metric `給与`,
    named in the subject (`Covers:`) and in the description of a metric and a table marketing does see."""
    sem = _payroll_engine(text, display_name="給与", visible_text=text)
    assert "給与" not in sem.export_claude_skill(actor_groups=(MARKETING,))
    served = _served_files(sem, MARKETING)
    assert "Covers:" not in served["SKILL.md"]
    assert "給与" not in served["references/metrics.md"] and "給与" not in served["references/tables.md"]
    assert f"Covers: {text}" in sem.export_claude_skill(actor_groups=(ANALYTICS,))
    served = _served_files(sem, ANALYTICS)
    assert f"Covers: {text}" in served["SKILL.md"] and text in served["references/metrics.md"]


def test_max_length_covers_boundary_accepted(tmp_path):
    exact_120 = "A" * 120
    gw = _write_acme_copy(tmp_path, covers=exact_120)
    cfg = load_gateway_config(gw)
    assert cfg.covers == exact_120
    # Startup (create_mcp_server) succeeds with 120-char covers.
    create_mcp_server(cfg, bq_client=FakeBQClient())


def test_inspect_hints_when_covers_missing_and_stays_quiet_when_set(tmp_path, capsys):
    missing_gw = _write_acme_copy(tmp_path / "missing", omit_covers=True)
    with pytest.raises(SystemExit) as exc_missing:
        cli.main(["inspect", "--config", str(missing_gw)])
    assert exc_missing.value.code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["covers"] == ""
    assert payload["warnings"] == []
    assert len(payload["hints"]) == 1
    assert "server.covers" in payload["hints"][0]
    assert "Hint:" in captured.err and "server.covers" in captured.err

    set_gw = _write_acme_copy(tmp_path / "set", covers=COVERS_SAMPLE)
    with pytest.raises(SystemExit) as exc_set:
        cli.main(["inspect", "--config", str(set_gw)])
    assert exc_set.value.code == 0
    captured_set = capsys.readouterr()
    payload_set = json.loads(captured_set.out)
    assert payload_set["covers"] == COVERS_SAMPLE
    assert payload_set["hints"] == []
    assert "Hint:" not in captured_set.err
