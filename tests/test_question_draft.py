"""question-draft: one questions.yaml entry checked as the loader and the estate check it, rendered as strict-loader
YAML, and `--write` that adds it atomically to a file the loader accepts."""
from __future__ import annotations

import copy
import dataclasses
import io
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest
import yaml

from refdesk import cli, question_draft, questions
from refdesk.config import load_gateway_config

ROOT = Path(__file__).resolve().parents[1]
ACME_DIR = ROOT / "examples" / "acme-commerce"
ANALYTICS, MARKETING = "group:default/analytics", "group:default/marketing"
EXAMPLE_REVISION = "rev_d66839ca9818"  # what the gateway serves for the acme example question (test_mcp_contract)
EMOJI, CJK = "\U0001f4c8", "\u6570"
TOKEN = "ghp_" + "Z9" * 12
SIMPLE = {
    "question_id": "q_returns_day", "owner": ANALYTICS, "audience_groups": [MARKETING],
    "tables": ["curated_mart.orders_daily"], "prompt": "Should returns count on the order day or the return day?",
    "choices": [
        {"id": "order_day", "label": "Order day", "what_it_changes": "Net revenue keeps returns on the order day."},
        {"id": "return_day", "label": "Return day", "what_it_changes": "Net revenue books returns on the return day."},
    ],
    "created_at": "2026-12-24",
}
FIELDS = {"yaml", "entry", "revision", "question_digest", "authored_bytes", "warnings"}


def params(**changes):
    out = copy.deepcopy(SIMPLE)
    out.update(changes)
    return out


def example_item() -> dict:
    """The acme example question as the strict loader reads it."""
    text = (ACME_DIR / "questions.yaml").read_text(encoding="utf-8")
    return yaml.load(text, Loader=questions._QuestionsLoader)["entries"][0]


def example_params(question_id: str = "q_zz_followup") -> dict:
    item = example_item()
    return {
        "question_id": question_id, "owner": item["owner"], "audience_groups": item["audience_groups"],
        "who_can_answer": item["who_can_answer"], "tables": item["tables"], "metrics": item["metrics"],
        "related_gap_ids": item["related_gap_ids"], "issue": item["issue"], "prompt": item["prompt"],
        "glossary": item["context"]["glossary"], "evidence_metrics": item["evidence"]["metrics"],
        "evidence_tables": item["evidence"]["tables"], "facts": item["evidence"]["facts"], "choices": item["choices"],
        "allow_other": item["allow_other"], "created_at": item["created_at"],
    }


@pytest.fixture
def estate(tmp_path) -> Path:
    """A copy of the acme estate; returns its gateway.yaml."""
    root = tmp_path / "estate"
    shutil.copytree(ACME_DIR, root)
    return root / "gateway.yaml"


def config(path: Path):
    return load_gateway_config(path, allow_invalid_metrics=True)


def draft(path: Path, **changes):
    return question_draft.draft_question(config(path), params(**changes))


def refused(path: Path, match: str, draft_params: dict) -> str:
    with pytest.raises(question_draft.DraftError, match=match) as info:
        question_draft.draft_question(config(path), draft_params)
    return str(info.value)


def loaded_back(tmp_path: Path, item_yaml: str) -> tuple[dict, questions.QuestionEntry]:
    """The rendered entry as the strict YAML loader reads it, and as `load_questions` returns it."""
    path = tmp_path / "roundtrip" / "questions.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"refdesk_questions_version: 1\nentries:\n{item_yaml}", encoding="utf-8")
    raw = yaml.load(path.read_text(encoding="utf-8"), Loader=questions._QuestionsLoader)["entries"][0]
    (entry,) = questions.load_questions(path, missing_ok=False)
    return raw, entry


def run(monkeypatch, capsys, argv: list[str], stdin: bytes | None = None) -> tuple[int, str, str]:
    if stdin is not None:
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
    with pytest.raises(SystemExit) as info:
        cli.main(argv)
    out, err = capsys.readouterr()
    return info.value.code, out, err


def cli_args(path: Path, *extra: str) -> list[str]:
    return [
        "question-draft", "--config", str(path), "--id", "q_returns_day", "--owner", ANALYTICS, "--audience", MARKETING,
        "--table", "curated_mart.orders_daily", "--prompt", SIMPLE["prompt"],
        "--choice", "order_day|Order day|Net revenue keeps returns on the order day.",
        "--choice", "return_day | Return day | Net revenue books returns on the return day.", *extra,
    ]


def assert_one_line_error(code: int, out: str, err: str, *needles: str) -> None:
    assert code == 1 and out == ""
    assert err.startswith("Error: ") and err.endswith("\n") and err.count("\n") == 1, err
    assert "Traceback" not in err
    for needle in needles:
        assert needle in err, err


# --- Drafts -----------------------------------------------------------------------------------------------------------

def test_simple_draft_is_an_open_entry_with_loader_hashes_and_round_trips(estate, tmp_path):
    result = draft(estate)
    assert set(result) == FIELDS and result["warnings"] == []
    entry = result["entry"]
    assert list(entry) == [
        "id", "status", "created_at", "owner", "audience_groups", "tables", "prompt", "choices", "allow_other",
    ]
    assert entry["status"] == "open" and entry["allow_other"] is False and entry["created_at"] == "2026-12-24"
    assert (result["revision"], result["question_digest"]) == questions.question_hashes(entry)
    raw, loaded = loaded_back(tmp_path, result["yaml"])
    assert raw == entry
    assert (loaded.revision, loaded.question_digest) == (result["revision"], result["question_digest"])
    assert result["authored_bytes"] == questions.authored_bytes(loaded, config(estate).demand.issue_repo)
    assert question_draft.render_yaml(raw) == result["yaml"]  # byte for byte


def test_created_at_defaults_to_today_in_utc(estate):
    import datetime as dt

    from evals.harness.clock import freeze

    late = dt.datetime(2026, 12, 31, 23, 30, tzinfo=dt.timezone(dt.timedelta(hours=-5)))  # Jan 1 in UTC
    with freeze(late):
        assert draft(estate, created_at="")["entry"]["created_at"] == "2027-01-01"
    fixed = question_draft.draft_question(config(estate), params(created_at=None), today=dt.date(2027, 1, 2))
    assert fixed["entry"]["created_at"] == "2027-01-02"


def test_rich_draft_reproduces_the_example_entry_its_revision_and_digest(estate, tmp_path):
    result = question_draft.draft_question(config(estate), example_params())
    expected = {**example_item(), "id": "q_zz_followup"}
    del expected["related_gap_ids"]  # empty: a draft leaves it out
    assert result["entry"] == expected
    assert result["revision"] == EXAMPLE_REVISION
    served = config(ACME_DIR / "gateway.yaml").questions[0]
    assert result["question_digest"] == served.question_digest
    renamed = dataclasses.replace(served, id="q_zz_followup")
    assert result["authored_bytes"] == questions.authored_bytes(renamed, config(estate).demand.issue_repo)
    assert result["warnings"] == []
    raw, loaded = loaded_back(tmp_path, result["yaml"])
    assert raw == expected and loaded.evidence_metrics == served.evidence_metrics
    assert question_draft.render_yaml(raw) == result["yaml"]
    assert '            - ["eu-central", 48200, 34.8]\n' in result["yaml"]  # scalar lists inline, numbers plain
    assert '              values: ["ZZ"]\n' in result["yaml"]


def test_yaml_quotes_every_string_so_yaml_1_1_keeps_it_text(estate, tmp_path):
    tricky = ["NO", "yes", "01", "2026-10-16", "on", "0x1F", "10:30", "~", "null", "1_000", "1e3", ".inf"]
    result = draft(
        estate,
        choices=[
            {"id": "keep", "label": "NO", "what_it_changes": "yes"},
            {"id": "drop", "label": "01", "what_it_changes": "2026-10-16"},
        ],
        evidence_tables=[{
            "id": "codes", "title": "Codes", "as_of_date": "2026-10-16", "source_note": "Reviewed list",
            "columns": ["code", "n"], "rows": [[text, None] for text in tricky[:8]],
        }],
        facts=[{"statement": 'Line one "quoted"\n\tline two \\ end', "certainty": "likely", "as_of_date": "2026-10-16"}],
    )
    text = result["yaml"]
    for value in ('"NO"', '"yes"', '"01"', '"2026-10-16"', '"on"', '"0x1F"', '"10:30"', '"~"'):
        assert value in text
    assert all(line.startswith("  ") for line in text.splitlines())  # nothing folds onto an unindented line
    raw, loaded = loaded_back(tmp_path, text)
    assert raw == result["entry"]
    assert [row[0] for row in loaded.evidence_tables[0]["rows"]] == tricky[:8]
    assert loaded.choices[0]["label"] == "NO" and loaded.choices[1]["what_it_changes"] == "2026-10-16"
    assert loaded.facts[0]["statement"] == 'Line one "quoted"\n\tline two \\ end'


def test_unicode_text_round_trips(estate, tmp_path):
    result = draft(estate, prompt=f"{CJK * 12} {EMOJI} ¿Cuál equipo decide?", who_can_answer="Équipe données")
    raw, loaded = loaded_back(tmp_path, result["yaml"])
    assert raw == result["entry"] and loaded.revision == result["revision"]


def test_a_draft_over_the_24_kib_authored_budget_is_refused(estate):
    facts = [{"statement": EMOJI * 240, "certainty": "confirmed", "as_of_date": "2026-10-16"} for _ in range(8)]
    message = refused(estate, r"the limit is 24576 \(24 KiB\)", params(facts=facts))
    assert message.startswith("draft: question `q_returns_day` takes ")


def test_the_budget_is_checked_again_once_project_map_renames_tables(tmp_path):
    root = tmp_path / "estate"
    shutil.copytree(ACME_DIR, root)
    raw = yaml.safe_load((root / "gateway.yaml").read_text(encoding="utf-8"))
    raw["bigquery"]["project_map"] = {"acme-analytics": "acme-analytics-dev"}
    (root / "gateway.yaml").write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    mapped = config(root / "gateway.yaml")
    ok = question_draft.draft_question(mapped, params(tables=["acme-analytics.curated_mart.orders_daily"]))
    assert ok["warnings"] == [] and ok["entry"]["tables"] == ["acme-analytics.curated_mart.orders_daily"]
    with pytest.raises(question_draft.DraftError, match="acme-analytics-dev"):
        question_draft.draft_question(mapped, params(tables=["acme-analytics-dev.curated_mart.orders_daily"]))


@pytest.mark.parametrize("changes, match", [
    ({"prompt": f"Rotate {TOKEN} before Friday?"}, "invalid at prompt: it appears to contain a secret"),
    ({"prompt": f"Rotate {TOKEN} " + "x" * 400}, "invalid at prompt: it appears to contain a secret"),
    ({"facts": [{"statement": f"key {TOKEN}", "certainty": "likely", "as_of_date": "2026-10-16"}]},
     "invalid at evidence/facts/0/statement: it appears to contain a secret"),
    ({"who_can_answer": "ops-lead@acme.example"}, "invalid at who_can_answer: it appears to contain an email"),
    ({"prompt": "Ask ops-lead\uff20acme.example about the backfill"}, "invalid at prompt: it appears to contain an email"),
    ({"prompt": "Who owns the \u202ebackfill decision?"}, "invalid at prompt: remove control, bidi or tag"),
], ids=["secret", "secret-in-overlong-text", "secret-in-fact", "email", "fullwidth-email", "bidi"])
def test_secrets_emails_and_bidi_are_refused_without_echo(estate, changes, match):
    message = refused(estate, match, params(**changes))
    assert TOKEN not in message and "ops-lead" not in message and "backfill" not in message


def test_group_addresses_stay_allowed_as_owner_and_audience(estate):
    result = draft(estate, owner="analytics@acme.example", audience_groups=["marketing@acme.example"])
    assert result["entry"]["owner"] == "analytics@acme.example"


@pytest.mark.parametrize("changes, match", [
    ({"choices": [{"id": "__other__", "label": "Other", "what_it_changes": "x"},
                  {"id": "keep", "label": "Keep", "what_it_changes": "y"}]}, "invalid at choices/0/id"),
    ({"choices": [{"id": "keep", "label": "A", "what_it_changes": "x"},
                  {"id": "keep", "label": "B", "what_it_changes": "y"}]}, "choice ids must be unique"),
    ({"choices": [{"id": "keep", "label": "A", "what_it_changes": "x"}]}, "invalid at choices"),
    ({"choices": [{"id": "keep", "label": "A"}, {"id": "drop", "label": "B", "what_it_changes": "y"}]},
     "invalid at choices/0"),
    ({"prompt": "Too short"}, "invalid at prompt"),
    ({"audience_groups": "group:default/marketing"}, "invalid at audience_groups"),
    ({"issue": 1.0}, "invalid at issue"),
    ({"created_at": "2026-02-30"}, "not a calendar date"),
    ({"evidence_metrics": [{"id": "rev", "title": "Revenue", "metric": "net_revenue",
                            "start_date": "2026-10-14", "end_date": "2026-10-01"}]}, "start_date must be on or before"),
], ids=["reserved-other", "duplicate-choice", "one-choice", "choice-missing-field", "short-prompt", "not-a-list",
        "float-issue", "bad-date", "date-order"])
def test_every_loader_rule_applies_to_a_draft(estate, changes, match):
    refused(estate, match, params(**changes))


def test_unknown_and_missing_fields_are_refused(estate):
    refused(estate, r"unknown draft field\(s\): 'bogus'", params(bogus=1))
    refused(estate, r"missing required draft field\(s\): prompt, choices", params(prompt="", choices=[]))


def test_an_existing_question_id_is_refused(estate):
    refused(estate, "questions.yaml already has a question `q_orders_zz_country_spike`",
            params(question_id="q_orders_zz_country_spike"))


@pytest.mark.parametrize("metric", ["nope", "aov", "metric:commerce/aov"], ids=["missing", "not-executable", "by-id"])
def test_an_evidence_metric_that_cannot_run_is_refused(estate, metric):
    spec = {"id": "rev", "title": "Revenue", "metric": metric, "start_date": "2026-10-01", "end_date": "2026-10-14"}
    refused(estate, f"evidence metric `rev` names `{metric}`, which is not a valid executable metric",
            params(evidence_metrics=[spec]))


def test_estate_problems_are_the_warnings_refdesk_inspect_gives(estate, monkeypatch, capsys):
    spec = {
        "id": "rev", "title": "Revenue by channel", "metric": "net_revenue", "start_date": "2026-10-01",
        "end_date": "2026-10-14", "group_by": ["channel"],
    }
    result = draft(
        estate, tables=["curated_mart.orders_daily", "curated_mart.nope"], metrics=["nope"],
        related_gap_ids=["gap_missing"], evidence_metrics=[spec],
    )
    name = "questions.yaml entry `q_returns_day`"
    hidden = " No caller can see it until this is fixed."
    assert result["warnings"][:3] == [
        f"{name} names table `curated_mart.nope`, which is not exactly one declared table.{hidden}",
        f"{name} names metric `nope`, which is not exactly one declared metric.{hidden}",
        f"{name} names gap `gap_missing`, which gaps.yaml does not have.",
    ]
    assert result["warnings"][3].startswith(f"{name} evidence metric `rev` is not a valid run_metric request: ")
    assert len(result["warnings"]) == 4
    question_draft.write_draft(estate.parent / "questions.yaml", result["entry"])
    code, out, _ = run(monkeypatch, capsys, ["inspect", "--config", str(estate)])
    assert code in (0, None)
    assert [w for w in json.loads(out)["warnings"] if "q_returns_day" in w] == result["warnings"]


# --- CLI --------------------------------------------------------------------------------------------------------------

def test_cli_prints_the_validated_yaml_and_changes_no_file(estate, monkeypatch, capsys):
    before = {path: path.read_bytes() for path in estate.parent.rglob("*") if path.is_file()}
    code, out, err = run(monkeypatch, capsys, cli_args(estate))
    assert code == 0
    expected = question_draft.draft_question(config(estate), params(created_at=None))
    assert out == expected["yaml"]
    assert f"Question `q_returns_day`: {expected['revision']}, " in err and "Warning" not in err
    assert {path: path.read_bytes() for path in estate.parent.rglob("*") if path.is_file()} == before


def test_cli_json_format_returns_every_field(estate, monkeypatch, capsys):
    code, out, err = run(monkeypatch, capsys, [*cli_args(estate, "--metric", "nope"), "--format", "json"])
    result = json.loads(out)
    assert code == 0 and err == "" and set(result) == FIELDS
    assert result["entry"]["choices"][1] == SIMPLE["choices"][1]  # spaces around each `|` dropped
    assert result["warnings"] and "metric `nope`" in result["warnings"][0]


def test_cli_choice_keeps_extra_pipes_in_what_it_changes(estate, monkeypatch, capsys):
    argv = [*cli_args(estate), "--choice", "split|Split|Revenue | returns split by day", "--format", "json"]
    code, out, _ = run(monkeypatch, capsys, argv)
    assert code == 0
    assert json.loads(out)["entry"]["choices"][2]["what_it_changes"] == "Revenue | returns split by day"


def test_cli_from_json_reads_a_rich_draft_from_a_file_or_stdin_and_flags_win(estate, tmp_path, monkeypatch, capsys):
    rich = example_params()
    source = tmp_path / "draft.json"
    source.write_text(json.dumps(rich), encoding="utf-8")
    expected = question_draft.draft_question(config(estate), rich)
    code, out, _ = run(monkeypatch, capsys, ["question-draft", "--config", str(estate), "--from-json", str(source)])
    assert code == 0 and out == expected["yaml"]
    code, out, _ = run(monkeypatch, capsys, ["question-draft", "--config", str(estate), "--from-json", "-"],
                       stdin=json.dumps(rich).encode())
    assert code == 0 and out == expected["yaml"]
    argv = ["question-draft", "--config", str(estate), "--from-json", str(source), "--id", "q_zz_override",
            "--prompt", "Which team owns the ZZ backfill decision?", "--format", "json"]
    code, out, _ = run(monkeypatch, capsys, argv)
    entry = json.loads(out)["entry"]
    assert code == 0 and entry["id"] == "q_zz_override" and entry["prompt"].startswith("Which team")
    assert entry["evidence"] == expected["entry"]["evidence"]


@pytest.mark.parametrize("payload, needle", [
    (b"{not json", "--from-json: not valid JSON (line 1, column 2)."),
    (b"[1, 2]", "--from-json: must hold one JSON object of draft fields."),
    (b"\xff\xfe", "--from-json: not UTF-8."),
])
def test_cli_from_json_errors_are_one_line(estate, monkeypatch, capsys, payload, needle):
    code, out, err = run(monkeypatch, capsys, ["question-draft", "--config", str(estate), "--from-json", "-"],
                         stdin=payload)
    assert_one_line_error(code, out, err, needle)


def test_cli_refusals_are_one_line_without_a_traceback(estate, tmp_path, monkeypatch, capsys):
    argv = cli_args(estate)
    argv[argv.index("--prompt") + 1] = f"Rotate {TOKEN} first?\nThen\tdecide."
    code, out, err = run(monkeypatch, capsys, argv)
    assert_one_line_error(code, out, err, "invalid at prompt: it appears to contain a secret")
    assert TOKEN not in err
    code, out, err = run(monkeypatch, capsys, cli_args(tmp_path / "missing" / "gateway.yaml"))
    assert_one_line_error(code, out, err)
    code, out, err = run(monkeypatch, capsys, cli_args(estate, "--table", "x"))
    assert_one_line_error(code, out, err, "invalid at tables/1")


# --- --write ----------------------------------------------------------------------------------------------------------

def test_write_appends_to_the_existing_file_and_keeps_every_earlier_byte(estate, monkeypatch, capsys):
    path = estate.parent / "questions.yaml"
    path.chmod(0o640)
    old = path.read_bytes()
    code, out, err = run(monkeypatch, capsys, [*cli_args(estate), "--write"])
    assert code == 0 and f"Added it to {path}." in err
    new = path.read_bytes()
    assert new == old + out.encode("utf-8")
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    loaded = load_gateway_config(estate).questions
    assert [q.id for q in loaded] == ["q_orders_zz_country_spike", "q_returns_day"]
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".questions.yaml.")]
    code, out, err = run(monkeypatch, capsys, [*cli_args(estate), "--write"])  # the same id again
    assert_one_line_error(code, out, err, "already has a question `q_returns_day`")
    assert path.read_bytes() == new


def test_write_creates_a_missing_file(estate, monkeypatch, capsys):
    path = estate.parent / "questions.yaml"
    path.unlink()
    code, out, _ = run(monkeypatch, capsys, [*cli_args(estate), "--write"])
    assert code == 0
    assert path.read_text(encoding="utf-8") == f"refdesk_questions_version: 1\nentries:\n{out}"
    umask = os.umask(0)
    os.umask(umask)
    assert stat.S_IMODE(path.stat().st_mode) == 0o666 & ~umask
    assert [q.id for q in load_gateway_config(estate).questions] == ["q_returns_day"]


@pytest.mark.parametrize("text", [
    "# reviewed in Git\nrefdesk_questions_version: 1\nentries: []\n# end\n",
    "refdesk_questions_version: 1\nentries: []",
], ids=["commented", "no-final-newline"])
def test_write_fills_an_empty_entries_list(estate, text):
    path = estate.parent / "questions.yaml"
    path.write_text(text, encoding="utf-8")
    result = draft(estate)
    question_draft.write_draft(path, result["entry"])
    written = path.read_text(encoding="utf-8")
    assert written.startswith(text.split("entries:")[0])
    assert [q.id for q in load_gateway_config(estate).questions] == ["q_returns_day"]
    if text.endswith("# end\n"):
        assert written.endswith("# end\n")


def test_write_adds_a_final_newline_first(estate):
    path = estate.parent / "questions.yaml"
    old = path.read_text(encoding="utf-8").rstrip("\n")
    path.write_text(old, encoding="utf-8")
    result = draft(estate)
    question_draft.write_draft(path, result["entry"])
    assert path.read_text(encoding="utf-8") == f"{old}\n{result['yaml']}"


def test_write_follows_an_unindented_entries_list(estate):
    path = estate.parent / "questions.yaml"
    item = example_item()
    path.write_text(yaml.safe_dump({"refdesk_questions_version": 1, "entries": [item]}, sort_keys=False,
                                   allow_unicode=True), encoding="utf-8")
    old = path.read_text(encoding="utf-8")
    assert "\n- id: q_orders_zz_country_spike\n" in old
    question_draft.write_draft(path, draft(estate)["entry"])
    assert path.read_text(encoding="utf-8").startswith(old)
    assert [q.id for q in load_gateway_config(estate).questions] == ["q_orders_zz_country_spike", "q_returns_day"]


def test_write_refuses_a_file_it_cannot_extend_and_leaves_it_unchanged(estate, monkeypatch, capsys):
    path = estate.parent / "questions.yaml"
    item = example_item()
    text = yaml.safe_dump({"entries": [item], "refdesk_questions_version": 1}, sort_keys=False, allow_unicode=True)
    path.write_text(text, encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, [*cli_args(estate), "--write"])
    assert_one_line_error(code, out, err, "add the printed entry by hand")
    assert path.read_text(encoding="utf-8") == text


def test_write_validates_the_complete_file_before_replacing_it(estate):
    path = estate.parent / "questions.yaml"
    old = path.read_bytes()
    entry = {**draft(estate)["entry"], "id": "q_orders_zz_country_spike"}  # a duplicate the estate check never saw
    with pytest.raises(question_draft.DraftError, match="entry ids must be unique"):
        question_draft.write_draft(path, entry)
    assert path.read_bytes() == old


def test_write_refuses_a_symlink(estate, tmp_path):
    path = estate.parent / "questions.yaml"
    target = tmp_path / "shared-questions.yaml"
    path.rename(target)
    path.symlink_to(target)
    with pytest.raises(question_draft.DraftError, match="is a symlink"):
        question_draft.write_draft(path, draft(estate)["entry"])
    assert path.is_symlink()


def test_a_failed_replace_leaves_the_file_and_no_temporary_file(estate, monkeypatch, capsys):
    path = estate.parent / "questions.yaml"
    old = path.read_bytes()

    def broken_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(question_draft.os, "replace", broken_replace)
    code, out, err = run(monkeypatch, capsys, [*cli_args(estate), "--write"])
    assert_one_line_error(code, out, err, "disk full")
    assert path.read_bytes() == old
    assert sorted(p.name for p in path.parent.iterdir()) == sorted(p.name for p in ACME_DIR.iterdir())
