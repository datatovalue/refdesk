"""question-draft: one questions.yaml entry checked as the loader and the estate check it, rendered as strict-loader
YAML, and `--write` that adds it atomically to a file the loader accepts."""
from __future__ import annotations

import copy
import dataclasses
import datetime as dt
import io
import json
import os
import shutil
import stat
import sys
import threading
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
    message = refused(estate, r"more than 24576 bytes \(24 KiB\)", params(facts=facts))
    assert message.startswith("draft: invalid (authored_budget): the question takes more than ")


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
    ({"prompt": f"Rotate {TOKEN} before Friday?"}, r"invalid at prompt \(secret\): it appears to contain a secret"),
    ({"prompt": f"Rotate {TOKEN} " + "x" * 400}, r"invalid at prompt \(maxLength\): too long"),
    ({"facts": [{"statement": f"key {TOKEN}", "certainty": "likely", "as_of_date": "2026-10-16"}]},
     r"invalid at evidence/facts/0/statement \(secret\): it appears to contain a secret"),
    ({"who_can_answer": "ops-lead@acme.example"}, r"invalid at who_can_answer \(email\): it appears to contain an email"),
    ({"prompt": "Ask ops-lead\uff20acme.example about the backfill"}, r"invalid at prompt \(email\): it appears to contain an email"),
    ({"prompt": "Who owns the \u202ebackfill decision?"}, r"invalid at prompt \(control_char\): remove control, bidi or tag"),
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
                  {"id": "keep", "label": "B", "what_it_changes": "y"}]}, r"invalid at choices \(duplicate_id\): ids must be unique"),
    ({"choices": [{"id": "keep", "label": "A", "what_it_changes": "x"}]}, "invalid at choices"),
    ({"choices": [{"id": "keep", "label": "A"}, {"id": "drop", "label": "B", "what_it_changes": "y"}]},
     "invalid at choices/0"),
    ({"prompt": "Too short"}, "invalid at prompt"),
    ({"audience_groups": "group:default/marketing"}, "invalid at audience_groups"),
    ({"issue": 1.0}, "invalid at issue"),
    ({"created_at": "2026-02-30"}, r"invalid at created_at \(not_a_date\): not a calendar date"),
    ({"evidence_metrics": [{"id": "rev", "title": "Revenue", "metric": "net_revenue",
                            "start_date": "2026-10-14", "end_date": "2026-10-01"}]}, "start_date must be on or before"),
], ids=["reserved-other", "duplicate-choice", "one-choice", "choice-missing-field", "short-prompt", "not-a-list",
        "float-issue", "bad-date", "date-order"])
def test_every_loader_rule_applies_to_a_draft(estate, changes, match):
    refused(estate, match, params(**changes))


def test_unknown_and_missing_fields_are_refused(estate):
    message = refused(estate, r"^1 unknown draft field\(s\); a draft takes only question_id, ", params(bogus=1))
    assert "bogus" not in message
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
    assert_one_line_error(code, out, err, "invalid at prompt (secret): it appears to contain a secret")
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
    with pytest.raises(question_draft.DraftError, match=r"questions.yaml would be invalid at entries \(duplicate_id\)"):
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

    def broken_replace(src, dst, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(question_draft.os, "replace", broken_replace)
    code, out, err = run(monkeypatch, capsys, [*cli_args(estate), "--write"])
    assert_one_line_error(code, out, err, "disk full")
    assert path.read_bytes() == old
    assert sorted(p.name for p in path.parent.iterdir()) == sorted(p.name for p in ACME_DIR.iterdir())


# --- Refusals never quote the input ---------------------------------------------------------------------------------

@pytest.mark.parametrize("changes, where", [
    ({"facts": [{"statement": "a" * 160_000, "certainty": "likely", "as_of_date": "2026-10-16"}]},
     "evidence/facts/0/statement"),
    ({"prompt": "a" * 255_000}, "prompt"),
    ({"choices": [{"id": "keep", "label": "b" * 200_000, "what_it_changes": "x"}, SIMPLE["choices"][1]]},
     "choices/0/label"),
], ids=["fact", "prompt", "choice-label"])
def test_an_over_long_string_fails_the_schema_before_any_text_scan(estate, monkeypatch, changes, where):
    # The secret and address scans run only on text the schema has bounded; recorded, not timed.
    cfg = config(estate)
    scans = []
    monkeypatch.setattr(questions, "_check_text", lambda *args, **kwargs: scans.append(args))
    with pytest.raises(question_draft.DraftError, match=rf"^draft: invalid at {where} \(maxLength\): too long\.$"):
        question_draft.draft_question(cfg, params(**changes))
    assert scans == []


def test_schema_refusals_never_quote_the_draft(estate):
    address = "ops-lead@acme.example"
    message = refused(estate, r"^draft: invalid at audience_groups \(uniqueItems\): an item is repeated\.$",
                      params(audience_groups=[address, address]))
    assert "ops-lead" not in message
    message = refused(estate, r"^1 unknown draft field\(s\); ", {**params(), address: "x"})
    assert "ops-lead" not in message and "acme.example" not in message


@pytest.mark.parametrize("value", [False, 0, 123, [], ["2026-12-24"], {"day": 24}])
def test_a_created_at_that_is_not_text_is_refused(estate, value):
    refused(estate, r"^draft: invalid at created_at \(type\)", params(created_at=value))


@pytest.mark.parametrize("value", [None, "", "absent"])
def test_created_at_is_today_only_when_absent_or_empty(estate, value):
    given = params(created_at=value)
    if value == "absent":
        del given["created_at"]
    result = question_draft.draft_question(config(estate), given, today=dt.date(2026, 1, 2))
    assert result["entry"]["created_at"] == "2026-01-02"


@pytest.mark.parametrize("name, text, needle", [
    ("questions.yaml", "refdesk_questions_version: 1\nentries:\n  - id: q_x\n    owner: [zoe@acme.example\n",
     "the estate does not load (ValueError); run `refdesk inspect --config "),
    ("questions.yaml", None, "questions.yaml is invalid at entries/0/audience_groups (uniqueItems): an item is "
     "repeated; fix it before adding a question."),
    ("gateway.yaml", "server:\n  name: refdesk\n  owner: [zoe@acme.example\n", "an estate file is not valid YAML (line "),
], ids=["questions-yaml-syntax", "questions-schema", "gateway-yaml-syntax"])
def test_an_estate_that_does_not_load_is_a_one_line_error_without_its_text(
    estate, monkeypatch, capsys, name, text, needle,
):
    if text is None:
        item = example_item()
        item["audience_groups"] = ["zoe@acme.example", "zoe@acme.example"]
        text = yaml.safe_dump({"refdesk_questions_version": 1, "entries": [item]}, sort_keys=False, allow_unicode=True)
    (estate.parent / name).write_text(text, encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, cli_args(estate))
    assert_one_line_error(code, out, err, needle)
    assert "zoe" not in err and "acme.example" not in err


@pytest.mark.parametrize("change, error", [
    (lambda doc: doc["server"].update(instructions_file="zoe@acme.example.md"), "FileNotFoundError"),
    (lambda doc: doc.update(bigquery={}), "KeyError"),
    (lambda doc: doc["server"].update(instructions_file=5), "TypeError"),
], ids=["missing-instructions-file", "empty-bigquery", "instructions-file-not-text"])
def test_a_gateway_that_does_not_load_is_a_one_line_error_without_its_values(estate, monkeypatch, capsys, change, error):
    for name in ("REFDESK_BILLING_PROJECT", "REFDESK_DEFAULT_DATASET"):
        monkeypatch.delenv(name, raising=False)
    doc = yaml.safe_load(estate.read_text(encoding="utf-8"))
    change(doc)
    estate.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    questions_before = (estate.parent / "questions.yaml").read_bytes()
    for extra in ((), ("--write",)):
        code, out, err = run(monkeypatch, capsys, [*cli_args(estate), *extra])
        assert_one_line_error(code, out, err, f"the estate does not load ({error}); run `refdesk inspect --config ")
        assert "zoe" not in out + err and "acme.example" not in out + err
    assert (estate.parent / "questions.yaml").read_bytes() == questions_before


def test_the_error_hint_never_repeats_the_config_path(estate, monkeypatch, capsys):
    named = estate.rename(estate.with_name("ops@acme.example.yaml"))
    named.write_text(named.read_text(encoding="utf-8").replace(
        "server:\n", "server:\n  instructions_file: private@acme.example.md\n", 1), encoding="utf-8")
    for extra in ((), ("--write",)):
        code, out, err = run(monkeypatch, capsys, [*cli_args(named), *extra])
        assert_one_line_error(code, out, err, "(FileNotFoundError); run `refdesk inspect --config <gateway.yaml>` to")
        assert "ops@" not in out + err and "private@" not in out + err and "acme.example" not in out + err


def test_deeply_nested_input_is_a_one_line_error(estate, monkeypatch, capsys):
    nested = b'{"facts": ' + b"[" * 20_000 + b"]" * 20_000 + b"}"
    code, out, err = run(monkeypatch, capsys, ["question-draft", "--config", str(estate), "--from-json", "-"],
                         stdin=nested)
    assert_one_line_error(code, out, err, "--from-json: nested too deeply.")


# --- --write: where it writes, and who else is writing ----------------------------------------------------------------

def test_write_refuses_a_symlinked_directory_and_leaves_the_target_untouched(estate, tmp_path, monkeypatch, capsys):
    external = tmp_path / "external"
    shutil.copytree(estate.parent, external)
    (external / "nested").mkdir()
    before = (external / "questions.yaml").read_bytes()
    link = tmp_path / "linked"
    link.symlink_to(external, target_is_directory=True)
    entry = draft(estate)["entry"]
    for target in (link / "questions.yaml", link / "nested" / "questions.yaml"):
        with pytest.raises(question_draft.DraftError, match="a directory on the path to questions.yaml is a symlink"):
            question_draft.write_draft(target, entry)
    code, out, err = run(monkeypatch, capsys, [*cli_args(link / "gateway.yaml"), "--write"])
    assert_one_line_error(code, out, err, "a directory on the path to questions.yaml is a symlink")
    assert (external / "questions.yaml").read_bytes() == before
    assert sorted(p.name for p in (external / "nested").iterdir()) == []


def _tree(root: Path) -> dict[str, bytes]:
    """Every regular file under `root` by relative path, without following a symlink."""
    return {
        os.path.relpath(os.path.join(folder, name), root): Path(folder, name).read_bytes()
        for folder, _, names in os.walk(root) for name in names if not os.path.islink(os.path.join(folder, name))
    }


def test_write_checks_and_writes_one_estate_whatever_path_reaches_it(tmp_path, monkeypatch, capsys):
    # Two estates. `one/alias/../estate` is one's estate as written and two's once the alias (a symlink to two/inner)
    # is followed: the config loader follows it. Three's gateway.yaml is a symlink to two's.
    one, two, three = (tmp_path / name for name in ("one", "two", "three"))
    for root in (one, two, three):
        shutil.copytree(ACME_DIR, root / "estate")
    (two / "inner").mkdir()
    (one / "alias").symlink_to(two / "inner", target_is_directory=True)
    (three / "estate" / "gateway.yaml").unlink()
    (three / "estate" / "gateway.yaml").symlink_to(two / "estate" / "gateway.yaml")
    through_alias = one / "alias" / ".." / "estate" / "gateway.yaml"
    assert through_alias.resolve() == (two / "estate" / "gateway.yaml").resolve()
    before = _tree(tmp_path)
    for config, needle in (
        (through_alias, "the path to questions.yaml has a `..` component"),
        (three / "estate" / "gateway.yaml", "the --config file is a symlink or not a regular file"),
    ):
        code, out, err = run(monkeypatch, capsys, [*cli_args(config), "--write"])
        assert_one_line_error(code, out, err, needle)
    with pytest.raises(question_draft.DraftError, match="has a `..` component"):
        question_draft.write_draft(through_alias.with_name("questions.yaml"), draft(one / "estate" / "gateway.yaml")["entry"])
    assert _tree(tmp_path) == before


def test_the_copy_of_a_private_ledger_is_private_while_it_fills(estate, monkeypatch):
    path = estate.parent / "questions.yaml"
    path.chmod(0o600)
    entry = draft(estate)["entry"]
    seen: list[tuple[int, int]] = []
    real_fsync, real_fchmod = os.fsync, os.fchmod

    def watch(fd):
        status = os.fstat(fd)
        if stat.S_ISREG(status.st_mode):  # the temporary copy, not the directory
            seen.append((stat.S_IMODE(status.st_mode), status.st_size))

    def fsync(fd):
        watch(fd)
        real_fsync(fd)

    def fchmod(fd, mode):
        watch(fd)
        real_fchmod(fd, mode)

    monkeypatch.setattr(question_draft.os, "fsync", fsync)
    monkeypatch.setattr(question_draft.os, "fchmod", fchmod)
    umask = os.umask(0o022)
    try:
        question_draft.write_draft(path, entry)
    finally:
        os.umask(umask)
    monkeypatch.undo()
    assert seen and set(seen) == {(0o600, path.stat().st_size)}, seen  # every byte written, never readable by others
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("rollover", ["directory", "gateway-file"])
def test_write_refuses_an_estate_replaced_while_its_config_loads(tmp_path, monkeypatch, capsys, rollover):
    # The estate at --config has an invalid gateway (`bigquery: {}`). While the config loads, a valid estate takes
    # over its path, the whole directory or the gateway file: the valid config loads, and a write through the
    # directory opened before the load would add the draft to the invalid estate.
    for name in ("REFDESK_BILLING_PROJECT", "REFDESK_DEFAULT_DATASET"):
        monkeypatch.delenv(name, raising=False)
    invalid, valid = tmp_path / "estate", tmp_path / "incoming"
    for root in (invalid, valid):
        shutil.copytree(ACME_DIR, root)
    doc = yaml.safe_load((invalid / "gateway.yaml").read_text(encoding="utf-8"))
    doc["bigquery"] = {}
    (invalid / "gateway.yaml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, [*cli_args(invalid / "gateway.yaml"), "--write"])
    assert_one_line_error(code, out, err, "the estate does not load (KeyError)")  # on its own, it is refused
    real = cli.load_gateway_config

    def roll_over_then_load(path, **kwargs):
        if rollover == "directory":
            invalid.rename(tmp_path / "estate.old")
            valid.rename(invalid)
        else:
            os.replace(valid / "gateway.yaml", invalid / "gateway.yaml")
        return real(path, **kwargs)

    monkeypatch.setattr(cli, "load_gateway_config", roll_over_then_load)
    code, out, err = run(monkeypatch, capsys, [*cli_args(invalid / "gateway.yaml"), "--write"])
    assert_one_line_error(code, out, err, "the estate at --config changed while its config loaded; nothing was changed")
    # Neither estate gained the draft, and no temporary copy is left.
    ledgers = {rel: data for rel, data in _tree(tmp_path).items() if "questions" in os.path.basename(rel)}
    assert len(ledgers) == 2 and set(ledgers.values()) == {(ACME_DIR / "questions.yaml").read_bytes()}, ledgers.keys()


@pytest.mark.parametrize("mode, match", [
    (0o444, "questions.yaml is read-only; nothing was changed."),
    (0o640, "questions.yaml changed while the entry was being added"),
], ids=["made-read-only", "mode-changed"])
def test_write_refuses_a_permission_change_meanwhile_and_keeps_it(estate, monkeypatch, mode, match):
    path = estate.parent / "questions.yaml"
    path.chmod(0o644)
    old = path.read_bytes()
    entry = draft(estate)["entry"]
    real = questions.parse_questions

    def chmod_then_parse(doc, **kwargs):
        path.chmod(mode)  # the bytes and mtime stay the same
        return real(doc, **kwargs)

    monkeypatch.setattr(questions, "parse_questions", chmod_then_parse)
    try:
        with pytest.raises(question_draft.DraftError, match=match):
            question_draft.write_draft(path, entry)
        assert path.read_bytes() == old and stat.S_IMODE(path.stat().st_mode) == mode
        assert not [p for p in path.parent.iterdir() if p.name.startswith(".questions.yaml.")]
    finally:
        path.chmod(0o644)


def test_write_refuses_a_read_only_file_and_leaves_it_unchanged(estate, monkeypatch, capsys):
    path = estate.parent / "questions.yaml"
    old = path.read_bytes()
    path.chmod(0o444)
    try:
        code, out, err = run(monkeypatch, capsys, [*cli_args(estate), "--write"])
        assert_one_line_error(code, out, err, "questions.yaml is read-only; nothing was changed.")
        assert path.read_bytes() == old and stat.S_IMODE(path.stat().st_mode) == 0o444
    finally:
        path.chmod(0o644)


def test_write_keeps_crlf_and_fills_a_commented_empty_list(estate):
    path = estate.parent / "questions.yaml"
    path.write_bytes(b"# reviewed in Git\r\nrefdesk_questions_version: 1\r\nentries: []  # queue\r\n")
    question_draft.write_draft(path, draft(estate)["entry"])
    written = path.read_bytes()
    assert written.startswith(b"# reviewed in Git\r\nrefdesk_questions_version: 1\r\nentries:  # queue\r\n  - id: ")
    assert b"\n" not in written.replace(b"\r\n", b"")
    question_draft.write_draft(path, draft(estate, question_id="q_returns_week")["entry"])  # now the list ends it
    assert path.read_bytes().startswith(written) and b"\n" not in path.read_bytes().replace(b"\r\n", b"")
    assert [q.id for q in load_gateway_config(estate).questions] == ["q_returns_day", "q_returns_week"]


def test_write_refuses_a_file_changed_meanwhile(estate, monkeypatch):
    path = estate.parent / "questions.yaml"
    entry = draft(estate)["entry"]
    edited = path.read_bytes() + b"# saved in an editor meanwhile\n"
    real = questions.parse_questions

    def edit_then_parse(doc, **kwargs):
        path.write_bytes(edited)
        return real(doc, **kwargs)

    monkeypatch.setattr(questions, "parse_questions", edit_then_parse)
    with pytest.raises(question_draft.DraftError, match="changed while the entry was being added"):
        question_draft.write_draft(path, entry)
    assert path.read_bytes() == edited
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".questions.yaml.")]


@pytest.mark.parametrize("existing", [True, False], ids=["existing-file", "absent-file"])
def test_concurrent_writers_both_keep_their_entry(estate, monkeypatch, existing):
    path = estate.parent / "questions.yaml"
    first, second = (draft(estate, question_id=qid)["entry"] for qid in ("q_first_writer", "q_second_writer"))
    if not existing:
        path.unlink()
    # The first writer pauses after reading and checking (up to 1 s) for the second to finish: a writer that does not
    # wait its turn finishes then, and the first one's replace drops its entry.
    first_paused, second_done = threading.Event(), threading.Event()
    real = questions.parse_questions

    def pausing(doc, **kwargs):
        if threading.current_thread().name == "first" and not first_paused.is_set():
            first_paused.set()
            second_done.wait(timeout=1.0)
        return real(doc, **kwargs)

    monkeypatch.setattr(questions, "parse_questions", pausing)
    errors = []

    def write(entry, done=None):
        try:
            question_draft.write_draft(path, entry)
        except Exception as exc:
            errors.append(exc)
        finally:
            if done is not None:
                done.set()

    one = threading.Thread(target=write, args=(first,), name="first")
    one.start()
    assert first_paused.wait(timeout=10)
    two = threading.Thread(target=write, args=(second, second_done), name="second")
    two.start()
    one.join(timeout=30)
    two.join(timeout=30)
    monkeypatch.undo()
    assert errors == []
    ids = [q.id for q in load_gateway_config(estate).questions]
    assert ids == (["q_orders_zz_country_spike"] if existing else []) + ["q_first_writer", "q_second_writer"]
