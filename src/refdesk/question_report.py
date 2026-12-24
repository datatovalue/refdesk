"""`refdesk questions`: the maintainer's view of questions.yaml and every answer that counts.

Answers come from `<questions.dataset>.v_question_answers_latest`, which only the triage viewers may read (the gateway
never can): every OAuth respondent's newest answer and every shared-key or anonymous answer, with the full explanation.
`--share` prints a nudge to paste into Slack or email that holds only authored text (ids, prompts, who can answer)
and reads no answers at all.
"""
from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping
from typing import Any

from refdesk.config import GatewayConfig
from refdesk.questions import QuestionEntry
from refdesk.wire import INVISIBLE_CHARACTERS, sanitize_control_and_bidi

LATEST_VIEW = "v_question_answers_latest"
REPORT_STATUSES = ("open", "answered", "resolved", "dismissed", "all")
_WHITESPACE_RUN = re.compile(r"\s+")


def latest_answers_sql(config: GatewayConfig) -> str:
    """Every answer that counts for `@question_ids`, newest first per question. Names no requester email."""
    view = f"{config.billing_project}.{config.questions_config.dataset}.{LATEST_VIEW}"
    return (
        "SELECT timestamp, answer_id, question_id, question_revision, choice_id, choice_label_snapshot, explanation, "
        f"self_reported_name, identity_basis\nFROM `{view}`\nWHERE question_id IN UNNEST(@question_ids)\n"
        "ORDER BY question_id, timestamp DESC, answer_id DESC"
    )


def missing_view_message(config: GatewayConfig) -> str:
    dataset = config.questions_config.dataset
    return (
        f"BigQuery view `{dataset}.{LATEST_VIEW}` not found, so no answers can be shown yet. It is created by "
        "Terraform Stage 2 (`create_question_views = true`, after the gateway has started once with "
        f"`enable_questions = true`) or by `refdesk views --include-questions`; run as a member of triage_viewers."
    )


def _clean(value: Any, *, fold: bool) -> str:
    """Warehouse text as printed: controls, escapes, bidi and invisible characters removed, and with `fold` its white
    space folded, so no stored string can move the cursor, recolour the terminal or reorder a line."""
    if not isinstance(value, str):
        return ""
    text = INVISIBLE_CHARACTERS.sub("", sanitize_control_and_bidi(value))
    return _WHITESPACE_RUN.sub(" ", text).strip() if fold else text


_EARLIEST = dt.datetime.min.replace(tzinfo=dt.timezone.utc)


def _moment(value: Any) -> dt.datetime | None:
    """`value` (a datetime, naive ones read as UTC, or an ISO 8601 string) as an aware UTC datetime; None otherwise."""
    if isinstance(value, str):
        try:
            value = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if isinstance(value, dt.datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
        return moment.astimezone(dt.timezone.utc)
    return None


def _utc(value: Any) -> str:
    moment = _moment(value)
    if moment is not None:
        return moment.isoformat().replace("+00:00", "Z")
    return _clean(str(value) if value is not None else "", fold=True)


def _answer(question: QuestionEntry, row: Mapping[str, Any]) -> dict[str, Any]:
    revision = _clean(row.get("question_revision"), fold=True)
    return {
        "answer_id": _clean(row.get("answer_id"), fold=True),
        "answered_at_utc": _utc(row.get("timestamp")),
        "choice_id": _clean(row.get("choice_id"), fold=True),
        "choice_label": _clean(row.get("choice_label_snapshot"), fold=True),
        "self_reported_name": _clean(row.get("self_reported_name"), fold=True),
        "identity_basis": _clean(row.get("identity_basis"), fold=True),
        "question_revision": revision,
        "stale_for_current_revision": revision != question.revision,
        "explanation": _clean(row.get("explanation"), fold=False),
    }


def _runtime_state(question: QuestionEntry, current: list[dict[str, Any]], answers: list[dict[str, Any]]) -> str:
    if question.status != "open":
        return question.status
    return "answered" if current else "needs_reconfirmation" if answers else "awaiting_answer"


def build_report(
    config: GatewayConfig, rows: Iterable[Mapping[str, Any]], status: str = "all",
) -> list[dict[str, Any]]:
    """One entry per configured question with `status` (`answered`: open with an answer to its current revision), in
    file order, with its answers newest first. `disagreement` is true when the current-revision answers name more
    than one choice; `stale_answers` counts answers to an earlier revision."""
    if status not in REPORT_STATUSES:
        raise ValueError(f"status must be one of {', '.join(REPORT_STATUSES)}")
    by_question: dict[str, list[Mapping[str, Any]]] = {}
    for row in rows:
        by_question.setdefault(str(row.get("question_id")), []).append(row)
    report = []
    for question in config.questions:
        rows = sorted(  # by instant, never by the text, whose fraction of a second has no fixed width
            by_question.get(question.id, ()),
            key=lambda row: (_moment(row.get("timestamp")) or _EARLIEST, _clean(row.get("answer_id"), fold=True)),
            reverse=True,
        )
        answers = [_answer(question, row) for row in rows]
        current = [a for a in answers if not a["stale_for_current_revision"]]
        state = _runtime_state(question, current, answers)
        wanted = (
            status == "all" or question.status == status or (status == "answered" and state == "answered")
        )
        if not wanted:
            continue
        report.append({
            "id": question.id,
            "status": question.status,
            "runtime_state": state,
            "revision": question.revision,
            "prompt": question.prompt,
            "who_can_answer": question.who_can_answer,
            "answer_count": len(current),
            "stale_answers": len(answers) - len(current),
            "disagreement": len({a["choice_id"] for a in current}) > 1,
            "answers": answers,
        })
    return report


def render_table(report: list[dict[str, Any]]) -> str:
    """The report as text: one block per question, each answer under it with its full explanation."""
    if not report:
        return "No questions match.\n"
    lines: list[str] = []
    for item in report:
        flags = [f"{item['answer_count']} current answer{'s' if item['answer_count'] != 1 else ''}"]
        if item["stale_answers"]:
            flags.append(f"{item['stale_answers']} on an earlier revision")
        if item["disagreement"]:
            flags.append("DISAGREEMENT")
        lines.append(f"{item['id']}  [{item['status']} / {item['runtime_state']}]  {item['revision']}  "
                     + ", ".join(flags))
        lines.append(f"  {_clean(item['prompt'], fold=True)}")
        if item["who_can_answer"]:
            lines.append(f"  Who can answer: {_clean(item['who_can_answer'], fold=True)}")
        for answer in item["answers"]:
            name = answer["self_reported_name"] or "(no name)"
            stale = f"  STALE ({answer['question_revision']})" if answer["stale_for_current_revision"] else ""
            choice = answer["choice_id"] + (f" ({answer['choice_label']})" if answer["choice_label"] else "")
            lines.append(f"  - {answer['answered_at_utc']}  {choice}  {name}  "
                         f"[{answer['identity_basis']}]  {answer['answer_id']}{stale}")
            for text in (answer["explanation"] or "(no explanation)").splitlines() or [""]:
                lines.append(f"      {_clean(text, fold=True)}")
        lines.append("")
    return "\n".join(lines)


def render_share(config: GatewayConfig) -> str:
    """A nudge for Slack or email listing the open questions: ids, prompts and who can answer, from questions.yaml
    alone. It never holds an answer, a count, a name or a group (`share_notes` names those, for the maintainer)."""
    open_questions = [q for q in config.questions if q.status == "open"]
    if not open_questions:
        return "No open questions right now.\n"
    count = len(open_questions)
    lines = [
        f"The data team has {count} open question{'s' if count != 1 else ''} and would value your answer. In Claude "
        "(or another assistant connected to Refdesk), run the review_open_questions prompt, or ask it to list open "
        "data questions. It shows the evidence and records your answer once you confirm it.",
        "",
    ]
    for question in open_questions:
        lines.append(f"- {question.id}: {_clean(question.prompt, fold=True)}")
        if question.who_can_answer:
            lines.append(f"  Who can answer: {_clean(question.who_can_answer, fold=True)}")
    return "\n".join(lines) + "\n"


def share_notes(config: GatewayConfig) -> list[str]:
    """For the maintainer only, never in the nudge: each open question's audience, so the nudge is posted only where
    the people who may see the question read (anyone else is told it does not exist)."""
    return [
        f"{q.id} is visible only to {', '.join(q.audience_groups)} (and its owner); post the nudge where they read."
        for q in config.questions if q.status == "open" and q.audience_groups
    ]
