"""The telemetry, feedback and questions views as packaged SQL, for `refdesk views --print`.

`refdesk/_views/<view>.sql` holds the same SQL Terraform installs from `terraform/views.tf`, with
`{billing_project}`, `{telemetry_dataset}`, `{feedback_dataset}`, `{questions_dataset}` and
`{questions_read_dataset}` in place of the project and the datasets; tests/test_views.py keeps the two
byte-identical. Rendering is plain text substitution (the SQL has its own braces), over values validated as a project
ID and as dataset names. The four questions views print only with `include_questions` (`--include-questions`).
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from importlib import resources

from refdesk.evidence import _PROJECT_ID

DEFAULT_TELEMETRY_DATASET = "mcp_telemetry"
DEFAULT_FEEDBACK_DATASET = "mcp_feedback"
DEFAULT_QUESTIONS_DATASET = "mcp_questions"
DEFAULT_QUESTIONS_READ_DATASET = "mcp_questions_read"
# Each view and the sink dataset it lives in, in dependency order (a view reads only views listed before it).
VIEWS: tuple[tuple[str, str], ...] = (
    ("v_events", "telemetry"),
    ("v_feedback", "feedback"),
    ("v_adoption_daily", "telemetry"),
    ("v_recurring_queries", "telemetry"),
    ("v_metric_and_table_gaps", "telemetry"),
    ("v_friction_sessions", "telemetry"),
    ("v_feedback_inbox", "feedback"),
    ("v_feedback_requesters", "feedback"),
    ("v_demand_clusters", "telemetry"),
)
VIEW_NAMES = tuple(name for name, _ in VIEWS)
# The answers views, in dependency order. v_question_answers_public lives in the read dataset and is the only one the
# gateway may read: it is authorized on the private answers dataset, which it reads directly.
QUESTION_VIEWS: tuple[tuple[str, str], ...] = (
    ("v_question_answers", "questions"),
    ("v_question_answers_latest", "questions"),
    ("v_question_respondents", "questions"),
    ("v_question_answers_public", "questions_read"),
)
QUESTION_VIEW_NAMES = tuple(name for name, _ in QUESTION_VIEWS)
PUBLIC_QUESTION_VIEW = "v_question_answers_public"
_DATASET = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,1023}")


def view_sql(name: str) -> str:
    """The packaged SQL template of one view, placeholders and all."""
    names = VIEW_NAMES + QUESTION_VIEW_NAMES
    if name not in names:
        raise ValueError(f"Unknown view {name!r}; expected one of: {', '.join(names)}.")
    return resources.files("refdesk").joinpath("_views", f"{name}.sql").read_text(encoding="utf-8")


def render_view(name: str, *, billing_project: str, telemetry_dataset: str = DEFAULT_TELEMETRY_DATASET,
                feedback_dataset: str = DEFAULT_FEEDBACK_DATASET, questions_dataset: str = DEFAULT_QUESTIONS_DATASET,
                questions_read_dataset: str = DEFAULT_QUESTIONS_READ_DATASET) -> str:
    """One view's SQL with its placeholders filled in as given (callers validate; see `create_view_statements`)."""
    sql = view_sql(name)
    for placeholder, value in (
        ("{billing_project}", billing_project),
        ("{telemetry_dataset}", telemetry_dataset),
        ("{feedback_dataset}", feedback_dataset),
        ("{questions_dataset}", questions_dataset),
        ("{questions_read_dataset}", questions_read_dataset),
    ):
        sql = sql.replace(placeholder, value)
    return sql


def create_view_statements(billing_project: str, *, telemetry_dataset: str = DEFAULT_TELEMETRY_DATASET,
                           feedback_dataset: str = DEFAULT_FEEDBACK_DATASET, views: Iterable[str] = (),
                           include_questions: bool = False, questions_dataset: str = DEFAULT_QUESTIONS_DATASET,
                           questions_read_dataset: str = DEFAULT_QUESTIONS_READ_DATASET) -> str:
    """`CREATE OR REPLACE VIEW` statements for `views` (every view when empty), in dependency order whatever order
    they are asked for in. The four questions views come only with `include_questions`, after the nine others,
    followed by what a deployment without Terraform must grant by hand. ValueError on an invalid project or dataset
    name, an unknown view, or a questions view without `include_questions`."""
    if not _PROJECT_ID.fullmatch(billing_project or ""):
        raise ValueError(f"Invalid billing project {billing_project!r}: expected a GCP project ID.")
    checked = [("telemetry", telemetry_dataset), ("feedback", feedback_dataset)]
    if include_questions:
        checked += [("questions", questions_dataset), ("questions read", questions_read_dataset)]
    for label, dataset in checked:
        if not _DATASET.fullmatch(dataset or ""):
            raise ValueError(f"Invalid {label} dataset {dataset!r}: expected letters, digits and underscores.")
    if include_questions and questions_dataset == questions_read_dataset:
        raise ValueError("The questions dataset and the questions read dataset must differ.")
    wanted = set(views)
    known = VIEW_NAMES + (QUESTION_VIEW_NAMES if include_questions else ())
    unknown = sorted(wanted - set(known))
    if unknown:
        if set(unknown) <= set(QUESTION_VIEW_NAMES):
            raise ValueError(f"{', '.join(unknown)}: the questions views print only with --include-questions.")
        raise ValueError(f"Unknown view {', '.join(unknown)}; valid views: {', '.join(known)}.")
    datasets = {"telemetry": telemetry_dataset, "feedback": feedback_dataset, "questions": questions_dataset,
                "questions_read": questions_read_dataset}
    statements = []
    for name, role in VIEWS + (QUESTION_VIEWS if include_questions else ()):
        if wanted and name not in wanted:
            continue
        sql = render_view(name, billing_project=billing_project, telemetry_dataset=telemetry_dataset,
                          feedback_dataset=feedback_dataset, questions_dataset=questions_dataset,
                          questions_read_dataset=questions_read_dataset)
        statements.append(f"CREATE OR REPLACE VIEW `{billing_project}.{datasets[role]}.{name}` AS\n{sql.rstrip()};\n")
    if include_questions and (not wanted or PUBLIC_QUESTION_VIEW in wanted):
        statements.append(
            "-- Without Terraform (create_question_views = true does both), authorize the view\n"
            f"-- `{billing_project}.{questions_read_dataset}.{PUBLIC_QUESTION_VIEW}` on the dataset\n"
            f"-- `{billing_project}.{questions_dataset}` (dataset sharing, Authorized views), then grant the gateway\n"
            f"-- service account roles/bigquery.dataViewer on `{billing_project}.{questions_read_dataset}` only:\n"
            f"-- never any role on `{questions_dataset}`, and neither dataset in bigquery.allowed_datasets.\n"
        )
    return "\n".join(statements)
