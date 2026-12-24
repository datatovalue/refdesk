"""The telemetry and feedback views as packaged SQL, for `refdesk views --print`.

`refdesk/_views/<view>.sql` holds the same SQL Terraform Stage 3 installs from `terraform/views.tf`, with
`{billing_project}`, `{telemetry_dataset}` and `{feedback_dataset}` in place of the project and the two sink
datasets; tests/test_views.py keeps the two byte-identical. Rendering is plain text substitution (the SQL has its
own braces), over values validated as a project ID and as dataset names.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from importlib import resources

from refdesk.evidence import _PROJECT_ID

DEFAULT_TELEMETRY_DATASET = "mcp_telemetry"
DEFAULT_FEEDBACK_DATASET = "mcp_feedback"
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
_DATASET = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,1023}")


def view_sql(name: str) -> str:
    """The packaged SQL template of one view, placeholders and all."""
    if name not in VIEW_NAMES:
        raise ValueError(f"Unknown view {name!r}; expected one of: {', '.join(VIEW_NAMES)}.")
    return resources.files("refdesk").joinpath("_views", f"{name}.sql").read_text(encoding="utf-8")


def render_view(name: str, *, billing_project: str, telemetry_dataset: str = DEFAULT_TELEMETRY_DATASET,
                feedback_dataset: str = DEFAULT_FEEDBACK_DATASET) -> str:
    """One view's SQL with its placeholders filled in as given (callers validate; see `create_view_statements`)."""
    sql = view_sql(name)
    for placeholder, value in (
        ("{billing_project}", billing_project),
        ("{telemetry_dataset}", telemetry_dataset),
        ("{feedback_dataset}", feedback_dataset),
    ):
        sql = sql.replace(placeholder, value)
    return sql


def create_view_statements(billing_project: str, *, telemetry_dataset: str = DEFAULT_TELEMETRY_DATASET,
                           feedback_dataset: str = DEFAULT_FEEDBACK_DATASET, views: Iterable[str] = ()) -> str:
    """`CREATE OR REPLACE VIEW` statements for `views` (every view when empty), in dependency order whatever order
    they are asked for in. ValueError on an invalid project or dataset name or an unknown view."""
    if not _PROJECT_ID.fullmatch(billing_project or ""):
        raise ValueError(f"Invalid billing project {billing_project!r}: expected a GCP project ID.")
    for label, dataset in (("telemetry", telemetry_dataset), ("feedback", feedback_dataset)):
        if not _DATASET.fullmatch(dataset or ""):
            raise ValueError(f"Invalid {label} dataset {dataset!r}: expected letters, digits and underscores.")
    wanted = set(views)
    unknown = sorted(wanted - set(VIEW_NAMES))
    if unknown:
        raise ValueError(f"Unknown view {', '.join(unknown)}; valid views: {', '.join(VIEW_NAMES)}.")
    datasets = {"telemetry": telemetry_dataset, "feedback": feedback_dataset}
    statements = []
    for name, role in VIEWS:
        if wanted and name not in wanted:
            continue
        sql = render_view(name, billing_project=billing_project, telemetry_dataset=telemetry_dataset,
                          feedback_dataset=feedback_dataset)
        statements.append(f"CREATE OR REPLACE VIEW `{billing_project}.{datasets[role]}.{name}` AS\n{sql.rstrip()};\n")
    return "\n".join(statements)
