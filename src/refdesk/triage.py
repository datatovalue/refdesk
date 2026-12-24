"""Synthesize engineering tickets from feedback, telemetry, contracts and warehouse metadata."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from refdesk.config import ColumnSpec, GatewayConfig, TableSpec, canonical_type
from refdesk.mcp_common import sanitize_control_and_bidi

if TYPE_CHECKING:
    from refdesk.policy import PolicyEngine

_UNKNOWN_PRIVACY = "unclassified"
_PRIVACY_REVIEW = "WARNING: unclassified upstream column — verify PII/privacy status and aggregation grain before exposing"
_UNCONFIRMED_PRIVACY = ("", "none", _UNKNOWN_PRIVACY)
_UNLABELLED_RULE = "policy.unlabelled_personal_data"


def _odcs_label(src: ColumnLocation | None = None) -> str:
    """The ODCS `customProperties` lines that label a column in a contract snippet: `src`'s personal-data label exactly
    as its contract declares it (`unclassified` included), else `none`. Without a label the column is refused to every
    caller (`policy.unlabelled_personal_data`)."""
    label = src.personal_data.strip() if src is not None and src.labelled else ""
    return f"        customProperties:\n          - property: personalData\n            value: {label or 'none'}"


def _neutralize_untrusted_text(text: str) -> str:
    text = sanitize_control_and_bidi(text)
    text = re.sub(r"@(?=(?:channel|here|everyone)\b)", "@\u200b", text, flags=re.IGNORECASE)
    return re.sub(r"``(?=`)", "``\u200b", text)


def sanitize_untrusted_text(text: str) -> str:
    """Neutralize terminal escapes, control, bidi and tag characters, GitHub @user and @org/team mentions, code
    fences, raw HTML and entities."""
    # Escaping `&` first keeps an entity such as `&#64;` from rendering as a live `@`.
    text = _neutralize_untrusted_text(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # An `@` not glued to an ASCII letter or digit can start a mention once Markdown renders: after `_x_`, a
    # closing backtick or a non-ASCII letter, the `@` begins a new text node.
    return re.sub(r"(?<![A-Za-z0-9])@(?=[A-Za-z0-9])", "@\u200b", text)


def _markdown_line(text: str) -> str:
    return " ".join(sanitize_untrusted_text(text).splitlines())


def _code(value: object) -> str:
    """`value` as one inline code span, without its own backticks so it cannot close the span early."""
    return f"`{str(value).replace('`', '')}`"


def _inline_code(text: str) -> str:
    """Untrusted `text` as one sanitized, single-line inline code span."""
    return f"`{_markdown_line(str(text).replace('`', ''))}`"


# Zero-width and other invisible format characters: in a title they hide text, and alone they make an empty one.
_INVISIBLE = re.compile("[\u00ad\u180e\u200b-\u200d\u2060-\u2064\ufeff]")


def _code_span_text(text: str) -> str:
    """Untrusted `text` for the inside of a title's code span: one line, without backticks, controls, escapes, bidi
    or invisible characters, a mention-like `@` broken. Not entity-escaped: Markdown renders no HTML, entity or link
    inside a code span, and a `gh issue create --title` is plain text, so `R&D` and `> 100` stay as written."""
    text = " ".join(_INVISIBLE.sub("", sanitize_control_and_bidi(text)).replace("`", "").split())
    return re.sub(r"(?<![A-Za-z0-9])@(?=[A-Za-z0-9])|@(?=(?:channel|here|everyone)\b)", "@\u200b", text, flags=re.I)


@dataclass(frozen=True)
class FeedbackInput:
    feedback_id: str
    kind: str
    urgency: str
    summary: str
    client: str = "claude_ai"
    actor_id: str = ""
    actor_groups: tuple[str, ...] = ()
    impact: str = ""
    goal: str = ""
    missing_entity: str = ""
    stuck_metric: str = ""
    expected_vs_actual: str = ""
    related_tables: tuple[str, ...] = ()
    related_job_id: str = ""
    suggested_grain: str = ""


@dataclass(frozen=True)
class TelemetryEvidence:
    unique_actors: int = 1
    related_events_30d: int = 1
    failed_query_count: int = 0
    error_classes: tuple[str, ...] = ()
    sql_fingerprints: tuple[str, ...] = ()
    related_job_ids: tuple[str, ...] = ()
    failed_sql_sample: str = ""
    policy_rules_hit: tuple[str, ...] = ()
    actor_provenance: str = ""


@dataclass(frozen=True)
class ColumnLocation:
    project: str
    dataset: str
    table: str
    column: str
    data_type: str
    layer: str              # curated | staging | raw | other
    personal_data: str = "none"
    labelled: bool = True   # False: no contract labels the column, and `personal_data` is only `unclassified`


@dataclass
class SynthesizedTicket:
    ticket_id: str
    feedback_ids: list[str]
    title: str
    root_cause: str
    priority: str
    owner: str
    demand_evidence: dict[str, Any]
    warehouse_reality: dict[str, Any]
    proposed_changes: list[dict[str, str]] = field(default_factory=list)
    acceptance_sql: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "feedback_ids": self.feedback_ids,
            "title": self.title,
            "root_cause": self.root_cause,
            "priority": self.priority,
            "owner": self.owner,
            "demand_evidence": self.demand_evidence,
            "warehouse_reality": self.warehouse_reality,
            "proposed_changes": self.proposed_changes,
            "acceptance_sql": self.acceptance_sql,
        }

    def markdown_title(self) -> str:
        """The title on one line for a Markdown H1 and `gh issue create --title`: text outside code spans escaped,
        text inside them only cleaned (`_code_span_text`). Every title template puts what it quotes in `_code`, which
        drops backticks, so the spans pair up; if they ever do not, all of it is escaped."""
        parts = self.title.split("`")
        if len(parts) % 2 == 0:
            return _markdown_line(self.title)
        return "".join(f"`{_code_span_text(part)}`" if i % 2 else _markdown_line(part) for i, part in enumerate(parts))

    def to_markdown(self) -> str:
        feedback_ids = ", ".join(_inline_code(fid) for fid in self.feedback_ids)
        lines = [
            f"# [{self.priority}] {self.markdown_title()}",
            "",
            f"- **Ticket ID:** `{self.ticket_id}`",
            f"- **Root Cause:** `{self.root_cause}`",
            f"- **Owner:** {_inline_code(self.owner)}",
            f"- **Feedback IDs:** {feedback_ids}",
            "",
            "## 1. Demand & Friction Evidence (Last 30 Days)",
            f"- **Unique actors affected:** {self.demand_evidence['unique_actors']}",
            f"- **Related telemetry / feedback events:** {self.demand_evidence['related_events_30d']}",
            f"- **Failed queries:** {self.demand_evidence.get('failed_query_count', 0)}",
        ]
        if self.demand_evidence.get("actor_provenance") == "shared_connector":
            lines.append("- **Actor estimate:** Events without an actor ID are grouped by shared connector.")
        for key, label in (("error_classes", "Error classes"), ("sql_fingerprints", "SQL fingerprints"),
                           ("related_job_ids", "BigQuery Job IDs")):
            if values := self.demand_evidence.get(key):
                formatted = ", ".join(_inline_code(value) for value in values)
                lines.append(f"- **{label}:** {formatted}")
        for key, label in (("impact", "Impact"), ("goal", "Goal"), ("suggested_grain", "Suggested grain")):
            if value := self.demand_evidence.get(key):
                lines.append(f"- **{label}:** {_markdown_line(value)}")
        if related := self.demand_evidence.get("related_tables"):
            lines.append(f"- **Related tables:** {', '.join(_inline_code(name) for name in related)}")
        for quote in self.demand_evidence.get("summary_quotes", []):
            lines.append("")
            lines.extend(f"> {line}" for line in sanitize_untrusted_text(quote).split("\n"))

        lines.extend(["", "## 2. Warehouse Reality Check (BigQuery Metadata — Zero Rows Exported)"])
        lines.append(f"Search tokens: {', '.join(f'`{t}`' for t in self.warehouse_reality.get('searched_tokens', []))}")
        probe_note = _probe_note(
            not self.warehouse_reality.get("probe_skipped", False),
            self.warehouse_reality.get("probe_truncated", False),
            self.warehouse_reality.get("probe_note", ""),
        )
        if probe_note:
            lines.append(f"\n_{_markdown_line(probe_note)}_")
        matches = self.warehouse_reality.get("matches", [])
        if matches:
            lines.extend(
                [
                    "",
                    "| Layer | Dataset.Table | Column | Type | Personal Data |",
                    "|---|---|---|---|---|",
                ]
            )
            for m in matches:
                resource = _inline_code(f"{m['project']}.{m['dataset']}.{m['table']}")
                lines.append(
                    f"| **{m['layer']}** | {resource} | {_inline_code(m['column'])} | "
                    f"{_inline_code(m['data_type'])} | {_inline_code(m.get('personal_data', _UNKNOWN_PRIVACY))} |"
                )
        elif not probe_note:
            lines.append("\n_No matching columns found in BigQuery `INFORMATION_SCHEMA.COLUMNS` in the configured region._")

        lines.extend(["", "## 3. Proposed Engineering Changes"])
        for ch in self.proposed_changes:
            lines.extend(
                [
                    f"### {_inline_code(ch['file'])} — {_markdown_line(ch['action'])}",
                    "```",
                    _neutralize_untrusted_text(ch["snippet"]).rstrip(),
                    "```",
                    "",
                ]
            )

        lines.append("## 4. Acceptance Test SQL")
        if self.acceptance_sql:
            lines.extend([
                "Run through the MCP gateway after deployment with a non-empty result.",
                "```sql",
                _neutralize_untrusted_text(self.acceptance_sql).rstrip(),
                "```",
            ])
        elif probe_note:  # skipped, refused, failed or truncated
            lines.append("Pending a complete warehouse metadata check.")
        else:
            lines.append("Pending a concrete target column or metric once the gap is scoped.")
        return "\n".join(lines).rstrip() + "\n"


def classify_dataset_layer(dataset: str, config: GatewayConfig) -> str:
    d = dataset.lower()
    for name, layer in config.triage.dataset_layers.items():
        if name.lower() == d:
            return layer
    if any(ds.lower() == d for _, ds in config.allowed_datasets):
        return "curated"
    if "raw" in d:
        return "raw"
    if "staging" in d or "stg" in d:
        return "staging"
    return "other"


def extract_search_tokens(fb: FeedbackInput) -> list[str]:
    """Derive concrete BigQuery column/table search tokens from feedback fields."""
    tokens: list[str] = []
    for raw in (fb.missing_entity, fb.stuck_metric):
        if raw:
            stripped = raw.strip().strip("`")
            # For dotted refs like `dataset.table.column`, search the leaf entity only so dataset/table
            # prefixes never sweep unrelated tables or policy denials into the ticket evidence.
            target = stripped.rsplit(".", 1)[-1] if "." in stripped and " " not in stripped else stripped
            clean = re.sub(r"[^a-zA-Z0-9_]+", "_", target.lower()).strip("_")
            if len(clean) >= 3:
                tokens.append(clean)
            for part in re.findall(r"[a-z0-9_]{3,}", target.lower()):
                if part not in {"the", "and", "for", "with", "from", "rate", "metric", "table", "column", "missing"}:
                    tokens.append(part)
    if not tokens:
        for part in re.findall(r"[a-z][a-z0-9_]{3,}", fb.summary.lower()):
            if "_" in part:
                tokens.append(part)
    return list(dict.fromkeys(tokens))[:8]


_PROBE_MATCHES = 50
_METADATA_VIEWER = "roles/bigquery.metadataViewer"
_JOB_USER = "roles/bigquery.jobUser"
_DATASET_ID = re.compile(r"[A-Za-z0-9_]{1,1024}")
# BigQuery's reason codes (`accessDenied`, `quotaExceeded`): anything else, such as a proxy's `user:<address>`, is
# dropped whole rather than trimmed, so no identity can come through.
_REASON_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}")
_COLUMNS_SELECT = """
        SELECT table_catalog, table_schema, table_name, column_name, data_type
        FROM `{view}`
        WHERE EXISTS (SELECT 1 FROM UNNEST(@patterns) AS pat WHERE LOWER(column_name) LIKE pat)
        ORDER BY table_schema, table_name, column_name
        LIMIT {limit}
    """


def _error_tag(exc: BaseException) -> str:
    """`exc`'s class and API reason codes, e.g. `Forbidden (accessDenied)`. Never its message, which can name
    identities, projects or jobs that do not belong in a ticket."""
    reasons = [
        str(err["reason"])
        for err in (getattr(exc, "errors", None) or ())[:5]
        if isinstance(err, dict) and isinstance(err.get("reason"), str) and _REASON_CODE.fullmatch(err["reason"])
    ]
    tag = ", ".join(dict.fromkeys(reasons))
    return f"{type(exc).__name__} ({tag})" if tag else type(exc).__name__


class _SubmitRefused(Exception):
    """BigQuery refused (403) to create a probe's query job, so it read nothing. `cause` tells a permission refusal
    (the caller may not run jobs in the billing project) from a project-wide quota or billing limit; either way every
    later job in that project would be refused too."""

    def __init__(self, cause: BaseException):
        super().__init__(type(cause).__name__)
        self.cause = cause


@dataclass
class _Fallback:
    """What the per-dataset fallback did with each allowed dataset."""
    probed: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)        # 403 while reading the dataset's metadata
    job_refused: list[str] = field(default_factory=list)    # 403 (access denied) at job submission
    limited: list[str] = field(default_factory=list)        # 403 (quota or billing) at job submission
    failed: list[str] = field(default_factory=list)
    stop_reason: str = ""                                   # why the remaining datasets were not probed

    def considered(self) -> int:
        return len(self.probed) + len(self.refused) + len(self.job_refused) + len(self.limited) + len(self.failed)


def _dataset_probe_note(config: GatewayConfig, region_view: str, region_job_refused: bool, done: _Fallback,
                        unprobed: int) -> str:
    """Why a probe that fell back to the allowed datasets is incomplete, naming each dataset it could not read. A
    403 at job submission and a 403 on the metadata itself call for different grants, so each is named only when
    observed; a quota or billing refusal calls for none."""
    billing, data = _code(config.billing_project), _code(config.data_project)
    if region_job_refused:
        note = (
            f"The region-wide metadata probe ({_code(region_view)}) was refused (403) when its query job was submitted: "
            f"the caller may lack {_JOB_USER} (bigquery.jobs.create) on {billing}."
        )
    else:
        note = (
            f"The region-wide metadata probe ({_code(region_view)}) was refused (403): the caller may lack "
            f"{_METADATA_VIEWER} on {data}."
        )
    if done.probed:
        note += (
            f" Only the allowed datasets were probed ({', '.join(map(_code, done.probed))}); columns in other datasets, "
            "such as upstream staging or raw sources, were not checked."
        )
    if done.refused:
        note += f" Refused (403, needs {_METADATA_VIEWER} on the dataset or project): {', '.join(map(_code, done.refused))}."
    if done.job_refused:
        note += (
            f" Refused at job submission (403, needs {_JOB_USER} on {billing}): {', '.join(map(_code, done.job_refused))}."
        )
    if done.limited:
        note += f" Refused at job submission by a quota or billing limit: {', '.join(done.limited)}."
    if done.failed:
        note += f" Could not be read: {', '.join(done.failed)}."
    if unprobed:
        note += f" {unprobed} more allowed dataset(s) were not probed{done.stop_reason}."
    if not done.probed:
        metadata_refused = not region_job_refused or bool(done.refused)  # a metadata read was refused
        job_refused = region_job_refused or bool(done.job_refused)       # a job was refused before any read
        if metadata_refused and job_refused:
            note += (
                f" No column metadata was read: check bigquery.jobs.create ({_JOB_USER}) on {billing}, and "
                f"{_METADATA_VIEWER} on {data} or its datasets."
            )
        elif job_refused:
            note += f" No column metadata was read: check bigquery.jobs.create ({_JOB_USER}) on {billing}."
        else:
            note += f" No column metadata was read: grant {_METADATA_VIEWER} on {data} or its datasets."
    return note


def probe_bigquery_columns_live(
    bq_client: Any,
    config: GatewayConfig,
    tokens: list[str],
) -> tuple[list[ColumnLocation], bool, str]:
    """Metadata-only BigQuery probe of INFORMATION_SCHEMA.COLUMNS (zero table rows read): `(matches, truncated,
    note)`, where a non-empty `note` says why the probe is incomplete.

    The region-wide view comes first. When BigQuery refuses it (403, access denied), each allowed dataset's own view is
    probed instead, in order, until more than 50 matches are in. A refused or failed read is never raised: it becomes
    the note, so a ticket is still built and never claims the warehouse lacks a column it could not check. A transport
    or auth failure, or a job submission refused for permission, quota or billing, ends the fallback: every later
    dataset would meet it too."""
    from google.api_core.exceptions import Forbidden, GoogleAPIError
    from google.auth.exceptions import GoogleAuthError

    from refdesk.evidence import _PROJECT_ID, _is_access_denied, like_patterns, start_query

    # OSError covers transport failures: requests.RequestException and TimeoutError both derive from it.
    transport = (GoogleAuthError, OSError)
    errors = (GoogleAPIError, *transport)
    patterns = like_patterns(tokens)
    if not patterns.values:
        return [], False, ""

    def read(view: str, limit: int) -> list[dict[str, Any]]:
        try:
            job = start_query(bq_client, config, _COLUMNS_SELECT.format(view=view, limit=limit), [patterns])
        except Forbidden as exc:  # every 403 at submission keeps its phase, whatever its reason
            raise _SubmitRefused(exc) from exc
        return [dict(row.items()) for row in job.result(timeout=30)]

    region_view = f"{config.data_project}.region-{config.location.lower()}.INFORMATION_SCHEMA.COLUMNS"
    note = ""
    try:
        rows = read(region_view, _PROBE_MATCHES + 1)
    except (Forbidden, _SubmitRefused) as exc:
        region_job_refused = isinstance(exc, _SubmitRefused)
        cause = exc.cause if isinstance(exc, _SubmitRefused) else exc
        if not _is_access_denied(cause):
            # A quota or billing 403 refuses the per-dataset views just the same.
            return [], False, f"The warehouse metadata probe was refused ({_error_tag(cause)}): no column metadata was read."
        rows, done = [], _Fallback()
        datasets = list(config.allowed_datasets)
        for project, dataset in datasets:
            if len(rows) > _PROBE_MATCHES:
                done.stop_reason = f": the probe already holds more than {_PROBE_MATCHES} matches"
                break
            name = f"{project}.{dataset}"
            if not (_PROJECT_ID.fullmatch(project) and _DATASET_ID.fullmatch(dataset)):
                done.failed.append(f"{_code(name[:100])} (not a valid dataset reference)")  # never spliced into SQL
                continue
            try:
                rows.extend(read(f"{name}.INFORMATION_SCHEMA.COLUMNS", _PROBE_MATCHES + 1 - len(rows)))
            except _SubmitRefused as refusal:
                if _is_access_denied(refusal.cause):
                    done.job_refused.append(name)
                    done.stop_reason = " after BigQuery refused to start a query job"
                else:  # project-wide: every later job would hit the same limit, and no grant lifts it
                    done.limited.append(f"{_code(name)} ({_error_tag(refusal.cause)})")
                    done.stop_reason = " after a quota or billing refusal at job submission"
                break
            except Forbidden as dataset_exc:
                if _is_access_denied(dataset_exc):
                    done.refused.append(name)
                else:
                    done.failed.append(f"{_code(name)} ({_error_tag(dataset_exc)})")
                continue
            except transport as dataset_exc:
                done.failed.append(f"{_code(name)} ({_error_tag(dataset_exc)})")
                done.stop_reason = " after that transport or authentication failure"
                break
            except GoogleAPIError as dataset_exc:
                done.failed.append(f"{_code(name)} ({_error_tag(dataset_exc)})")
                continue
            done.probed.append(name)
        rows.sort(key=lambda row: tuple(str(row[k]) for k in ("table_schema", "table_name", "column_name", "table_catalog")))
        note = _dataset_probe_note(config, region_view, region_job_refused, done, len(datasets) - done.considered())
    except errors as exc:
        return [], False, f"The warehouse metadata probe failed ({_error_tag(exc)}): no column metadata was read."
    matches: list[ColumnLocation] = []
    for row in rows[:_PROBE_MATCHES]:
        proj = str(row["table_catalog"])
        ds = str(row["table_schema"])
        tbl = str(row["table_name"])
        col = str(row["column_name"])
        dtype = str(row["data_type"])
        spec = config.find_physical(proj, ds, tbl)  # a warehouse row: never another table's dataset_id alias
        column = spec.column_map().get(col.lower()) if spec else None
        label = column.personal_data.strip() if column else ""
        matches.append(
            ColumnLocation(
                project=proj,
                dataset=ds,
                table=tbl,
                column=col,
                data_type=dtype,
                layer=classify_dataset_layer(ds, config),
                # An unlabelled contracted column is as unclassified as an uncontracted one; a contract's own
                # `unclassified` label stays a label.
                personal_data=label or _UNKNOWN_PRIVACY,
                labelled=bool(label),
            )
        )
    return matches, len(rows) > _PROBE_MATCHES, note


def _probe_note(executed: bool, truncated: bool, note: str = "") -> str:
    """Why the metadata probe cannot establish absence: skipped, refused or failed (`note`), or truncated."""
    if not executed:
        return "The warehouse metadata probe was skipped."
    if truncated:
        truncation = f"The warehouse metadata probe was truncated to {_PROBE_MATCHES} matches."
        return f"{note} {truncation}" if note else truncation
    return note


def _resolve_owner(config: GatewayConfig, related_tables: tuple[str, ...]) -> str:
    for t_name in related_tables:
        spec = config.find_table(t_name)
        if spec and spec.owner:
            return spec.owner
    for t in config.tables:
        if t.owner:
            return t.owner
    for owner in config.codeowners.values():
        return owner
    return "@data-team"


_ACCEPTANCE_DAYS = 7
_MAX_ACCEPTANCE_COLUMNS = 10


# Ingestion-time partitioning's pseudo-columns have fixed types. The gateway refuses them like any other column
# until the table's column contract lists them, and always under `strict_flat_schema`, whose live-schema check never
# finds them; BigQuery selects them only under an alias.
_PSEUDO_PARTITION_TYPES = {"_PARTITIONTIME": "TIMESTAMP", "_PARTITIONDATE": "DATE"}
_PSEUDO_PARTITION_ALIASES = {"_PARTITIONTIME": "partition_time", "_PARTITIONDATE": "partition_date"}
_PLAIN_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _ident(name: str) -> str:
    """`name` as a quoted BigQuery identifier, so reserved words (`group`), names starting with a digit and
    other names that are not plain identifiers still parse."""
    return "`" + name.replace("\\", "\\\\").replace("`", "\\`") + "`"


def _partition_type(spec: TableSpec) -> str:
    """The canonical type of `spec`'s partition column; DATE when the contract does not type it."""
    field_name = spec.partition_field or ""
    if field_name.upper() in _PSEUDO_PARTITION_TYPES:
        return _PSEUDO_PARTITION_TYPES[field_name.upper()]
    column = spec.column_map().get(field_name.lower())
    return (canonical_type(column.data_type) if column else None) or "DATE"


def _partition_filter(spec: TableSpec | None, config: GatewayConfig) -> str:
    """A WHERE condition on `spec`'s partition column that BigQuery type-checks and the gateway's partition guard
    accepts: the last 7 partition dates (fewer under a smaller `max_partition_span_days`), bounded on both sides
    as the guard's own example is, with bounds of the column's contracted type. A TIMESTAMP or DATETIME range starts
    at midnight UTC of its first date, so even a one-day span reads all of today. An integer-range partition gets
    placeholders the engineer replaces, since no range follows from the contract. Empty when the table needs no
    partition filter."""
    if spec is None or not (spec.require_partition_filter and spec.partition_field):
        return ""
    days = min(_ACCEPTANCE_DAYS, config.limits.max_partition_span_days or _ACCEPTANCE_DAYS)
    column, kind = _ident(spec.partition_field), _partition_type(spec)
    if kind == "INT64":
        return f"{column} BETWEEN <min_partition_int> AND <max_partition_int> /* replace with a valid INT64 partition range */"
    first_date = f"DATE_SUB(CURRENT_DATE(), INTERVAL {days - 1} DAY)"
    if kind == "TIMESTAMP":  # BigQuery does not coerce DATE to TIMESTAMP
        return f"{column} BETWEEN CAST({first_date} AS TIMESTAMP) AND CURRENT_TIMESTAMP()"
    if kind == "DATETIME":
        return f"{column} BETWEEN CAST({first_date} AS DATETIME) AND CURRENT_DATETIME()"
    return f"{column} BETWEEN {first_date} AND CURRENT_DATE()"


def _partition_note(spec: TableSpec | None, config: GatewayConfig) -> str:
    """SQL comment lines on why the gateway would still refuse `_partition_filter`'s condition, to head the
    acceptance SQL; empty when nothing stands in its way."""
    if spec is None or not (spec.require_partition_filter and spec.partition_field):
        return ""
    field_name = spec.partition_field
    if config.strict_flat_schema and field_name.upper() in _PSEUDO_PARTITION_TYPES:
        return (
            "-- bigquery.strict_flat_schema checks every column a query reads against BigQuery's live table schema,\n"
            f"-- which never lists the ingestion-time pseudo-column {field_name}, so Refdesk refuses this check even\n"
            "-- once the column contract lists it: run it directly in BigQuery, or partition the table on a column of\n"
            "-- its schema.\n"
        )
    if spec.columns and field_name.upper() in _PSEUDO_PARTITION_TYPES and field_name.lower() not in spec.column_map():
        return (
            f"-- Prerequisite: add {field_name} to the column contract of {spec.short_name}. Refdesk refuses a column\n"
            "-- the contract does not list, ingestion-time pseudo-columns included, so this check fails through Refdesk\n"
            "-- until then.\n"
        )
    if _partition_type(spec) == "INT64" and config.limits.max_partition_span_days:
        return (
            "-- bigquery.limits.max_partition_span_days evaluates only date and time partition bounds, so Refdesk\n"
            "-- refuses this integer-range filter whatever range it covers: run this check directly in BigQuery, or\n"
            "-- through a Refdesk gateway without a day-span cap.\n"
        )
    return ""


def _readable_columns(spec: TableSpec | None, engine: PolicyEngine, groups: tuple[str, ...]) -> str:
    """The first contracted columns `groups` may read on `spec`, quoted; `*` only on a table without a contract,
    since the gateway refuses `SELECT *` on a contracted one. Pseudo-columns appear only when nothing else is
    readable, under the alias BigQuery requires to select them; with no readable column at all, `1 AS row_present`."""
    if spec is None or not spec.columns:
        return "*"
    readable = [c.name for c in spec.columns if engine.can_access_column(groups, spec, c).allowed]
    names = [_ident(name) for name in readable if name.upper() not in _PSEUDO_PARTITION_TYPES] or [
        f"{_ident(name)} AS {_PSEUDO_PARTITION_ALIASES[name.upper()]}" for name in readable
    ]
    return ", ".join(names[:_MAX_ACCEPTANCE_COLUMNS]) or "1 AS row_present"


def _where(*conditions: str) -> str:
    present = [c for c in conditions if c]
    return f"WHERE {' AND '.join(present)}\n" if present else ""


_TITLE_SENTENCE_CHARS = 100
_MAX_RELATED_TABLES = 10   # what report_feedback accepts
_PLACEHOLDER_CAUSES = ("unknown", "missing_source_data")
_TRAILING_PUNCTUATION = " .!?;:,-"
# A `.!?` run before whitespace, or a line break, may end a sentence; `_first_sentence` skips the full stop of an
# abbreviation: dotted letters (`U.S.`, `e.g.`, `i.e.`), the words below, and `No.`/`Nr.` before a number. A single
# letter (`table X.`) still ends a sentence.
_SENTENCE_BREAK = re.compile(r"[.!?]+(?=\s)|[\n\u2028\u2029]")
_INITIALS = re.compile(r"(?:[a-z]\.)+[a-z]")
_ABBREVIATIONS = frozenset({"vs", "approx", "cf", "ca", "incl", "excl", "resp", "mr", "mrs", "ms", "dr"})
_NUMBER_ABBREVIATIONS = frozenset({"no", "nr"})


def _plain_line(text: str, limit: int) -> str:
    """Untrusted `text` on one line without control, bidi or tag characters, at most `limit` characters. Markdown
    escaping is left to rendering, so it is never applied twice."""
    line = " ".join(sanitize_control_and_bidi(text).split())
    return line if len(line) <= limit else line[:limit - 1].rstrip() + "…"


def _is_abbreviation(text: str, stop: re.Match[str]) -> bool:
    """Whether the full stop `stop` matched in `text` ends an abbreviation rather than a sentence."""
    if stop.group() != ".":
        return False
    words = text[:stop.start()].split()
    word = words[-1].lstrip("([{\"'").lower() if words else ""
    if _INITIALS.fullmatch(word) or word in _ABBREVIATIONS:
        return True
    return word in _NUMBER_ABBREVIATIONS and text[stop.end():].lstrip()[:1].isdigit()


def _first_sentence(summary: str) -> str:
    """The first sentence of an untrusted summary for a title: one line, without backticks, invisible characters or
    trailing punctuation, at most 100 characters (cut at a word unless that leaves under half). Empty when the
    summary holds no letter or digit, so a title never shows an empty or invisible span."""
    text = _INVISIBLE.sub("", sanitize_control_and_bidi(summary)).replace("`", "").strip()
    end = next((m.start() for m in _SENTENCE_BREAK.finditer(text) if not _is_abbreviation(text, m)), len(text))
    first = " ".join(text[:end].split()).rstrip(_TRAILING_PUNCTUATION)
    if not any(ch.isalnum() for ch in first):
        return ""
    if len(first) > _TITLE_SENTENCE_CHARS:
        head = first[:_TITLE_SENTENCE_CHARS + 1]
        cut = head.rsplit(" ", 1)[0].rstrip(_TRAILING_PUNCTUATION) if " " in head else ""
        if len(cut) < _TITLE_SENTENCE_CHARS // 2:
            cut = first[:_TITLE_SENTENCE_CHARS].rstrip()
        first = cut + "…"
    return first


def _kind_label(kind: str) -> str:
    """`data_gap` as `Data gap`; anything outside `[a-z_]` dropped."""
    return re.sub(r"[^a-z_]", "", kind.lower()).replace("_", " ").strip().capitalize() or "Feedback"


def _data_gap_change(feedback: FeedbackInput, target: TableSpec | None, tokens: list[str], probe_note: str,
                     stringline: bool) -> dict[str, str]:
    """The proposed change for a data gap reported in words, with no column named or found: what is missing, where
    it could come from and when it is done. User text stays labelled as such, on single bounded lines. The new
    columns are declared where the gateway reads the table: its ODCS contract, or its `gateway.yaml` entry for a
    table declared there (standalone, or an overlay of a Stringline estate)."""
    missing = [f"  Report (user text): {_plain_line(feedback.summary, 500)}"]
    if feedback.goal.strip():
        missing.append(f"  Goal (user text): {_plain_line(feedback.goal, 300)}")
    if feedback.suggested_grain.strip():
        missing.append(f"  Suggested grain (user text): {_plain_line(feedback.suggested_grain, 120)}")
    related = [_plain_line(name, 256) for name in feedback.related_tables[:_MAX_RELATED_TABLES] if name.strip()]
    sources = [
        f"  Tables the report names (user text): {', '.join(related)}" if related else
        "  The report names no table: check the upstream staging and raw datasets for a source of this data."
    ]
    if probe_note:
        sources.append(f"  {probe_note}")
    elif tokens:
        sources.append(f"  Column names searched in INFORMATION_SCHEMA.COLUMNS without a match: {', '.join(tokens)}.")
    table = target.short_name if target else "A curated table or view"
    if target is not None and target.contract_file:
        file = target.contract_file
        label = f"{file} lists each new column with a reviewed personalData label (customProperties)."
    elif target is not None or not stringline:
        file = "gateway.yaml"
        entry = f"the `tables[]` entry of {target.short_name}" if target else "a `tables[]` entry for the table"
        label = f"gateway.yaml lists each new column under {entry} (`columns[]`) with a reviewed personal_data label."
    else:
        file = "contracts/<domain>/<table>.odcs.yaml"
        label = "Its ODCS contract lists each new column with a reviewed personalData label (customProperties)."
    done = [
        f"  1. {table} (or a new curated table or view) carries the data at the requested grain.",
        f"  2. {label}",
        "  3. A query through the Refdesk gateway returns it to the requester's groups.",
    ]
    return {
        "file": file,
        "action": "Close the reported data gap: what is missing, where it could come from, done when",
        "snippet": "\n".join(["What is missing", *missing, "", "Where it could come from", *sources, "", "Done when", *done]),
    }


def _compute_priority(fb: FeedbackInput, tel: TelemetryEvidence) -> str:
    if fb.urgency == "high" or fb.impact == "blocked" or tel.unique_actors >= 3 or tel.related_events_30d >= 10:
        return "P1"
    if fb.urgency == "normal" or fb.impact == "worked_around" or tel.failed_query_count >= 2 or fb.kind in ("wrong_number", "missing_metric"):
        return "P2"
    return "P3"


def synthesize_ticket(
    *,
    config: GatewayConfig,
    feedback: FeedbackInput,
    telemetry: TelemetryEvidence,
    warehouse_matches: list[ColumnLocation],
    probe_executed: bool = True,
    probe_truncated: bool = False,
    actor_provenance: str = "",
    probe_note: str = "",
) -> SynthesizedTicket:
    """Core deterministic engine tying feedback + telemetry + BQ metadata + Stringline into a ticket. A non-empty
    `probe_note` (from `probe_bigquery_columns_live`) marks the metadata probe as refused or partial."""
    from refdesk.policy import PolicyEngine

    tokens = extract_search_tokens(feedback)
    owner = _resolve_owner(config, feedback.related_tables)
    priority = _compute_priority(feedback, telemetry)
    pe = PolicyEngine(config)

    table_lookup = config.table_lookup()
    requested_tables = [name.strip().strip("`").lower() for name in feedback.related_tables]
    requested_spec = next((table_lookup[rt] for rt in requested_tables if rt in table_lookup), None)
    target_spec = requested_spec
    if target_spec is None and config.tables:
        target_spec = config.tables[0]

    target_fq_set = {
        table_lookup[rt].fq_name.lower() if rt in table_lookup else rt for rt in requested_tables
    }
    actor_groups = feedback.actor_groups or config.default_groups
    actor_provenance = actor_provenance or telemetry.actor_provenance
    refusal_note = probe_note.strip()
    probe_note = _probe_note(probe_executed, probe_truncated, refusal_note)

    exposed_to_caller: list[ColumnLocation] = []
    unexposed_elsewhere: list[ColumnLocation] = []
    uncontracted_on_target: list[tuple[ColumnLocation, TableSpec]] = []
    unlabelled_on_target: list[tuple[ColumnLocation, TableSpec]] = []
    denied_rules: list[str] = []
    for m in warehouse_matches:
        fq = f"{m.project}.{m.dataset}.{m.table}".lower()
        spec = table_lookup.get(fq)
        on_target = fq in target_fq_set if target_fq_set else spec is not None and spec == target_spec
        eligible = on_target or (not target_fq_set and m.layer == "curated")
        if not eligible or spec is None:
            unexposed_elsewhere.append(m)
            continue
        column = spec.column_map().get(m.column.lower())
        if column is None:
            # Evaluate named and table policies without treating missing metadata as a classification. An
            # uncontracted column has no label to review yet (the contract allowlist refuses it on its own), so it is
            # read as `none` here rather than tripping the unlabelled-column refusal meant for contracted columns.
            classification = "none" if m.personal_data.strip().lower() in _UNCONFIRMED_PRIVACY else m.personal_data
            policy_column = ColumnSpec(m.column, m.data_type, personal_data=classification)
        else:
            policy_column = column
        decision = pe.can_access_column(actor_groups, spec, policy_column)
        if not decision.allowed:
            if on_target:
                denied_rules.append(decision.rule_id)
                if decision.rule_id == _UNLABELLED_RULE:
                    unlabelled_on_target.append((m, spec))
        elif spec.columns and column is None:
            if on_target:
                uncontracted_on_target.append((m, spec))
            else:
                unexposed_elsewhere.append(m)
        else:
            exposed_to_caller.append(m)

    # Prefer curated or staging upstream sources over raw inputs.
    layer_rank = {"curated": 0, "staging": 1, "other": 2, "raw": 3}
    unexposed_elsewhere.sort(key=lambda m: (layer_rank.get(m.layer, 9), m.dataset, m.table, m.column))

    restricted_hit = any(m.personal_data.lower() not in _UNCONFIRMED_PRIVACY for m in warehouse_matches)

    # Classify root cause deterministically. Only the built-in contract allowlist marker
    # (`contract.uncontracted_column`) is demand for an unexposed column; operator-defined
    # policy rules (even if named `contract.*`) remain access restrictions.
    access_rules = tuple(r for r in telemetry.policy_rules_hit if r != "contract.uncontracted_column")
    policy_rules = access_rules or tuple(denied_rules)
    if feedback.kind == "access_request" or access_rules or (
        (denied_rules or restricted_hit) and not exposed_to_caller
    ):
        root_cause = "policy_restricted"
    elif uncontracted_on_target:
        root_cause = "unexposed_existing_column"
    elif not warehouse_matches and probe_note:
        root_cause = "unknown"
    elif feedback.kind in ("missing_metric", "stuck_calculation") and (exposed_to_caller or not feedback.missing_entity):
        root_cause = "missing_metric_definition"
    elif not exposed_to_caller and unexposed_elsewhere:
        root_cause = "unexposed_existing_column"
    elif exposed_to_caller:
        root_cause = "schema_or_skill_ambiguity"
    elif warehouse_matches:
        root_cause = "unknown"
    else:
        root_cause = "missing_source_data"

    proposed: list[dict[str, str]] = []
    entity_label = feedback.missing_entity or feedback.stuck_metric or (tokens[0] if tokens else "requested_field")
    contract_file = (target_spec.contract_file if target_spec and target_spec.contract_file else "contracts/<domain>/<table>.odcs.yaml")
    semantic_file = (config.metrics[0].semantic_file if config.metrics and config.metrics[0].semantic_file else "semantic/<domain>.ossie.yaml")
    target_table_fq = target_spec.fq_name if target_spec else f"{config.data_project}.{config.default_dataset}.<table>"
    target_table_short = target_spec.short_name if target_spec else f"{config.default_dataset}.<table>"
    # A report naming no column or metric, with no warehouse match, is titled by its own words, marked as user text,
    # never by a placeholder field name or by a summary word the probe merely searched for, whatever its root cause:
    # the classification and remediation below stay as they are.
    named = feedback.missing_entity.strip() or feedback.stuck_metric.strip()
    user_sentence = _first_sentence(feedback.summary) if not warehouse_matches and not named else ""
    # With nothing named or searched for, remediation text says so instead of quoting the placeholder.
    unnamed = not named and not tokens
    data_gap_in_words = (
        root_cause in _PLACEHOLDER_CAUSES and not warehouse_matches and feedback.kind == "data_gap"
        and not feedback.missing_entity.strip()
    )

    if root_cause == "unexposed_existing_column" and uncontracted_on_target:
        src, target = uncontracted_on_target[0]
        contract_file = target.contract_file or "contracts/<domain>/<table>.odcs.yaml"
        title = f"Expose existing column {_code(src.column)} in {_code(target.short_name)}"
        privacy_note = _PRIVACY_REVIEW if src.personal_data.lower() == _UNKNOWN_PRIVACY else (
            "Set logicalType and review privacy classification and caller access."
        )
        proposed.append({
            "file": contract_file,
            "action": f"Expose existing warehouse column {src.column} in ODCS contract {contract_file}",
            "snippet": (
                f"      - name: {src.column}\n"
                f"        physicalType: {src.data_type}\n"
                f"        # {privacy_note}\n"
                f"{_odcs_label(src)}"
            ),
        })
        # A plain projection: BigQuery cannot GROUP BY a GEOGRAPHY or JSON column, both valid contract types.
        acceptance_sql = (
            f"{_partition_note(target, config)}"
            f"SELECT {_ident(src.column)}\n"
            f"FROM `{target.fq_name}`\n"
            f"{_where(_partition_filter(target, config))}"
            f"LIMIT 20"
        )

    elif root_cause == "unexposed_existing_column":
        src = unexposed_elsewhere[0]
        upstream = _code(f"{src.dataset}.{src.table}")
        title = f"Expose {_code(src.column)} from {upstream} into {_code(target_table_short)}"
        privacy_note = f"-- {_PRIVACY_REVIEW}\n" if src.personal_data.lower() == _UNKNOWN_PRIVACY else ""
        proposed.append(
            {
                "file": f"models/{target_spec.table if target_spec else '<target_table>'}.sqlx (or Dataform/dbt model)",
                "action": f"Select {_code(src.column)} ({src.data_type}) from upstream {upstream} (verify privacy/aggregation grain)",
                "snippet": (
                    f"{privacy_note}"
                    f"-- Upstream column already exists in `{src.project}.{src.dataset}.{src.table}` ({src.data_type}, personalData={src.personal_data})\n"
                    f"SELECT\n"
                    f"  ...,\n"
                    f"  COALESCE(NULLIF({src.column}, ''), '(unknown)') AS {src.column}\n"
                    f"FROM `{src.project}.{src.dataset}.{src.table}`"
                ),
            }
        )
        proposed.append(
            {
                "file": contract_file,
                "action": f"Document {_code(src.column)} in ODCS contract schema",
                "snippet": (
                    f"      - name: {src.column}\n"
                    f"        logicalType: string\n"
                    f"        physicalType: {src.data_type}\n"
                    f"        description: \"Exposed from {src.dataset}.{src.table} to answer user demand ({feedback.feedback_id}).\"\n"
                    f"{_odcs_label(src)}"
                ),
            }
        )
        acceptance_sql = (
            f"{_partition_note(target_spec, config)}"
            f"SELECT {_ident(src.column)}, COUNT(*) AS row_count\n"
            f"FROM `{target_table_fq}`\n"
            f"{_where(_partition_filter(target_spec, config))}"
            f"GROUP BY 1 ORDER BY 2 DESC LIMIT 20"
        )

    elif root_cause == "missing_metric_definition":
        metric_slug = "<metric_name>" if unnamed else (
            re.sub(r"[^a-z0-9_]+", "_", (feedback.stuck_metric or entity_label).lower()).strip("_") or "metric_value"
        )
        title = f"Add canonical metric {_code(metric_slug)} to semantic layer"
        proposed.append(
            {
                "file": semantic_file,
                "action": f"Declare canonical {_code(metric_slug)} formula and synonyms in Apache Ossie model",
                "snippet": (
                    f"  - name: {metric_slug}\n"
                    f"    display_name: \"{feedback.stuck_metric or metric_slug}\"\n"
                    "    description: \"<Describe the metric and its business purpose>\"\n"
                    f"    expression:\n"
                    f"      sql: \"SAFE_DIVIDE(SUM(<numerator>), SUM(<denominator>))\"\n"
                    f"    datatype: Decimal\n"
                    f"    ai_context:\n"
                    f"      synonyms: [{metric_slug.replace('_', ' ')}]"
                ),
            }
        )
        proposed.append(
            {
                "file": "skills/ (regenerated via `refdesk export-skill`)",
                # The snippet is only the command, safe to paste into any shell; the audience note stays in prose.
                "action": (
                    "Re-export companion Claude Skill for its audience (replace group:default/analytics with the "
                    "skill's audience groups, comma-separated) and redeploy gateway catalog"
                ),
                "snippet": "refdesk export-skill --config gateway.yaml --groups group:default/analytics --out SKILL.md",
            }
        )
        # Cannot pass before the metric exists: the placeholders do not parse until the canonical SQL replaces them.
        # With no metric named, there is nothing to check yet.
        acceptance_sql = "" if unnamed else (
            f"{_partition_note(target_spec, config)}"
            f"-- 1. get_metric(\"{metric_slug}\") returns the canonical definition (not found until it is declared).\n"
            f"-- 2. Replace the expression with its canonical_sql and compare the result with the expected value.\n"
            f"SELECT SAFE_DIVIDE(SUM(<numerator>), SUM(<denominator>)) AS {_ident(metric_slug)}\n"
            f"FROM `{target_table_fq}`\n"
            f"{_where(_partition_filter(target_spec, config))}"
        ).rstrip()

    elif root_cause == "policy_restricted":
        # No group grant serves an unlabelled column: its fix is a reviewed label in its contract, never a permit. Any
        # other rule that fired is an access restriction of its own, reviewed beside the label.
        labelling = _UNLABELLED_RULE in policy_rules or bool(unlabelled_on_target)
        other_rules = [rule for rule in policy_rules if rule != _UNLABELLED_RULE]
        if labelling:
            src, spec = unlabelled_on_target[0] if unlabelled_on_target else (None, target_spec)
            column = src.column if src else "<column>"
            table_short = spec.short_name if spec else target_table_short
            title = f"Label column {_code(src.column if src else entity_label)} in {_code(table_short)} with its personalData classification"
            review = "        # `none` only after a privacy review; label personal data `indirect` or `direct` instead"
            if spec is not None and spec.contract_file:
                label_file, label = spec.contract_file, _odcs_label()
            else:  # declared in gateway.yaml (standalone, or an overlay of a Stringline estate)
                label_file, label = "gateway.yaml", "        personal_data: none"
            proposed.append(
                {
                    "file": label_file,
                    "action": (
                        f"Label the contracted column {_code(column)} with its personalData classification: a column without a "
                        f"label is refused to every caller ({_code(_UNLABELLED_RULE)}), so no group permit in policies/*.cedar "
                        "can serve it"
                    ),
                    "snippet": f"      - name: {column}\n{label}\n{review}",
                }
            )
            acceptance_sql = (
                f"{_partition_note(spec, config)}"
                f"SELECT {_ident(src.column)}\n"
                f"FROM `{spec.fq_name}`\n"
                f"{_where(_partition_filter(spec, config))}"
                f"LIMIT 20"
            ) if src and spec else ""
        if other_rules or not labelling:
            rule_ref = other_rules[0] if other_rules else "policies/*.cedar"
            if not labelling:
                title = f"Review access policy {_code(rule_ref)} for {_code(entity_label)} (privacy-safe aggregation or group grant)"
                acceptance_sql = f"-- Verify permitted aggregate view works for {list(feedback.actor_groups) or ['analytics']} without exposing personalData"
            proposed.append(
                {
                    "file": "policies/*.cedar",
                    # The rule is named here too, since a report in words takes the title from its summary.
                    "action": (
                        f"Review access policy {_code(rule_ref)}{' separately' if labelling else ''}: " if other_rules
                        else ""
                    ) + (
                        "DO NOT relax personalData forbid blindly — either create a privacy-safe aggregate view or add "
                        "group permit after DPO review"
                    ),
                    "snippet": (
                        f"// Triggered by feedback {feedback.feedback_id} (groups: {list(feedback.actor_groups)})\n"
                        f"// Option A (preferred): build a consent-gated / k-anonymous aggregate view without personalData columns.\n"
                        f"// Option B (if approved by privacy owner): permit specific group in policies/*.cedar."
                    ),
                }
            )

    elif root_cause == "schema_or_skill_ambiguity":
        title = f"Clarify schema / agent instructions on {_code(target_table_short)} for {_code(entity_label)}"
        proposed.append(
            {
                "file": contract_file,
                "action": "Clarify column description & `context.instructions` to eliminate AI SQL errors",
                "snippet": (
                    f"context:\n"
                    f"  instructions: |\n"
                    f"    Clarify handling of `{entity_label}` (errors observed: {', '.join(telemetry.error_classes) or 'discrepancy'}).\n"
                ),
            }
        )
        acceptance_sql = telemetry.failed_sql_sample or (
            f"{_partition_note(target_spec, config)}"
            f"SELECT {_readable_columns(target_spec, pe, actor_groups)}\n"
            f"FROM `{target_table_fq}`\n"
            f"{_where(_partition_filter(target_spec, config))}"
            f"LIMIT 10"
        )

    elif data_gap_in_words:
        title = (
            f"Investigate ingestion for missing source field {_code(entity_label)}" if root_cause == "missing_source_data"
            else f"Verify warehouse availability of {_code(entity_label)}"
        )
        proposed.append(_data_gap_change(feedback, requested_spec, tokens, probe_note, bool(config.stringline_root)))
        acceptance_sql = ""  # no column or metric to query yet: section 4 says so, the change says when it is done

    elif root_cause == "unknown":
        title = f"Verify warehouse availability of {_code(entity_label)}"
        proposed.append({
            "file": "BigQuery INFORMATION_SCHEMA.COLUMNS",
            "action": "Check the relevant datasets and target contract before planning changes",
            "snippet": probe_note or "The available matches did not establish the reported cause.",
        })
        acceptance_sql = ""

    else:  # missing_source_data
        title = f"Investigate ingestion for missing source field {_code(entity_label)}"
        field_ref = "the reported field" if unnamed else _code(entity_label)
        proposed.append(
            {
                "file": "events/ & ingestion pipeline (dlt / sGTM / collector)",
                "action": f"Capture {field_ref} upstream after checking the field name and source",
                "snippet": (
                    f"# Not found in `{config.data_project}` INFORMATION_SCHEMA.COLUMNS for tokens: {tokens}\n"
                    f"# 1. Add {field_ref} to Stringline event schema (`events/...schema.yaml`)\n"
                    f"# 2. Update collector / ingestion pipeline to land field in staging\n"
                    f"# 3. Expose in `{target_table_short}` + ODCS contract"
                ),
            }
        )
        # A single plain name is quoted, so a reserved word (`group`) parses; a dotted or free-text label is left
        # for the engineer to turn into a column reference. With no name at all, nothing can be selected yet.
        field_sql = _ident(entity_label) if _PLAIN_IDENTIFIER.fullmatch(entity_label) else entity_label
        acceptance_sql = "" if unnamed else (
            f"{_partition_note(target_spec, config)}"
            f"SELECT {field_sql}\n"
            f"FROM `{target_table_fq}`\n"
            f"{_where(_partition_filter(target_spec, config), f'{field_sql} IS NOT NULL')}"
            f"LIMIT 10"
        )

    if user_sentence:
        title = f"{_kind_label(feedback.kind)} (user report): {_code(user_sentence)}"

    digest = hashlib.sha256(f"{feedback.feedback_id}:{root_cause}:{entity_label}".encode("utf-8")).hexdigest()[:8]
    ticket_id = f"TKT-{digest.upper()}"

    job_ids = list(dict.fromkeys(([feedback.related_job_id] if feedback.related_job_id else []) + list(telemetry.related_job_ids)))
    related_tables = [name[:256] for name in feedback.related_tables[:_MAX_RELATED_TABLES] if name.strip()]

    return SynthesizedTicket(
        ticket_id=ticket_id,
        feedback_ids=[feedback.feedback_id],
        title=title,
        root_cause=root_cause,
        priority=priority,
        owner=owner,
        demand_evidence={
            # Telemetry may hold no event of the reporter's (a static key, or one outside the window), yet the report
            # itself is one affected actor.
            "unique_actors": max(telemetry.unique_actors, 1),
            "related_events_30d": telemetry.related_events_30d,
            "failed_query_count": telemetry.failed_query_count,
            "error_classes": list(telemetry.error_classes),
            "sql_fingerprints": list(telemetry.sql_fingerprints),
            "related_job_ids": job_ids,
            "summary_quotes": [feedback.summary],
            **({"impact": feedback.impact} if feedback.impact else {}),
            **({"goal": feedback.goal} if feedback.goal else {}),
            **({"suggested_grain": feedback.suggested_grain} if feedback.suggested_grain else {}),
            **({"related_tables": related_tables} if related_tables else {}),
            **({"actor_provenance": actor_provenance} if actor_provenance else {}),
        },
        warehouse_reality={
            "searched_tokens": tokens,
            "probe_truncated": probe_truncated,
            "probe_skipped": not probe_executed,
            **({"probe_note": refusal_note} if refusal_note else {}),
            "matches": [
                {
                    "project": m.project,
                    "dataset": m.dataset,
                    "table": m.table,
                    "column": m.column,
                    "data_type": m.data_type,
                    "layer": m.layer,
                    "personal_data": m.personal_data,
                }
                for m in warehouse_matches
            ],
        },
        proposed_changes=proposed,
        acceptance_sql=acceptance_sql,
    )
