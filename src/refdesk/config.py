"""Unified runtime configuration and catalog model.

Supports two equally first-class modes:
  1. Stringline mode: loads contracts (ODCS), metrics (Ossie), business context (OKF),
     ownership (Backstage/CODEOWNERS), and access policies (Cedar) directly from a
     Stringline estate, merged with GCP runtime settings in gateway.yaml.
  2. Standalone mode: loads tables, metrics, concepts, and group ACLs directly from
     gateway.yaml with zero Stringline dependency.
"""
from __future__ import annotations

import dataclasses
import datetime
import difflib
import hashlib
import importlib.resources
import json
import math
import os
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import yaml

from refdesk.source_status import SourceStatusColumns, SourceStatusConfig, parse_table_ref
from refdesk.wire import INVISIBLE_CHARACTERS

if TYPE_CHECKING:
    from refdesk.gaps import GapEntry
    from refdesk.questions import QuestionEntry
    from refdesk.shipped import ShippedEntry


# The full Data Catalog resource name of one policy tag, as BigQuery reports it in a field's `policyTags.names`.
POLICY_TAG_NAME = re.compile(
    r"projects/[A-Za-z0-9_-]+/locations/[A-Za-z0-9_-]+/taxonomies/[0-9]+/policyTags/[0-9]+", re.ASCII
)
# A column's personal-data label (`none`, `indirect`, `direct`, ...): ASCII letters, digits, `_` and `-`, so a
# zero-width or look-alike character never makes `none` read as some other label.
PERSONAL_DATA_LABEL = re.compile(r"[A-Za-z0-9_-]{1,32}", re.ASCII)
# A column's role (ODCS 3.2.0 `semanticType`, standalone `semantic_type`).
SEMANTIC_TYPES = ("column", "measure", "dimension")


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    data_type: str = "STRING"
    description: str = ""
    # "none" | "indirect" | "direct" | ...; empty means unlabelled, which the gateway never serves to anyone
    # (`PolicyEngine.gateway_denial`): a non-personal column says `none` explicitly.
    personal_data: str = ""
    classification: str = ""
    # New fields go after the 0.2 ones, so a positional 0.2 constructor call keeps its meaning.
    # 0.3: the policy tag the warehouse owner attached to this physical column; set, the gateway never serves the
    # column to anyone and `refdesk verify-tags` checks the tag is there. Refdesk never creates or changes taxonomies.
    expected_policy_tag: str = ""
    # 0.4: `column` (the default), `measure` or `dimension` (ODCS `semanticType`, standalone `semantic_type`), in any
    # letter case. run_metric may filter and group an executable metric by its table's eligible dimensions
    # (`metric_dimension_problem`).
    semantic_type: str = "column"
    # 0.4: the values a dimension may hold (standalone `enum`: strings, whole numbers or booleans; an ODCS dimension's
    # `enum[].value`, any scalar). run_metric refuses a filter value that is not one of them, type included (`true` is
    # never `1`); a dimension with a value no filter can match (a decimal, null) is not eligible.
    enum_values: tuple[str | int | float | bool | None, ...] = ()

    def __post_init__(self) -> None:
        semantic = "column" if self.semantic_type is None else self.semantic_type
        if not isinstance(semantic, str) or semantic.strip().lower() not in SEMANTIC_TYPES:
            raise ValueError(
                f"Column `{self.name}`: `semantic_type` must be column, measure or dimension (got {self.semantic_type!r})."
            )
        object.__setattr__(self, "semantic_type", semantic.strip().lower())
        values = self.enum_values
        if not isinstance(values, (list, tuple)) or any(
            type(value) not in (str, int, float, bool, type(None)) for value in values
        ):
            raise ValueError(f"Column `{self.name}`: `enum` must be a list of scalar values (got {values!r:.120}).")
        object.__setattr__(self, "enum_values", tuple(values))
        if not isinstance(self.personal_data, str) or (
            self.personal_data.strip() and not PERSONAL_DATA_LABEL.fullmatch(self.personal_data.strip())
        ):
            raise ValueError(
                f"Column `{self.name}`: `personal_data` must be a label such as none, indirect or direct "
                f"(got {self.personal_data!r})."
            )
        if not isinstance(self.expected_policy_tag, str) or (
            self.expected_policy_tag and not POLICY_TAG_NAME.fullmatch(self.expected_policy_tag)
        ):
            raise ValueError(
                f"Column `{self.name}`: `expected_policy_tag` must be empty or a full policy tag resource name "
                "projects/<project>/locations/<location>/taxonomies/<id>/policyTags/<id> "
                f"(got {self.expected_policy_tag!r})."
            )


_TYPE_ALIASES = {
    "INTEGER": "INT64", "INT": "INT64", "SMALLINT": "INT64", "BIGINT": "INT64", "TINYINT": "INT64",
    "BYTEINT": "INT64", "FLOAT": "FLOAT64", "BOOLEAN": "BOOL", "DECIMAL": "NUMERIC", "BIGDECIMAL": "BIGNUMERIC",
}
# A whole BigQuery scalar type with only its permitted parameters: `NUMERIC(p[, s])`, `STRING(n)`. Anything after
# the type (`INT64 invalid`) or any other parameter does not match.
_TYPE_SYNTAX = re.compile(
    r"(BOOL|BOOLEAN|INT64|INT|INTEGER|SMALLINT|TINYINT|BYTEINT|BIGINT|FLOAT64|FLOAT|DATE|DATETIME|TIME|TIMESTAMP"
    r"|JSON|GEOGRAPHY|INTERVAL)"
    r"|(NUMERIC|DECIMAL|BIGNUMERIC|BIGDECIMAL)(?: *\( *([0-9]{1,2}) *(?:, *([0-9]{1,2}) *)?\))?"
    r"|(STRING|BYTES)(?: *\( *([1-9][0-9]{0,18}) *\))?"
)
_MAX_INT64 = (1 << 63) - 1
# What `bigquery.strict_flat_schema` serves: one value per cell. JSON, STRUCT/RECORD, ARRAY (a REPEATED field), RANGE
# and any type not written in full are containers or unknown, so never served.
FLAT_SCALAR_TYPES = frozenset({
    "STRING", "BYTES", "INT64", "FLOAT64", "NUMERIC", "BIGNUMERIC", "BOOL", "DATE", "DATETIME", "TIME", "TIMESTAMP",
    "GEOGRAPHY", "INTERVAL",
})


def canonical_type(data_type: Any) -> str | None:
    """The canonical name of a BigQuery scalar type written in full (`NUMERIC(10, 2)` -> `NUMERIC`, `integer` ->
    `INT64`); None for anything else, including trailing text (`INT64 invalid`) and malformed parameters."""
    if not isinstance(data_type, str) or not data_type.isascii():
        return None
    match = _TYPE_SYNTAX.fullmatch(data_type.strip().upper())
    if match is None:
        return None
    scalar, decimal, precision_text, scale_text, length_type, length_text = match.groups()
    keyword = scalar or decimal or length_type
    canonical = _TYPE_ALIASES.get(keyword, keyword)
    if precision_text is not None:
        precision, scale = int(precision_text), int(scale_text or "0")
        max_scale, max_integer_digits = (9, 29) if canonical == "NUMERIC" else (38, 38)
        if not (0 <= scale <= max_scale and max(1, scale) <= precision <= scale + max_integer_digits):
            return None
    if length_text is not None and not (1 <= int(length_text) <= _MAX_INT64):
        return None
    return canonical


def is_flat_scalar_type(data_type: Any, mode: Any = "NULLABLE") -> bool:
    """Whether a column of this type (and BigQuery field `mode`) holds one flat scalar per cell. A REPEATED field is an
    ARRAY whatever its element type; a missing, unknown or container type is not flat (fail closed)."""
    return canonical_type(data_type) in FLAT_SCALAR_TYPES and str(mode or "NULLABLE").upper() != "REPEATED"


# Leading duration of a freshness SLA such as `24h on order_date`; at most 9 digits keeps the seconds bounded.
_FRESHNESS = re.compile(
    r"^\s*(\d{1,9})\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)(?:\b|$)", re.IGNORECASE | re.ASCII
)
_FRESHNESS_UNIT_SECONDS = {"m": 60, "h": 3600, "d": 86400}


def parse_freshness_sla_seconds(raw: str) -> int | None:
    """Seconds in the leading duration of a freshness SLA (`24h`, `24h on order_date`, `30m`, `1d`).

    Returns None for a zero, missing or unparseable duration (`0h`, `nightly`, non-strings); never raises, so a
    contract's free-text SLA cannot fail config load.
    """
    match = _FRESHNESS.match(raw) if isinstance(raw, str) else None
    if match is None:
        return None
    return int(match.group(1)) * _FRESHNESS_UNIT_SECONDS[match.group(2)[0].lower()] or None


def dataset_key(project: str, dataset: str) -> tuple[str, str]:
    """A BigQuery dataset's identity: the project ID lowercased (GCP project IDs are lowercase) and the dataset spelled
    exactly. BigQuery dataset and table names are case-sensitive, so `curated` and `Curated` can be two datasets."""
    return project.lower(), dataset


def physical_key(project: str, dataset: str, table: str) -> str:
    """A BigQuery table's identity, `project.dataset.table` with only the project lowercased (see `dataset_key`):
    `curated.Orders` and `curated.orders` can be two tables, so they are never one key."""
    return f"{project.lower()}.{dataset}.{table}"


@dataclass(frozen=True)
class TableSpec:
    """An approved BigQuery table or authorized view."""

    dataset_id: str                 # Stringline ID (e.g. "dataset:observatory/granted_page_views_daily") or "dataset.table"
    project: str
    dataset: str
    table: str
    physical_type: str = "table"    # "table" | "view"
    description: str = ""
    instructions: str = ""
    owner: str = ""
    freshness: str = ""
    partition_field: str | None = None
    require_partition_filter: bool = False
    contract_file: str = ""
    columns: tuple[ColumnSpec, ...] = ()

    @property
    def fq_name(self) -> str:
        return f"{self.project}.{self.dataset}.{self.table}"

    @property
    def short_name(self) -> str:
        return f"{self.dataset}.{self.table}"

    @property
    def physical_key(self) -> str:
        return physical_key(self.project, self.dataset, self.table)

    @property
    def freshness_sla_seconds(self) -> int | None:
        """`freshness` as seconds (see `parse_freshness_sla_seconds`); None when it has no usable duration."""
        return parse_freshness_sla_seconds(self.freshness)

    def column_map(self) -> dict[str, ColumnSpec]:
        return {c.name.lower(): c for c in self.columns}


@dataclass(frozen=True)
class MetricSpec:
    """Canonical business metric definition (from Ossie or standalone YAML)."""

    metric_id: str                  # e.g. "metric:observatory/organic_ctr"
    name: str
    display_name: str
    description: str
    sql_expression: str
    datatype: str = "Decimal"
    source_tables: tuple[str, ...] = ()     # fq_names or dataset.table
    synonyms: tuple[str, ...] = ()
    concept_id: str = ""
    owner: str = ""
    caveats: str = ""
    semantic_file: str = ""
    # New fields go after the 0.2 ones, so a positional 0.2 constructor call keeps its meaning.
    # Opt-in to `run_metric`: off by default, so a metric stays discovery-only (`get_metric`). GatewayConfig checks an
    # executable metric against its one source table's contract when it is built (`query_guard.check_executable_metrics`).
    executable: bool = False
    date_field: str = ""            # the contracted DATE column `run_metric` bounds with start_date..end_date

    def __post_init__(self) -> None:
        if not isinstance(self.executable, bool):
            raise ValueError(f"Metric `{self.name}`: `executable` must be true or false (got {self.executable!r}).")
        if not isinstance(self.date_field, str):
            raise ValueError(f"Metric `{self.name}`: `date_field` must be a column name (got {self.date_field!r}).")


@dataclass(frozen=True)
class ConceptSpec:
    """Business concept & agent rules (from OKF Markdown or standalone YAML)."""

    concept_id: str                 # e.g. "concept:observatory/page_view"
    title: str
    description: str
    owner: str = ""
    body_markdown: str = ""
    agent_rules: tuple[str, ...] = ()
    not_to_be_confused_with: tuple[str, ...] = ()
    context_file: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyRule:
    """Normalized access rule parsed from Stringline Cedar or standalone YAML."""

    rule_id: str
    effect: str                     # "permit" | "forbid"
    resource_kind: str              # "dataset" | "column"
    resource_id: str | None = None  # exact dataset_id / fq_name, or None for wildcard type match
    principal_groups: tuple[str, ...] = ()   # empty = any principal
    unless_groups: tuple[str, ...] = ()      # groups exempted from forbid
    personal_data_ne_none: bool = False      # Cedar: when { resource.personalData != "none" }
    column_names: tuple[str, ...] = ()       # optional explicit column names (standalone YAML)


BQ_MIN_BYTES_BILLED = 10 * 2**20  # BigQuery bills at least 10 MiB per query; a lower job cap fails every job
MAX_ACTOR_REQUESTS_PER_MINUTE = 10_000


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class QueryLimits:
    max_bytes_billed: int = 10 * 2**30       # 10 GiB; passed unchanged to every job's maximum_bytes_billed
    max_rows: int = 1000
    default_rows: int = 200
    query_timeout_s: float = 60.0
    max_sql_chars: int = 100_000
    max_dry_run_bytes: int | None = None     # optional tighter cap on the dry-run estimate (may be below 10 MiB)
    max_partition_span_days: int | None = None  # optional cap on the days a partition filter may span
    # Seconds refdesk's in-process (L3) result cache keeps a result; 0 disables it. Until it expires, an identical
    # query from the same access groups on the same instance is answered without BigQuery, so upstream writes and
    # BigQuery IAM revocations can take up to this long to show there. Volatile queries (CURRENT_TIMESTAMP, RAND,
    # GENERATE_UUID, an unpinned CURRENT_DATE) are never cached.
    result_cache_s: int = 300
    # Off (None) by default. A process-local, per-instance request throttle: at most this many `run_query` and
    # `run_metric` calls per caller in any 60 s, counted on this instance only, before any BigQuery work. Not a
    # distributed or byte budget: N instances admit up to N times as many requests.
    actor_requests_per_minute: int | None = None

    def __post_init__(self) -> None:
        if not _is_int(self.max_bytes_billed) or self.max_bytes_billed < BQ_MIN_BYTES_BILLED:
            raise ValueError(
                f"`bigquery.limits.max_bytes_billed_gib` must be at least 10 MiB ({BQ_MIN_BYTES_BILLED / 2**30:g} GiB), "
                f"BigQuery's minimum billed bytes per query (got {self.max_bytes_billed!r} bytes). "
                "For a lower scan cap, set `bigquery.limits.max_dry_run_bytes`."
            )
        if not _is_int(self.max_rows) or self.max_rows < 1:
            raise ValueError(f"`bigquery.limits.max_rows` must be a whole number greater than 0 (got {self.max_rows!r}).")
        if not _is_int(self.default_rows) or not 1 <= self.default_rows <= self.max_rows:
            raise ValueError(
                f"`bigquery.limits.default_rows` must be a whole number in [1, max_rows = {self.max_rows}] "
                f"(got {self.default_rows!r})."
            )
        if self.max_dry_run_bytes is not None and (
            not _is_int(self.max_dry_run_bytes) or not 0 < self.max_dry_run_bytes <= self.max_bytes_billed
        ):
            raise ValueError(
                "`bigquery.limits.max_dry_run_bytes` must be a whole number of bytes in "
                f"(0, max_bytes_billed = {self.max_bytes_billed}] (got {self.max_dry_run_bytes!r})."
            )
        if self.max_partition_span_days is not None and (
            not _is_int(self.max_partition_span_days) or self.max_partition_span_days <= 0
        ):
            raise ValueError(
                "`bigquery.limits.max_partition_span_days` must be a whole number of days greater than 0 "
                f"(got {self.max_partition_span_days!r})."
            )
        if not _is_int(self.result_cache_s) or not 0 <= self.result_cache_s <= 3600:
            raise ValueError(
                "`bigquery.limits.result_cache_s` must be a whole number of seconds in [0, 3600]; 0 disables the "
                f"result cache (got {self.result_cache_s!r})."
            )
        if self.actor_requests_per_minute is not None and (
            not _is_int(self.actor_requests_per_minute)
            or not 1 <= self.actor_requests_per_minute <= MAX_ACTOR_REQUESTS_PER_MINUTE
        ):
            raise ValueError(
                "`bigquery.limits.actor_requests_per_minute` must be omitted (off) or a whole number in "
                f"[1, {MAX_ACTOR_REQUESTS_PER_MINUTE}] (got {self.actor_requests_per_minute!r})."
            )

    @property
    def dry_run_cap(self) -> int:
        """Most bytes a query's dry run may report: `max_dry_run_bytes` when set, else `max_bytes_billed`."""
        return self.max_dry_run_bytes if self.max_dry_run_bytes is not None else self.max_bytes_billed


REQUESTER_IDENTITY_MODES = ("none", "hashed", "email")


@dataclass(frozen=True)
class FeedbackConfig:
    """`requester_identity` decides who a feedback record names:

    - `hashed` (default): the pseudonymous `actor_id`, `rid` and `trace_id`, as for every other event.
    - `none`: the feedback record carries no `actor_id`, `rid`, `trace_id`, `mcp_session_id`, `related_job_id` or
      `follows_up`, so it cannot be joined to request or query telemetry by key, nor through an earlier identified
      report it follows up. `client` and `actor_groups` stay. The
      `request` event of the same call still carries the actor and its time, so a time-based join remains.
    - `email`: as `hashed`, plus the verified email of an OAuth caller whose JWT carries `email_verified: true`.
      Static-key callers never have one. The email goes only into the feedback record.
    """

    enabled: bool = True
    max_summary_chars: int = 500
    rate_limit_per_hour: int = 10
    sovereignty_mode: str = "pointer_alert"  # client_gcp_only | pointer_alert | sanitized_relay
    allowed_kinds: tuple[str, ...] = (
        "data_gap",
        "stuck_calculation",
        "missing_metric",
        "wrong_number",
        "access_request",
        "feature_request",
        "frustration",
    )
    requester_identity: str = "hashed"

    def __post_init__(self) -> None:
        if self.requester_identity not in REQUESTER_IDENTITY_MODES:
            raise ValueError(
                f"`feedback.requester_identity` must be one of {', '.join(REQUESTER_IDENTITY_MODES)} "
                f"(got {self.requester_identity!r})."
            )


@dataclass(frozen=True)
class TelemetryConfig:
    enabled: bool = True
    actor_id_mode: str = "hashed"            # only "hashed" loads from gateway.yaml; OAuth always hashes
    actor_hash_salt: str = ""
    # Off by default: a refused query often holds the literal (an email) that refused it. On, failure events carry
    # the SQL (at most 4,000 characters) and the parser message that quotes it; a BigQuery message never (it can quote
    # column names, policy tags or schemas), only its type and reason code.
    log_refused_sql: bool = False
    log_sql_fingerprint: bool = True


TRIAGE_LAYERS = ("curated", "staging", "raw", "other")


@dataclass(frozen=True)
class TriageConfig:
    max_bytes_billed_gib: float = 1.0
    dataset_layers: dict[str, str] = field(default_factory=dict)   # dataset -> one of TRIAGE_LAYERS


# Change types a spec may classify as Tier A. `materialize_recurring_query` creates a table and a contract,
# so it is always Tier B.
TIER_A_CHANGE_TYPES = ("expose_existing_column", "add_canonical_metric")
_ISSUE_REPO = re.compile(r"(?P<owner>[A-Za-z0-9_.-]{1,39})/(?P<repo>[A-Za-z0-9_.-]{1,100})")
# A GCP project ID, optionally domain-scoped (`example.com:acme-billing`).
_PROJECT_ID = re.compile(r"(?:[a-z][a-z0-9.-]{0,61}[a-z0-9]:)?[a-z][a-z0-9-]{4,28}[a-z0-9]")
COLUMN_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,299}")  # a BigQuery column name, ASCII only


@dataclass(frozen=True)
class DemandConfig:
    issue_repo: str = ""                     # OWNER/REPO for spec issues; never a tool argument
    auto_factory_ready: bool = False         # label Tier A issues factory-ready without a human
    tier_a_change_types: tuple[str, ...] = TIER_A_CHANGE_TYPES
    allow_expose_columns: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        repo = _ISSUE_REPO.fullmatch(self.issue_repo) if isinstance(self.issue_repo, str) else None
        if self.issue_repo != "" and (repo is None or {repo["owner"], repo["repo"]} & {".", ".."}):
            raise ValueError(f"`demand.issue_repo` must be empty or OWNER/REPO (got {self.issue_repo!r}).")
        if not isinstance(self.auto_factory_ready, bool):
            raise ValueError(f"`demand.auto_factory_ready` must be true or false (got {self.auto_factory_ready!r}).")
        if not isinstance(self.tier_a_change_types, tuple) or not all(
            change_type in TIER_A_CHANGE_TYPES for change_type in self.tier_a_change_types
        ):
            raise ValueError(
                f"`demand.tier_a_change_types` may list only {', '.join(TIER_A_CHANGE_TYPES)}; "
                f"materialize_recurring_query is always Tier B (got {self.tier_a_change_types!r})."
            )
        if not isinstance(self.allow_expose_columns, tuple) or not all(
            isinstance(column, str) and COLUMN_IDENTIFIER.fullmatch(column) for column in self.allow_expose_columns
        ):
            raise ValueError(
                f"`demand.allow_expose_columns` must list column names ([A-Za-z_][A-Za-z0-9_]*, at most 300 characters) "
                f"(got {self.allow_expose_columns!r})."
            )


MAX_WHATS_NEW_ENTRIES = 50
# Maximum length of `server.covers` (one plain line describing what the estate covers, prepended to entry-point tool
# descriptions, server instructions, and generated skills). Built-in tool descriptions stay under 250 characters;
# `server.covers` is bounded separately here so operator text stays short without gutting built-in workflow rules.
MAX_COVERS_CHARS = 120
# And at most this many bytes as JSON with every non-ASCII character escaped (`escaped_json_bytes`), the larger of its
# two wire forms (the 2026-07-28 era escapes; 2025-06-18 writes UTF-8, never more), so the three copies in `tools/list`
# stay bounded whatever the script: 120 ASCII letters (the character cap) or 120 quotes, 40 `界`, 20 `📊` or eight `👩‍💻`
# fit.
MAX_COVERS_JSON_BYTES = 240
# `server.name`, which the 2026-07-28 era stamps (`serverInfo`) on every result, `tools/list` included: with the
# covers bound, the largest descriptor set stays within `tools/list`'s 30,000 bytes. Counted as for `server.covers`,
# with no character cap: 240 ASCII letters fit.
MAX_SERVER_NAME_JSON_BYTES = 240
_COVERS_LINE_BREAKS = "\r\n\v\f\x85\u2028\u2029"
# Invisible, but kept inside visible text: they join emoji (ZWJ), shape Persian and Indic words (ZWNJ) and choose
# emoji or text presentation (variation selectors).
_COVERS_JOINERS = frozenset("\u200c\u200d") | frozenset(chr(code) for code in range(0xFE00, 0xFE10))
_BRAILLE_BLANK = "\u2800"  # a symbol (So) that shows nothing


def escaped_json_bytes(text: str) -> int:
    """Bytes `text` takes inside a JSON string with every non-ASCII character escaped, counted per code point: 1 for
    ASCII (2 for a quote or backslash), 6 for any other in the Basic Multilingual Plane (`界`), 12 beyond it (`📊`,
    `𠮷`, a surrogate pair); a sequence counts each of its code points (`👩‍💻` is 12 + 6 + 12 = 30)."""
    return len(json.dumps(text, ensure_ascii=True)) - 2


def _require_utf8(text: str, field: str) -> None:
    """Refuse text no UTF-8 can hold: an unpaired surrogate, which YAML's `"\\uD800"` loads, fails the 2025-06-18
    `initialize` response."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"`{field}` must be valid Unicode text (found the unpaired surrogate U+{ord(text[exc.start]):04X})."
        ) from None


def normalize_covers(value: Any, *, allow_empty: bool = True) -> str:
    """Validate and normalize `server.covers`: one line of visible text, at most `MAX_COVERS_CHARS` characters and
    `MAX_COVERS_JSON_BYTES` escaped bytes, without line breaks, control characters or invisible ones (`_COVERS_JOINERS`
    aside). Spaces, the no-break kind included, are spacing, and U+2800 counts as no visible text. When `allow_empty`
    is False (explicit YAML value), a blank string is refused."""
    if not isinstance(value, str):
        raise ValueError(f"`server.covers` must be a single line of text (got {value!r:.80}).")
    _require_utf8(value, "server.covers")
    if value == "":
        if allow_empty:
            return ""
        raise ValueError("`server.covers` must not be blank (omit it or leave it null when unused).")
    if any(ch in _COVERS_LINE_BREAKS for ch in value):
        raise ValueError("`server.covers` must be a single line with no line breaks.")
    for ch in value:
        if ch in _COVERS_JOINERS or unicodedata.category(ch) == "Zs":
            continue
        if not ch.isprintable() or INVISIBLE_CHARACTERS.match(ch):
            raise ValueError(
                "`server.covers` must not contain control or invisible formatting characters "
                f"(found U+{ord(ch):04X} {unicodedata.name(ch, 'unnamed')})."
            )
    stripped = value.strip()
    if not stripped:
        raise ValueError("`server.covers` must not be blank (omit it or leave it null when unused).")
    shown = INVISIBLE_CHARACTERS.sub("", stripped).replace(_BRAILLE_BLANK, "")
    if not any(unicodedata.category(ch)[0] in "LNPS" for ch in shown):
        raise ValueError(
            "`server.covers` must hold visible text, not only joiners, variation selectors, marks or blank braille."
        )
    if len(stripped) > MAX_COVERS_CHARS:
        raise ValueError(f"`server.covers` must be at most {MAX_COVERS_CHARS} characters (got {len(stripped)}).")
    if (escaped := escaped_json_bytes(stripped)) > MAX_COVERS_JSON_BYTES:
        raise ValueError(
            f"`server.covers` must be at most {MAX_COVERS_JSON_BYTES} bytes as escaped JSON (got {escaped}). Each code "
            "point counts 1 byte if ASCII (2 for a quote or backslash), 6 if another in the Basic Multilingual Plane "
            "(`界`) and 12 beyond it (`📊`, `𠮷`); a sequence counts all of its code points (`👩‍💻` is 30)."
        )
    return stripped


@dataclass(frozen=True)
class WhatsNewConfig:
    max_age_days: int = 14
    max_entries: int = 10

    def __post_init__(self) -> None:
        if not _is_int(self.max_age_days) or not 1 <= self.max_age_days <= 365:
            raise ValueError(f"`whats_new.max_age_days` must be a whole number in [1, 365] (got {self.max_age_days!r}).")
        if not _is_int(self.max_entries) or not 1 <= self.max_entries <= MAX_WHATS_NEW_ENTRIES:
            raise ValueError(
                f"`whats_new.max_entries` must be a whole number in [1, {MAX_WHATS_NEW_ENTRIES}] (got {self.max_entries!r})."
            )


QUESTION_REQUESTER_IDENTITIES = ("none", "hashed", "email")
# A BigQuery dataset name as `refdesk views` renders it: letters, digits and underscores, not starting with a digit.
BQ_DATASET_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,1023}")
DEFAULT_QUESTIONS_DATASET = "mcp_questions"
DEFAULT_QUESTIONS_READ_DATASET = "mcp_questions_read"


@dataclass(frozen=True)
class QuestionsConfig:
    """`questions:` in gateway.yaml, independent of `feedback`.

    - `requester_identity` decides what an answer records about who gave it, as `feedback.requester_identity` does
      for a report: `hashed` (default) the pseudonymous OAuth actor, `none` nobody (every answer `anonymous`), `email`
      also a verified OAuth email.
    - `rate_limit_per_hour`: accepted answers per key and hour on each instance, apart from feedback's limit.
    - `resolved_window_days`: how long a resolved question stays in `list_questions(status="resolved")`.
    - `read_cache_s`: how long one read of the answers summary (`v_question_answers_public`) serves every caller.
    - `dataset` and `read_dataset`: the private answers dataset the log sink writes, and the dataset holding the one
      authorized view the gateway reads, both in the billing project. Neither may be in `allowed_datasets`.
    - `mcp_app_global_entrypoint` also marks `list_questions` as a Claude global entry point to the bundled
      questions app (`refdesk.question_app`)."""

    requester_identity: Literal["none", "hashed", "email"] = "hashed"  # as `feedback.requester_identity`
    rate_limit_per_hour: int = 30
    resolved_window_days: int = 30
    read_cache_s: int = 30
    mcp_app_global_entrypoint: bool = False
    dataset: str = DEFAULT_QUESTIONS_DATASET
    read_dataset: str = DEFAULT_QUESTIONS_READ_DATASET

    def __post_init__(self) -> None:
        if self.requester_identity not in QUESTION_REQUESTER_IDENTITIES:
            raise ValueError(
                f"`questions.requester_identity` must be one of {', '.join(QUESTION_REQUESTER_IDENTITIES)} "
                f"(got {self.requester_identity!r})."
            )
        for name, low, high in (
            ("rate_limit_per_hour", 1, 10_000), ("resolved_window_days", 1, 365), ("read_cache_s", 0, 3600),
        ):
            value = getattr(self, name)
            if not _is_int(value) or not low <= value <= high:
                raise ValueError(f"`questions.{name}` must be a whole number in [{low}, {high}] (got {value!r}).")
        if not isinstance(self.mcp_app_global_entrypoint, bool):
            raise ValueError(
                f"`questions.mcp_app_global_entrypoint` must be true or false (got {self.mcp_app_global_entrypoint!r})."
            )
        for name in ("dataset", "read_dataset"):
            value = getattr(self, name)
            if not isinstance(value, str) or not BQ_DATASET_NAME.fullmatch(value):
                raise ValueError(
                    f"`questions.{name}` must be a BigQuery dataset name (letters, digits and underscores, not starting "
                    f"with a digit; got {value!r})."
                )
        if self.dataset == self.read_dataset:
            raise ValueError(
                "`questions.dataset` and `questions.read_dataset` must differ: the gateway may read only the dataset "
                "holding the public view, never the one holding raw answers."
            )


@dataclass(frozen=True)
class GatewayConfig:
    server_name: str
    billing_project: str
    data_project: str
    location: str
    default_dataset: str
    allowed_datasets: tuple[tuple[str, str], ...] = ()          # ((project, dataset), ...)
    authorized_view_upstream_datasets: tuple[tuple[str, str], ...] = ()  # upstream datasets allowed ONLY via authorized views
    instructions_extra: str = ""
    org: str = ""
    stringline_root: str = ""
    tables: tuple[TableSpec, ...] = ()
    metrics: tuple[MetricSpec, ...] = ()
    concepts: tuple[ConceptSpec, ...] = ()
    policies: tuple[PolicyRule, ...] = ()
    codeowners: dict[str, str] = field(default_factory=dict)
    limits: QueryLimits = field(default_factory=QueryLimits)
    feedback: FeedbackConfig = field(default_factory=FeedbackConfig)
    telemetry: TelemetryConfig = field(default_factory=TelemetryConfig)
    default_groups: tuple[str, ...] = ("group:default/analytics",)
    allowed_hosts: tuple[str, ...] = ()
    # Standalone mode with zero dataset rules only: allow undeclared tables inside allowed_datasets.
    default_allow_dataset: bool = False
    triage: TriageConfig = field(default_factory=TriageConfig)
    demand: DemandConfig = field(default_factory=DemandConfig)
    whats_new: WhatsNewConfig = field(default_factory=WhatsNewConfig)
    shipped: tuple[ShippedEntry, ...] = ()   # `shipped.yaml` next to gateway.yaml; empty when absent
    # New fields go after the 0.2.0 ones, so a positional 0.2.0 constructor call keeps its meaning.
    # With OAuth configured, also accept the REFDESK_KEYS static keys (off: OAuth tokens only).
    allow_static_keys_with_oauth: bool = False
    # 0.3: a metrics-only deployment registers no `run_query` tool at all, whatever a caller's selectors say.
    disable_run_query: bool = False
    # 0.3: the opt-in deny-only profile for a flat, published warehouse interface. Only contracted tables are served,
    # and of those only columns whose declared type is a flat scalar; nothing is reused between queries (no result
    # cache, no shared in-flight result, no BigQuery query cache), so a policy tag attached a moment ago applies at once.
    strict_flat_schema: bool = False
    # 0.3.3: `bigquery.project_map` (or REFDESK_PROJECT_MAP), source project -> target project. `load_gateway_config`
    # has already rewritten every project reference above with it; kept for inspect, spec-check and the digest.
    project_map: dict[str, str] = field(default_factory=dict)
    # 0.4: build this config even when an executable metric is invalid, for the offline and triage commands
    # (`load_gateway_config(..., allow_invalid_metrics=True)`), so one broken metric never stops unrelated work. It is
    # never a way to serve one: SemanticEngine (so GatewayRuntime and `refdesk serve`) and spec-check run
    # `query_guard.check_executable_metrics` whatever this says. Not part of `config_digest`.
    allow_invalid_metrics: bool = False
    # 0.4: `gaps.yaml` next to gateway.yaml, the gaps the data team already tracks; empty when absent.
    gaps: tuple[GapEntry, ...] = ()
    # 0.5: the `questions:` settings, and `questions.yaml` next to gateway.yaml (empty when absent: no question tools).
    # New fields stay last, so no positional constructor call shifts.
    questions_config: QuestionsConfig = field(default_factory=QuestionsConfig)
    questions: tuple[QuestionEntry, ...] = ()
    # Optional one-line subject summary (`server.covers`) prepended to entry-point tool descriptions, instructions,
    # and generated skills; empty when omitted so nothing changes byte for byte.
    covers: str = ""
    # Optional `source_status:` monitoring table config; None when omitted so nothing changes byte for byte.
    source_status: SourceStatusConfig | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.server_name, str):
            raise ValueError(f"`server.name` must be text (got {self.server_name!r:.80}).")
        _require_utf8(self.server_name, "server.name")
        if (named := escaped_json_bytes(self.server_name)) > MAX_SERVER_NAME_JSON_BYTES:
            raise ValueError(
                f"`server.name` must be at most {MAX_SERVER_NAME_JSON_BYTES} bytes as escaped JSON, counted as for "
                f"`server.covers` (got {named}): the 2026-07-28 protocol stamps it on every result, `tools/list` too."
            )
        object.__setattr__(self, "covers", normalize_covers(self.covers, allow_empty=True))
        normalize_project_map(self.project_map, "bigquery.project_map")  # the loader's rules, for direct callers too
        # Every job bills here, and the answers reads and `refdesk questions` quote it into a table reference: one
        # check for gateway.yaml, REFDESK_BILLING_PROJECT and a config built or replaced in code alike.
        if not isinstance(self.billing_project, str) or not _PROJECT_ID.fullmatch(self.billing_project):
            raise ValueError(
                "`bigquery.billing_project` (or REFDESK_BILLING_PROJECT) must be a GCP project ID such as "
                f"acme-analytics (got {self.billing_project!r})."
            )
        if not isinstance(self.allow_invalid_metrics, bool):
            raise ValueError(f"`allow_invalid_metrics` must be true or false (got {self.allow_invalid_metrics!r}).")
        if not isinstance(self.disable_run_query, bool):
            raise ValueError(f"`server.disable_run_query` must be true or false (got {self.disable_run_query!r}).")
        if not isinstance(self.strict_flat_schema, bool):
            raise ValueError(f"`bigquery.strict_flat_schema` must be true or false (got {self.strict_flat_schema!r}).")
        if self.strict_flat_schema and self.limits.result_cache_s != 0:
            raise ValueError(
                "`bigquery.strict_flat_schema: true` requires `bigquery.limits.result_cache_s: 0` (got "
                f"{self.limits.result_cache_s!r}): a cached result could outlive a policy tag attached after it was "
                "cached."
            )
        spellings: dict[str, str] = {}
        for key in self.physical_tables():  # one entry per exact spelling: an overlay of the same spelling is fine
            if (other := spellings.setdefault(key.lower(), key)) != key:
                # Fail closed: nothing here can tell a case-sensitive dataset (two tables) from one created with
                # `is_case_insensitive` (one table, which two contracts and two sets of rules would then govern).
                raise ValueError(
                    f"Tables `{other}` and `{key}` differ only in letter case. A dataset with case-insensitive names "
                    "reads both as one table under two declarations: declare one spelling."
                )
        if self.source_status is not None:
            if not isinstance(self.source_status, SourceStatusConfig):
                raise ValueError(f"`source_status` must be a SourceStatusConfig or None (got {self.source_status!r:.80}).")
            for fq_table, col_name in self.source_status.date_columns:
                if col_name is None:
                    continue
                spec = self.find_physical(*fq_table.split("."))
                if spec is not None and spec.columns:
                    col = spec.column_map().get(col_name.lower())
                    if col is None:
                        raise ValueError(
                            f"`source_status.date_columns[{fq_table}]` names column `{col_name}`, which is not in "
                            f"`{spec.short_name}`'s contract."
                        )
                    if canonical_type(col.data_type) not in ("DATE", "DATETIME", "TIMESTAMP"):
                        raise ValueError(
                            f"`source_status.date_columns[{fq_table}]` names `{col.name}` "
                            f"({col.data_type or 'untyped'}), which must be typed DATE, DATETIME, or TIMESTAMP."
                        )
        self._check_questions_datasets_unserved()  # with or without questions: answers may exist from before
        if any(metric.executable for metric in self.metrics) and not self.allow_invalid_metrics:
            from refdesk.query_guard import check_executable_metrics  # query_guard imports this module

            check_executable_metrics(self)  # fail closed: no config holds an executable metric run_metric cannot run

    def _check_questions_datasets_unserved(self) -> None:
        """Fail closed when a questions dataset is one `run_query` could read: the answers dataset holds every
        respondent's explanation, email and actor id, and the read dataset is for the gateway's fixed read-back only."""
        named = {self.questions_config.dataset, self.questions_config.read_dataset}
        billing = self.billing_project.lower()
        for setting, pairs in (
            ("bigquery.allowed_datasets", self.allowed_datasets),
            ("bigquery.authorized_view_upstream_datasets", self.authorized_view_upstream_datasets),
        ):
            for project, dataset in pairs:
                if project.lower() == billing and dataset in named:
                    raise ValueError(
                        f"`{setting}` names `{project}.{dataset}`, a questions dataset. Answers stay out of "
                        "run_query: remove it (the gateway reads answers only through v_question_answers_public)."
                    )

    @cached_property
    def config_digest(self) -> str:
        """SHA-256 hex over every setting that decides what a query may read and return, for cache keys: any change
        to the projects, datasets, limits, tables or policies (including the default-allow switches PolicyEngine
        reads) gives a new digest; identical configs give the same one."""
        settings = dataclasses.asdict(self)
        material = {name: settings[name] for name in _DIGEST_FIELDS}
        # `default=str`: a value json cannot encode (e.g. a YAML date that reached a spec) must not fail every query.
        encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    @cached_property
    def table_date_columns(self) -> dict[str, str | None]:
        """Cached map of `physical_key` -> date-axis column name (or None when explicitly opted out).

        Precedence per physical table/view:
        1. Explicit `source_status.date_columns` entry (including `None` opt-out for period-start/cohort views).
        2. `TableSpec.partition_field`.
        3. Unique non-empty `date_field` agreed on by all executable single-table metrics on that physical table/view
           (must be a contracted DATE/DATETIME/TIMESTAMP column when the table has a contract).
        """
        out: dict[str, str | None] = {}
        if self.source_status is not None:
            out.update(self.source_status.date_column_map)
        physical = self.physical_tables()
        for pk, spec in physical.items():
            if pk not in out and spec.partition_field:
                out[pk] = spec.partition_field
        lookup = self.table_lookup()
        metric_candidates: dict[str, dict[str, str]] = {}
        for metric in self.metrics:
            if not metric.executable or len(metric.source_tables) != 1:
                continue
            df = metric.date_field.strip() if metric.date_field else ""
            if not df:
                continue
            cleaned = (metric.source_tables[0] or "").strip().strip("`")
            parts = cleaned.split(".")
            qualified = {1: (self.data_project, self.default_dataset), 2: (self.data_project,), 3: ()}.get(len(parts))
            found = (
                physical.get(physical_key(*qualified, *parts))
                if qualified is not None and all(parts)
                else None
            ) or lookup.get(cleaned.lower())
            if found is None:
                continue
            pk = found.physical_key
            if pk in out:
                continue
            metric_candidates.setdefault(pk, {}).setdefault(df.lower(), df)
        for pk, cols in metric_candidates.items():
            if len(cols) != 1:
                continue
            chosen = next(iter(cols.values()))
            spec = physical.get(pk)
            if spec is not None and spec.columns:
                col_spec = spec.column_map().get(chosen.lower())
                if col_spec is None or canonical_type(col_spec.data_type) not in ("DATE", "DATETIME", "TIMESTAMP"):
                    continue
                out[pk] = col_spec.name
            else:
                out[pk] = chosen
        return out

    def table_lookup(self) -> dict[str, TableSpec]:
        """Map multiple convenient identifiers, lowercased, -> TableSpec, for display lookups (`find_table`). A declared
        table's physical `project.dataset.table` always names that table: no other table's display alias (a
        `dataset_id` that reads the same) can take it over."""
        out: dict[str, TableSpec] = {}
        for t in self.tables:
            out[t.short_name.lower()] = t
            out[t.dataset_id.lower()] = t
            if t.dataset == self.default_dataset and t.project == self.data_project:
                out[t.table.lower()] = t
        out.update((t.fq_name.lower(), t) for t in self.physical_tables().values())
        return out

    def physical_tables(self) -> dict[str, TableSpec]:
        """Each declared physical table by its `physical_key` (dataset and table spelled exactly), in first-declaration
        order, holding its last declaration: a `gateway.yaml` overlay of the same table overrides its Stringline
        contract. Keyed by warehouse identity only, never by a display alias such as `dataset_id`, which may read like
        another table."""
        out: dict[str, TableSpec] = {}
        for t in self.tables:
            out[t.physical_key] = t
        return out

    def find_physical(self, project: str, dataset: str, table: str) -> TableSpec | None:
        """The effective declaration of the physical table `project.dataset.table` (see `physical_tables`)."""
        key = physical_key(project, dataset, table)
        return next((t for t in reversed(self.tables) if t.physical_key == key), None)

    def find_case_variant(self, project: str, dataset: str, table: str) -> TableSpec | None:
        """A declared table whose name differs from `project.dataset.table` in letter case only. In a dataset with
        case-insensitive names both spellings read that table, so a caller who names the undeclared spelling must
        never bypass the declared table's contract and rules."""
        key = physical_key(project, dataset, table).lower()
        return next((t for t in reversed(self.tables) if t.physical_key.lower() == key), None)

    def find_table(self, name: str, *, allow_unique_name: bool = False) -> TableSpec | None:
        """The declared table `name` names, for display lookups: its physical name spelled exactly first (1- and 2-part
        names resolved as SQL resolves them), since `curated.Orders` and `curated.orders` can be two tables; then any
        alias in `table_lookup`, case aside."""
        cleaned = (name or "").strip().strip("`")
        parts = cleaned.split(".")
        qualified = {1: (self.data_project, self.default_dataset), 2: (self.data_project,), 3: ()}.get(len(parts))
        if qualified is not None and all(parts) and (exact := self.find_physical(*qualified, *parts)) is not None:
            return exact
        key = cleaned.lower()
        found = self.table_lookup().get(key)
        if found is not None or not allow_unique_name or "." in key or not key:
            return found
        # For metadata inspection (`describe_table`), resolve an unambiguous 1-part table name
        # declared outside `default_dataset` rather than fabricating a nonexistent table in it.
        tables = list(self.physical_tables().values())
        matches = [t for t in tables if t.table == cleaned] or [t for t in tables if t.table.lower() == key]
        return matches[0] if len(matches) == 1 else None


_DIGEST_FIELDS = (
    "org", "billing_project", "data_project", "default_dataset", "location", "allowed_datasets",
    "authorized_view_upstream_datasets", "limits", "tables", "policies", "stringline_root", "default_allow_dataset",
    "strict_flat_schema", "project_map", "source_status",
)


# A project ID `bigquery.project_map` may name: ASCII letters, digits, `-` and `_`, so no whitespace, dot, backtick,
# quote, colon or slash can change how a rewritten `project.dataset.table` reads.
PROJECT_MAP_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", re.ASCII)


def normalize_project_map(raw: Any, setting: str) -> dict[str, str]:
    """`raw` as a project map, source project (lowercased) -> target project, or ValueError naming `setting`.

    Fails closed on anything that is not a mapping (a YAML `project_map:` with nothing under it too), a key or value
    that is not a project ID (`PROJECT_MAP_ID`), a source given twice in any letter case, two sources with one target,
    and a chained or swapped map: a non-identity entry's target may not be another entry's source, nor its source
    another entry's target. An identity entry (`acme-prod: acme-prod`, in any letter case) is a no-op that still
    counts as its target's one source."""
    if not isinstance(raw, dict):
        raise ValueError(f"`{setting}` must be a mapping of source project -> target project (got {raw!r:.80}).")
    out: dict[str, str] = {}
    for source, target in raw.items():
        for value in (source, target):
            if not isinstance(value, str) or not PROJECT_MAP_ID.fullmatch(value):
                raise ValueError(
                    f"`{setting}`: {value!r:.80} is not a project ID (1-128 ASCII letters, digits, `-` or `_`, "
                    "starting with a letter or digit)."
                )
        if source.lower() in out:
            raise ValueError(f"`{setting}` lists source project `{source}` twice (letter case aside).")
        out[source.lower()] = target
    owners: dict[str, str] = {}
    for source, target in out.items():
        if (other := owners.setdefault(target.lower(), source)) != source:
            raise ValueError(
                f"`{setting}` maps both `{other}` and `{source}` to `{target}`: their tables could no longer be told "
                "apart. Map each source project to its own target."
            )
    for source, target in out.items():
        if source == target.lower():
            continue
        if target.lower() in out or source in owners:
            raise ValueError(
                f"`{setting}` chains or swaps `{source}` -> `{target}`: a mapped target project cannot also be a "
                "source, nor a mapped source a target. Map each declared project straight to its final project."
            )
    return out


def _parse_project_map_env(raw: str) -> dict[str, str]:
    """REFDESK_PROJECT_MAP, a JSON object, as a project map (`normalize_project_map`). Set but blank fails closed
    rather than meaning "no map", and a key given twice, exactly or in another letter case, fails before JSON's
    last-one-wins could hide it."""
    if not raw.strip():
        raise ValueError(
            "REFDESK_PROJECT_MAP is set but empty. Unset it to use `bigquery.project_map` from gateway.yaml, or set "
            "it to '{}' for an empty map."
        )

    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _ in pairs:
            if key.lower() in seen:
                raise ValueError(f"REFDESK_PROJECT_MAP lists project {key!r:.80} twice (letter case aside).")
            seen.add(key.lower())
        return dict(pairs)

    try:
        parsed = json.loads(raw, object_pairs_hook=unique_keys)
    except json.JSONDecodeError as exc:
        raise ValueError(f"REFDESK_PROJECT_MAP must be a JSON object ({exc.msg} at position {exc.pos}).") from None
    if not isinstance(parsed, dict):
        raise ValueError(f"REFDESK_PROJECT_MAP must be a JSON object of source -> target project (got {raw!r:.80}).")
    return normalize_project_map(parsed, "REFDESK_PROJECT_MAP")


def _load_project_map(bq_cfg: dict[str, Any], env: Mapping[str, str]) -> dict[str, str]:
    """REFDESK_PROJECT_MAP when `env` sets it, else `bigquery.project_map` (default `{}`). gateway.yaml's map is
    validated either way, so a broken one never hides behind the environment variable."""
    from_file = normalize_project_map(bq_cfg["project_map"], "bigquery.project_map") if "project_map" in bq_cfg else {}
    if "REFDESK_PROJECT_MAP" in env:
        return _parse_project_map_env(env["REFDESK_PROJECT_MAP"])
    return from_file


class _ProjectMapper:
    """Rewrites a loaded config's table, dataset and policy project references with a project map, failing closed
    (`billing_project`, policy-tag taxonomies, metric SQL and free text stay as written). A declaration that
    already names a mapped target project (a key of `sources_of`) fails the load: once mapped, it could collide with a
    mapped table, or be served through a mapped `allowed_datasets` entry it was never allowed by."""

    def __init__(self, project_map: dict[str, str]):
        # Identity entries (`acme-prod: ACME-PROD` too) map nothing: they rewrite no spelling and name no target.
        self.project_map = {src.lower(): dst for src, dst in project_map.items() if src.lower() != dst.lower()}
        self.sources_of = {dst.lower(): src for src, dst in self.project_map.items()}

    def project(self, project: str) -> str:
        return self.project_map.get(project.lower(), project)

    def _refuse_target(self, project: str, what: str) -> None:
        if (source := self.sources_of.get(project.lower())) is not None:
            raise ValueError(
                f"{what} names project `{project}`, which `project_map` maps `{source}` to. Declare it in `{source}` "
                "(the map rewrites it), or leave it out: an unmapped declaration in a target project could collide "
                "with, or be served as, a mapped one."
            )

    def datasets(
        self, pairs: tuple[tuple[str, str], ...], setting: str, owners: dict[tuple[str, str], tuple[str, str]]
    ) -> tuple[tuple[str, str], ...]:
        """Each `(project, dataset)` mapped. `owners` (mapped dataset -> pre-map project and setting) is shared by
        `allowed_datasets` and `authorized_view_upstream_datasets`, so two entries from different projects that map to
        one dataset fail across both lists too: an upstream-only dataset must never merge into a directly allowed one.
        The same dataset of the same pre-map project may sit in both lists."""
        out: list[tuple[str, str]] = []
        for project, dataset in pairs:
            mapped = (self.project(project), dataset)
            other, other_setting = owners.setdefault(dataset_key(*mapped), (project, setting))
            if other.lower() != project.lower():
                where = f"`{setting}`" if other_setting == setting else f"`{other_setting}` and `{setting}`"
                raise ValueError(
                    f"{where}: `{other}.{dataset}` and `{project}.{dataset}` both map to "
                    f"`{mapped[0]}.{dataset}`. List the dataset once, in its source project."
                )
            out.append(mapped)
        return tuple(dict.fromkeys(out))

    def tables(self, tables: list[TableSpec]) -> list[TableSpec]:
        """Each table in its mapped project, and a 3-part `id` alias (`acme-prod.curated.orders_v1`) with it, since a
        policy may name the table by that alias. Two declarations from different projects that map to one table fail;
        an overlay of the same table from the same project stays an overlay."""
        owners: dict[str, str] = {}
        out: list[TableSpec] = []
        for t in tables:
            self._refuse_target(t.project, f"Table `{t.fq_name}` (declared, or inherited from `data_project`)")
            # Parsed exactly like the rules (`policy_name`), so an alias and a rule spelled alike stay alike. An alias
            # naming a target could, once its rules are rewritten, be matched by a mapped table's `permit`.
            dataset_id = self.policy_name(t.dataset_id, f"Table `{t.fq_name}` id")
            project = self.project(t.project)
            mapped = t if (project, dataset_id) == (t.project, t.dataset_id) else dataclasses.replace(
                t, project=project, dataset_id=dataset_id)
            other = owners.setdefault(mapped.physical_key.lower(), t.project)
            if other.lower() != t.project.lower():
                raise ValueError(
                    f"Tables `{other}.{t.dataset}.{t.table}` and `{t.fq_name}` both map to `{mapped.fq_name}`."
                )
            out.append(mapped)
        return out

    def table_ref(self, ref: str, where: str) -> str:
        """A 3-part `project.dataset.table` reference in its mapped project; any other reference (`dataset.table`, a
        Stringline `dataset:...` ID) unchanged."""
        cleaned = ref.strip().strip("`")
        parts = cleaned.split(".")
        if ":" in cleaned or len(parts) != 3 or not all(parts):
            return ref
        self._refuse_target(parts[0], f"{where} `{cleaned}`")
        mapped = self.project(parts[0])
        return ref if mapped == parts[0] else ".".join((mapped, parts[1], parts[2]))

    def policy_name(self, name: str, where: str) -> str:
        """A name a policy matches a table by (a rule's `resource_id`, a table's `id` alias) in its mapped project.
        It is read as `PolicyEngine._table_matches` reads it: as written (no stripping of backticks or whitespace), no
        `:`, exactly three dot-separated parts, even empty ones. A rule and an alias spelled alike therefore stay alike,
        and keep the decision they had before mapping. Any other name is returned unchanged."""
        parts = name.split(".") if ":" not in name else []
        if len(parts) != 3:
            return name
        self._refuse_target(parts[0], f"{where} `{name}`")
        mapped = self.project(parts[0])
        return name if mapped == parts[0] else ".".join((mapped, parts[1], parts[2]))

    def policy(self, rule: PolicyRule) -> PolicyRule:
        """A rule naming a table as `project.dataset.table` follows that table to its mapped project, so a `forbid` or
        `permit` stays bound to it."""
        if rule.resource_id is None:
            return rule
        resource_id = self.policy_name(rule.resource_id, f"Policy `{rule.rule_id}` resource")
        return rule if resource_id == rule.resource_id else dataclasses.replace(rule, resource_id=resource_id)


def map_shipped_entries(
    entries: Iterable[Any], project_map: dict[str, str], *, source: str = "shipped.yaml",
) -> tuple[Any, ...]:
    """`shipped.yaml` (or `gaps.yaml`, `questions.yaml`) entries with each `project.dataset.table` in its mapped
    project, so they name the tables of a config loaded with `project_map`; ValueError on one that already names a
    mapped target project.
    A gap's `project.dataset.table.column` entity follows its table the same way.
    The loader, the What's New notice, `notify-shipped` and `spec-check` all read entries through it."""
    if not project_map:
        return tuple(entries)
    mapper = _ProjectMapper(project_map)

    def mapped(entry: Any) -> Any:
        changes: dict[str, Any] = {"tables": tuple(
            mapper.table_ref(ref, f"{source} entry `{entry.id}` table") for ref in entry.tables
        )}
        entity = getattr(entry, "entity", "")
        if entity.count(".") == 3:
            table, column = entity.rsplit(".", 1)
            changes["entity"] = f"{mapper.table_ref(table, f'{source} entry `{entry.id}` entity')}.{column}"
        return dataclasses.replace(entry, **changes)

    return tuple(mapped(entry) for entry in entries)


def yaml_text(value: Any) -> str:
    """A free-text YAML value as a string: YAML reads an unquoted `2026-12-17` as a date and `2026` as an int."""
    return "" if value is None else str(value)


def yaml_texts(value: Any, *, where: str) -> tuple[str, ...]:
    """A YAML list of text (`synonyms`, `tags`), each stripped, blanks dropped. Null is none, and one text on its own is
    a list of one, not of its letters. Anything else, or an item that is not text (a Boolean, number, mapping, null or
    nested list), fails the load naming `where`, rather than becoming the text `False` or `{'a': 'b'}`."""
    if value is None:
        return ()
    if isinstance(value, str):
        items: list[Any] | tuple[Any, ...] = [value]
    elif isinstance(value, (list, tuple)):
        items = value
    else:
        raise ValueError(f"{where} must be text or a list of text (got {value!r:.80}).")
    for item in items:
        if not isinstance(item, str):
            raise ValueError(f"{where} must list only text; quote a value YAML reads otherwise (got {item!r:.80}).")
    return tuple(text for item in items if (text := item.strip()))


def personal_data_label(value: Any, where: str) -> str:
    """A column's `personalData` label, stripped. Omitted, null or blank is "" (unlabelled: never served, never
    `none`); a YAML Boolean, number or list, or text that is not a label (`PERSONAL_DATA_LABEL`), fails the load
    rather than becoming the text `True` or a `none` with a zero-width space in it."""
    if value is None:
        return ""
    if not isinstance(value, str) or (value.strip() and not PERSONAL_DATA_LABEL.fullmatch(value.strip())):
        raise ValueError(f"{where} must be a label such as none, indirect or direct (got {value!r}).")
    return value.strip()


def column_enum(value: Any, where: str) -> tuple[str | int | bool, ...]:
    """A standalone column's `enum`: omitted or null is none; otherwise a non-empty list of strings, whole numbers or
    booleans (never a decimal, null, list or mapping), or the load fails."""
    if value is None:
        return ()
    if isinstance(value, list):  # an unquoted YAML date is a DATE dimension's value, as its `YYYY-MM-DD` text
        value = [item.isoformat() if type(item) is datetime.date else item for item in value]
    if not isinstance(value, list) or not value or any(type(item) not in (str, int, bool) for item in value):
        raise ValueError(f"{where} must be a non-empty list of strings, whole numbers or booleans (got {value!r:.120}).")
    return tuple(value)


_SCHEMA_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}\.v[1-9][0-9]{0,2}")


def load_schema(name: str) -> dict[str, Any]:
    """The JSON Schema `schemas/<name>.schema.json` (e.g. `shipped.v1`).

    An installed wheel carries the schemas as `refdesk/_schemas`; a source checkout (`src/refdesk`) reads the
    repository's `schemas/` directory instead.
    """
    if not isinstance(name, str) or not _SCHEMA_NAME.fullmatch(name):
        raise ValueError(f"Unknown schema name {name!r}; expected a name such as 'shipped.v1'.")
    filename = f"{name}.schema.json"
    try:
        text = importlib.resources.files("refdesk").joinpath("_schemas", filename).read_text(encoding="utf-8")
    except FileNotFoundError:
        package_dir = Path(__file__).resolve().parent
        if package_dir.parent.name != "src":
            raise FileNotFoundError(f"refdesk schema `{filename}` is missing from the installed package.") from None
        text = (package_dir.parent.parent / "schemas" / filename).read_text(encoding="utf-8")
    return json.loads(text)


# Every key gateway.yaml may hold, per mapping. Each mapping is read with these, so a misspelled setting fails the
# load rather than silently keeping its default. `stringline.dataset_map` and `triage.dataset_layers` are free-form.
_TOP_LEVEL_KEYS = frozenset({
    "server", "bigquery", "stringline", "auth", "telemetry", "feedback", "triage", "demand", "whats_new", "questions",
    "source_status", "tables", "metrics", "concepts", "policies",
})
_SERVER_KEYS = frozenset({"name", "covers", "instructions", "instructions_file", "allowed_hosts", "disable_run_query"})
_BIGQUERY_KEYS = frozenset({
    "billing_project", "data_project", "location", "default_dataset", "allowed_datasets",
    "authorized_view_upstream_datasets", "limits", "strict_flat_schema", "default_allow_dataset", "project_map",
})
_LIMITS_KEYS = frozenset({
    "max_bytes_billed_gib", "max_rows", "default_rows", "query_timeout_s", "max_sql_chars", "max_dry_run_bytes",
    "max_partition_span_days", "result_cache_s", "actor_requests_per_minute",
})
_DATASET_REF_KEYS = frozenset({"project", "dataset"})
_STRINGLINE_KEYS = frozenset({"estate_dir", "dataset_map"})
_AUTH_KEYS = frozenset({"default_groups", "default_allow_dataset", "allow_static_keys_with_oauth"})
_TELEMETRY_KEYS = frozenset({"enabled", "actor_id_mode", "actor_hash_salt", "log_refused_sql", "log_sql_fingerprint"})
_FEEDBACK_KEYS = frozenset({
    "enabled", "max_summary_chars", "rate_limit_per_hour", "sovereignty_mode", "allowed_kinds", "requester_identity",
})
_TABLE_KEYS = frozenset({
    "id", "project", "dataset", "table", "physical_type", "description", "instructions", "owner", "freshness",
    "partition_field", "require_partition_filter", "columns",
})
_COLUMN_KEYS = frozenset({
    "name", "type", "description", "personal_data", "classification", "expected_policy_tag", "semantic_type", "enum",
})
_METRIC_KEYS = frozenset({
    "id", "name", "display_name", "description", "sql", "datatype", "source_tables", "synonyms", "concept", "owner",
    "caveats", "executable", "date_field",
})
_CONCEPT_KEYS = frozenset({"id", "title", "description", "owner", "body", "agent_rules", "not_to_be_confused_with", "tags"})
_POLICY_KEYS = frozenset({
    "id", "effect", "resource_kind", "resource_id", "groups", "unless_groups", "personal_data_ne_none", "columns",
})


def _as_dataset_pairs(items: list[Any], default_project: str, setting: str) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for idx, item in enumerate(items or [], start=1):
        if isinstance(item, str):
            if "." in item:
                p, d = item.split(".", 1)
                pairs.append((p.strip(), d.strip()))
            else:
                pairs.append((default_project, item.strip()))
        elif isinstance(item, dict):
            _known_keys(item, _DATASET_REF_KEYS, f"{setting}[{idx}]")
            pairs.append((item.get("project", default_project), item["dataset"]))
    return tuple(dict.fromkeys(pairs))


def _physical_type(value: Any, where: str) -> str:
    """`table` (also when omitted or null) or `view`, in any case, as the Stringline loader reads `physicalType`;
    anything else fails the load, so a view is never silently treated as some other kind of table."""
    if value is None:
        return "table"
    if not isinstance(value, str) or value.strip().lower() not in ("table", "view"):
        raise ValueError(f"`{where}` must be table or view (got {value!r}).")
    return value.strip().lower()


def _load_standalone_tables(raw_tables: list[dict[str, Any]], default_project: str, default_dataset: str) -> list[TableSpec]:
    out: list[TableSpec] = []
    for idx, item in enumerate(raw_tables or [], start=1):
        _known_keys(item, _TABLE_KEYS, f"tables[{idx}]")
        proj = item.get("project", default_project)
        ds = item.get("dataset", default_dataset)
        tbl = item["table"]
        raw_columns = item.get("columns", [])
        for cidx, c in enumerate(raw_columns, start=1):
            _known_keys(c, _COLUMN_KEYS, f"tables[{idx}].columns[{cidx}]")
        cols = tuple(
            ColumnSpec(
                name=c["name"],
                # A missing type stays empty: unknown, so the strict flat profile never serves the column.
                data_type=c.get("type") or "",
                description=yaml_text(c.get("description")),
                # Never defaulted: omitted, null or blank stays "" (unlabelled), which no caller is ever served.
                personal_data=personal_data_label(c.get("personal_data"), f"`tables[{idx}].columns[{cidx}].personal_data`"),
                classification=c.get("classification", ""),
                # Uncoerced, so ColumnSpec rejects a number or a list; an empty YAML value means "none".
                expected_policy_tag="" if c.get("expected_policy_tag") is None else c["expected_policy_tag"],
                semantic_type=c.get("semantic_type"),  # null or omitted is `column`; ColumnSpec refuses other values
                enum_values=column_enum(c.get("enum"), f"`tables[{idx}].columns[{cidx}].enum`"),
            )
            for cidx, c in enumerate(raw_columns, start=1)
        )
        out.append(
            TableSpec(
                dataset_id=item.get("id", f"{ds}.{tbl}"),
                project=proj,
                dataset=ds,
                table=tbl,
                physical_type=_physical_type(item.get("physical_type"), f"tables[{idx}].physical_type"),
                description=yaml_text(item.get("description")),
                instructions=yaml_text(item.get("instructions")),
                owner=yaml_text(item.get("owner")),
                freshness=yaml_text(item.get("freshness")),
                partition_field=item.get("partition_field"),
                require_partition_filter=_require_bool(
                    item, "require_partition_filter", False, f"tables[{idx}].require_partition_filter"),
                columns=cols,
            )
        )
    return out


def _load_standalone_metrics(raw_metrics: list[dict[str, Any]]) -> list[MetricSpec]:
    out: list[MetricSpec] = []
    for idx, m in enumerate(raw_metrics or [], start=1):
        _known_keys(m, _METRIC_KEYS, f"metrics[{idx}]")
        date_field = m.get("date_field", "")
        if not isinstance(date_field, str):
            raise ValueError(f"`metrics[{idx}].date_field` must be a column name (got {date_field!r}).")
        out.append(
            MetricSpec(
                metric_id=m.get("id", f"metric:{m['name']}"),
                name=m["name"],
                display_name=m.get("display_name", m["name"]),
                description=yaml_text(m.get("description")),
                sql_expression=m["sql"],
                datatype=m.get("datatype", "Decimal"),
                source_tables=tuple(yaml_text(v) for v in (m.get("source_tables") or []) if yaml_text(v)),
                synonyms=yaml_texts(m.get("synonyms"), where=f"`metrics[{idx}].synonyms`"),
                concept_id=m.get("concept", ""),
                owner=yaml_text(m.get("owner")),
                caveats=yaml_text(m.get("caveats")),
                executable=_require_bool(m, "executable", False, f"metrics[{idx}].executable"),
                date_field=date_field,
            )
        )
    return out


def _load_standalone_concepts(raw_concepts: list[dict[str, Any]]) -> list[ConceptSpec]:
    out: list[ConceptSpec] = []
    for idx, c in enumerate(raw_concepts or [], start=1):
        _known_keys(c, _CONCEPT_KEYS, f"concepts[{idx}]")
        out.append(
            ConceptSpec(
                concept_id=c.get("id", f"concept:{c['title'].lower().replace(' ', '_')}"),
                title=c["title"],
                description=yaml_text(c.get("description")),
                owner=yaml_text(c.get("owner")),
                body_markdown=yaml_text(c.get("body")),
                agent_rules=tuple(yaml_text(v) for v in (c.get("agent_rules") or []) if yaml_text(v)),
                not_to_be_confused_with=tuple(yaml_text(v) for v in (c.get("not_to_be_confused_with") or []) if yaml_text(v)),
                tags=yaml_texts(c.get("tags"), where=f"`concepts[{idx}].tags`"),
            )
        )
    return out


def _str_tuple(value: Any, key: str, rule_id: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ValueError(f"Policy `{rule_id}`: `{key}` must be a list of non-empty strings (got {value!r}).")
    return tuple(v.strip() for v in value)


def _load_standalone_policies(raw_policies: list[dict[str, Any]]) -> list[PolicyRule]:
    """Validate YAML policies strictly: a rule refdesk would silently not enforce raises ValueError."""
    out: list[PolicyRule] = []
    for idx, p in enumerate(raw_policies or [], start=1):
        _known_keys(p, _POLICY_KEYS, f"policies[{idx}]")
        rule_id = str(p.get("id") or f"yaml.rule_{idx}")
        effect = p.get("effect")
        if effect not in ("permit", "forbid"):
            raise ValueError(f"Policy `{rule_id}`: `effect` must be explicitly 'permit' or 'forbid' (got {effect!r}).")
        resource_kind = p.get("resource_kind", "dataset")
        if resource_kind not in ("dataset", "column"):
            raise ValueError(f"Policy `{rule_id}`: `resource_kind` must be 'dataset' or 'column' (got {resource_kind!r}).")
        resource_id = p.get("resource_id")
        if resource_id is not None and not (isinstance(resource_id, str) and resource_id.strip()):
            raise ValueError(f"Policy `{rule_id}`: `resource_id` must be a non-empty string (got {resource_id!r}).")
        personal_data_ne_none = p.get("personal_data_ne_none", False)
        if not isinstance(personal_data_ne_none, bool):
            raise ValueError(f"Policy `{rule_id}`: `personal_data_ne_none` must be true or false (got {personal_data_ne_none!r}).")
        column_names = _str_tuple(p.get("columns"), "columns", rule_id)
        if resource_kind == "column" and effect == "permit":
            raise ValueError(f"Policy `{rule_id}`: column-level `permit` is not supported; permit the dataset instead.")
        if resource_kind == "column" and not (personal_data_ne_none or column_names):
            raise ValueError(f"Policy `{rule_id}`: a column `forbid` needs `personal_data_ne_none: true` or `columns`.")
        out.append(
            PolicyRule(
                rule_id=rule_id,
                effect=effect,
                resource_kind=resource_kind,
                resource_id=resource_id.strip() if resource_id else None,
                principal_groups=_str_tuple(p.get("groups"), "groups", rule_id),
                unless_groups=_str_tuple(p.get("unless_groups"), "unless_groups", rule_id),
                personal_data_ne_none=personal_data_ne_none,
                column_names=column_names,
            )
        )
    return out


def _load_default_allow_dataset(auth_cfg: dict[str, Any], bq_cfg: dict[str, Any]) -> bool:
    values = {src: cfg["default_allow_dataset"] for src, cfg in (("auth", auth_cfg), ("bigquery", bq_cfg)) if "default_allow_dataset" in cfg}
    for src, value in values.items():
        if not isinstance(value, bool):
            raise ValueError(f"`{src}.default_allow_dataset` must be true or false (got {value!r}).")
    if len(set(values.values())) > 1:
        raise ValueError("`auth.default_allow_dataset` and `bigquery.default_allow_dataset` disagree; set only one.")
    return any(values.values())


def _load_triage(raw_triage: Any) -> TriageConfig:
    if raw_triage is None:
        return TriageConfig()
    _known_keys(raw_triage, {"max_bytes_billed_gib", "dataset_layers"}, "triage")
    cap = raw_triage.get("max_bytes_billed_gib", TriageConfig.max_bytes_billed_gib)
    min_gib = BQ_MIN_BYTES_BILLED / 2**30
    if isinstance(cap, bool) or not isinstance(cap, (int, float)) or not math.isfinite(cap) or not min_gib <= cap <= 1024:
        raise ValueError(
            f"`triage.max_bytes_billed_gib` must be a number in [{min_gib:g}, 1024]; "
            f"BigQuery bills at least 10 MiB per query (got {cap!r})."
        )
    layers_raw = raw_triage.get("dataset_layers")
    if layers_raw is None:  # absent, or an empty YAML value
        layers_raw = {}
    if not isinstance(layers_raw, dict):
        raise ValueError(f"`triage.dataset_layers` must be a mapping of dataset -> layer (got {layers_raw!r}).")
    layers: dict[str, str] = {}
    for dataset, layer in layers_raw.items():
        if not isinstance(dataset, str) or not dataset.strip() or layer not in TRIAGE_LAYERS:
            raise ValueError(f"`triage.dataset_layers`: `{dataset}: {layer}` must map a dataset to one of {TRIAGE_LAYERS}.")
        layers[dataset.strip()] = layer
    return TriageConfig(max_bytes_billed_gib=float(cap), dataset_layers=layers)


def _known_keys(value: Any, allowed: Iterable[str], path: str) -> dict[str, Any]:
    """`value`, which must be a mapping holding only `allowed` keys. A misspelled setting (`max_bytes_billed_gb`)
    fails the load, naming where it is, instead of silently leaving its default in force."""
    if not isinstance(value, dict):
        raise ValueError(f"`{path}` must be a mapping (got {value!r}).")
    allowed = sorted(allowed)
    unknown = sorted(str(key) for key in value if key not in allowed)
    if unknown:
        hints = [f"`{key}` -> `{close[0]}`" for key in unknown if (close := difflib.get_close_matches(key, allowed, 1))]
        raise ValueError(
            f"Unknown `{path}` keys: {unknown}."
            + (f" Did you mean {', '.join(hints)}?" if hints else "")
            + f" Known keys: {', '.join(allowed)}."
        )
    return value


def _mapping(raw: dict[str, Any], name: str, allowed: Iterable[str], path: str = "") -> dict[str, Any]:
    """An optional mapping of `allowed` keys: omitted is `{}`; a present null (`limits:` with nothing under it)
    or any other non-mapping fails the load, so a blanked section never switches its defaults back on."""
    if name not in raw:
        return {}
    return _known_keys(raw[name], allowed, path or name)


def _require_bool(section: dict[str, Any], key: str, default: bool, path: str) -> bool:
    """`section[key]` when it is a YAML Boolean; `default` only when the key is absent. A quoted "false", 0, 1,
    an explicit null or a list fails the load rather than being read as truthy or falsy."""
    if key not in section:
        return default
    value = section[key]
    if not isinstance(value, bool):
        raise ValueError(f"`{path}` must be true or false (got {value!r}).")
    return value


def _section(raw: dict[str, Any], name: str, allowed: Iterable[str], path: str = "") -> dict[str, Any]:
    """An optional mapping whose unknown keys fail the load; absent or empty is `{}`. Only for sections whose
    defaults grant nothing (`demand`, `whats_new`); limits and access settings use `_mapping`."""
    value = raw.get(name)
    return {} if value is None else _known_keys(value, allowed, path or name)


def _str_list(value: Any, setting: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"`{setting}` must be a list of strings (got {value!r}).")
    return tuple(dict.fromkeys(value))


def _load_demand(raw: dict[str, Any]) -> DemandConfig:
    section = _section(raw, "demand", {f.name for f in dataclasses.fields(DemandConfig)})
    kwargs: dict[str, Any] = {k: v for k, v in section.items() if k in ("issue_repo", "auto_factory_ready")}
    if kwargs.get("issue_repo") is None:
        kwargs.pop("issue_repo", None)  # `issue_repo:` with no value means "not set"
    for key in ("tier_a_change_types", "allow_expose_columns"):
        if key in section:
            kwargs[key] = _str_list(section[key] if section[key] is not None else [], f"demand.{key}")
    return DemandConfig(**kwargs)


def _load_whats_new(raw: dict[str, Any]) -> WhatsNewConfig:
    return WhatsNewConfig(**_section(raw, "whats_new", {f.name for f in dataclasses.fields(WhatsNewConfig)}))


def _load_questions_config(raw: dict[str, Any]) -> QuestionsConfig:
    # Values pass uncoerced, so QuestionsConfig refuses `"30"`, 2.5 or `yes` from YAML.
    return QuestionsConfig(**_mapping(raw, "questions", {f.name for f in dataclasses.fields(QuestionsConfig)}))


_SOURCE_STATUS_KEYS = frozenset({
    "table", "columns", "exact_date_tables", "date_columns", "cache_ttl_s", "max_age_s", "max_bytes_billed_mib",
})
_SOURCE_STATUS_COLUMN_KEYS = frozenset(f.name for f in dataclasses.fields(SourceStatusColumns))


def _load_source_status(
    raw: dict[str, Any], *, data_project: str, default_dataset: str, project_map: Mapping[str, str],
) -> SourceStatusConfig | None:
    if "source_status" not in raw or raw["source_status"] is None:
        return None
    sec = _mapping(raw, "source_status", _SOURCE_STATUS_KEYS)
    if "table" not in sec or sec["table"] is None:
        raise ValueError("`source_status.table` is required when `source_status` is configured.")
    table_key = parse_table_ref(
        sec["table"],
        data_project=data_project,
        default_dataset=default_dataset,
        project_map=project_map,
        setting="source_status.table",
    )
    cols_raw = sec.get("columns")
    if cols_raw is None:
        columns = SourceStatusColumns()
    else:
        cols_map = _mapping(sec, "columns", _SOURCE_STATUS_COLUMN_KEYS)
        columns = SourceStatusColumns(**cols_map)
    raw_exact = sec.get("exact_date_tables", [])
    if raw_exact is None:
        raw_exact = []
    if not isinstance(raw_exact, list):
        raise ValueError("`source_status.exact_date_tables` must be a list of table references.")
    exact_tables: list[str] = []
    seen_exact: set[str] = set()
    for idx, item in enumerate(raw_exact, start=1):
        ekey = parse_table_ref(
            item,
            data_project=data_project,
            default_dataset=default_dataset,
            project_map=project_map,
            setting=f"source_status.exact_date_tables[{idx}]",
        )
        fq = ".".join(ekey)
        pk = physical_key(*ekey)
        if pk not in seen_exact:
            seen_exact.add(pk)
            exact_tables.append(fq)
    raw_date_cols = sec.get("date_columns", {})
    if raw_date_cols is None:
        raw_date_cols = {}
    if not isinstance(raw_date_cols, dict):
        raise ValueError("`source_status.date_columns` must be a mapping of table reference to date column name or null.")
    date_columns: list[tuple[str, str | None]] = []
    seen_date_cols: set[str] = set()
    for raw_tbl, raw_col in raw_date_cols.items():
        if not isinstance(raw_tbl, str) or (raw_col is not None and not isinstance(raw_col, str)):
            raise ValueError(
                "`source_status.date_columns` entries must map a string table reference to a string column name or null."
            )
        dkey = parse_table_ref(
            raw_tbl,
            data_project=data_project,
            default_dataset=default_dataset,
            project_map=project_map,
            setting=f"source_status.date_columns[{raw_tbl}]",
        )
        fq = ".".join(dkey)
        pk = physical_key(*dkey)
        if pk in seen_date_cols:
            raise ValueError(f"`source_status.date_columns` specifies `{fq}` more than once.")
        seen_date_cols.add(pk)
        date_columns.append((fq, None if raw_col is None else raw_col.strip()))
    kwargs: dict[str, Any] = {
        "table": ".".join(table_key),
        "columns": columns,
        "exact_date_tables": tuple(exact_tables),
        "date_columns": tuple(date_columns),
    }
    for key in ("cache_ttl_s", "max_age_s", "max_bytes_billed_mib"):
        if key in sec:
            kwargs[key] = sec[key]
    return SourceStatusConfig(**kwargs)


class _GatewayYamlLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key given twice on the way to `bigquery.project_map` or `source_status.date_columns`,
    which PyYAML would resolve last-wins: a repeated entry (directly or through a `<<` merge) must never silently
    pick one target. Elsewhere in gateway.yaml a repeated key still keeps the last, as before."""

    _CHECKED_PATHS = (
        ("bigquery", "project_map", None),
        ("source_status", "date_columns", None),
    )

    def construct_document(self, node):
        flattened: set[int] = set()
        for steps in self._CHECKED_PATHS:
            current, path = node, []
            for name in steps:
                if not isinstance(current, yaml.MappingNode):
                    break
                if id(current) not in flattened:
                    self.flatten_mapping(current)  # resolves `<<` merges in place, as construction would
                    flattened.add(id(current))
                seen: dict[str, yaml.Node] = {}
                for key_node, value_node in current.value:
                    if not isinstance(key_node, yaml.ScalarNode) or name not in (None, key_node.value):
                        continue
                    if key_node.value in seen:
                        raise ValueError(
                            f"gateway.yaml line {key_node.start_mark.line + 1}: {'.'.join(path) or 'the top level'} gives "
                            f"key {key_node.value!r:.80} twice, and YAML would silently keep the last. List it once."
                        )
                    seen[key_node.value] = value_node
                if name is None or name not in seen:
                    break
                current = seen[name]
                path.append(name)
        return super().construct_document(node)


@dataclass(frozen=True)
class ConfigLoadFacts:
    """What one `load_gateway_config_with_meta` pass found in the files it read, for `refdesk inspect`."""

    whats_new_configured: bool   # gateway.yaml sets `whats_new` itself (values, `{}` or null)
    shipped_missing: bool        # no `shipped.yaml` beside the resolved gateway.yaml


def load_gateway_config(
    config_path: str | Path, *, allow_invalid_metrics: bool = False, env: Mapping[str, str] | None = None,
) -> GatewayConfig:
    """Load gateway.yaml, optionally merging a Stringline estate and the `shipped.yaml` and `gaps.yaml` next to it.

    Fails closed on an executable metric `run_metric` cannot run, unless `allow_invalid_metrics` (for offline and triage
    commands, which list the invalid ones with `query_guard.validate_executable_metrics`; see
    `GatewayConfig.allow_invalid_metrics`). The REFDESK_* overrides (billing project, data project, location, default
    dataset, actor hash salt, allowed hosts, project map) are read from `env`, `os.environ` when None; `env={}` loads
    the files alone without touching the process environment."""
    return load_gateway_config_with_meta(config_path, allow_invalid_metrics=allow_invalid_metrics, env=env)[0]


def load_gateway_config_with_meta(
    config_path: str | Path, *, allow_invalid_metrics: bool = False, env: Mapping[str, str] | None = None,
) -> tuple[GatewayConfig, ConfigLoadFacts]:
    """`load_gateway_config`, plus facts about the same read of the files, so a caller never reads them twice."""
    from refdesk.gaps import load_gaps
    from refdesk.questions import check_authored_budget, load_questions
    from refdesk.shipped import load_shipped_with_status
    from refdesk.stringline_loader import PolicyParseError, load_stringline_estate

    path = Path(config_path).resolve()
    raw = yaml.load(path.read_text(encoding="utf-8"), Loader=_GatewayYamlLoader)  # a SafeLoader subclass
    raw = _known_keys({} if raw is None else raw, _TOP_LEVEL_KEYS, "gateway.yaml")
    base_dir = path.parent

    env = os.environ if env is None else env
    bq_cfg = _mapping(raw, "bigquery", _BIGQUERY_KEYS)
    project_map = _load_project_map(bq_cfg, env)
    mapper = _ProjectMapper(project_map)
    billing_project = env.get("REFDESK_BILLING_PROJECT") or bq_cfg["billing_project"]
    env_data_project = env.get("REFDESK_DATA_PROJECT")
    raw_data_project = env_data_project or bq_cfg.get("data_project", billing_project)
    data_project = mapper.project(raw_data_project) if project_map else raw_data_project
    location = env.get("REFDESK_LOCATION") or bq_cfg.get("location", "US")
    default_dataset = env.get("REFDESK_DEFAULT_DATASET") or bq_cfg["default_dataset"]
    # The project unqualified declarations (and Stringline contracts naming none) sit in before mapping. When
    # REFDESK_DATA_PROJECT names a map target that gateway.yaml's own data_project maps to, as a Terraform deployment
    # of a shared estate sets it, they stay in the file's project, which the map rewrites to that same target.
    source_project = raw_data_project
    file_data_project = bq_cfg.get("data_project", bq_cfg.get("billing_project"))
    if (
        env_data_project
        and isinstance(file_data_project, str)
        and env_data_project.lower() in mapper.sources_of
        and project_map.get(file_data_project.lower(), "").lower() == env_data_project.lower()
    ):
        source_project = file_data_project

    # Declared tables never widen this boundary: contracts outside it (e.g. raw/staging) stay unqueryable.
    allowed_datasets = _as_dataset_pairs(
        bq_cfg.get("allowed_datasets", [f"{source_project}.{default_dataset}"]),
        default_project=source_project,
        setting="bigquery.allowed_datasets",
    )
    upstream_datasets = _as_dataset_pairs(
        bq_cfg.get("authorized_view_upstream_datasets", []),
        default_project=source_project,
        setting="bigquery.authorized_view_upstream_datasets",
    )
    if project_map:
        dataset_owners: dict[tuple[str, str], tuple[str, str]] = {}
        allowed_datasets = mapper.datasets(allowed_datasets, "bigquery.allowed_datasets", dataset_owners)
        upstream_datasets = mapper.datasets(
            upstream_datasets, "bigquery.authorized_view_upstream_datasets", dataset_owners)

    lim_raw = _mapping(bq_cfg, "limits", _LIMITS_KEYS, "bigquery.limits")
    cap_gib = lim_raw.get("max_bytes_billed_gib", 10)
    if isinstance(cap_gib, bool) or not isinstance(cap_gib, (int, float)) or not math.isfinite(cap_gib):
        raise ValueError(f"`bigquery.limits.max_bytes_billed_gib` must be a number (got {cap_gib!r}).")
    max_rows_raw = lim_raw.get("max_rows", 1000)
    if not _is_int(max_rows_raw) or max_rows_raw <= 0:
        raise ValueError(f"`bigquery.limits.max_rows` must be a positive whole number (got {max_rows_raw!r}).")
    limits = QueryLimits(
        max_bytes_billed=int(cap_gib * 2**30),
        max_rows=max_rows_raw,
        # Passed uncoerced so QueryLimits rejects `true`, "200" or 200.5; an omitted value never exceeds max_rows.
        default_rows=lim_raw.get("default_rows", min(QueryLimits.default_rows, max_rows_raw)),
        query_timeout_s=float(lim_raw.get("query_timeout_s", 60.0)),
        max_sql_chars=int(lim_raw.get("max_sql_chars", 100_000)),
        max_dry_run_bytes=lim_raw.get("max_dry_run_bytes"),
        max_partition_span_days=lim_raw.get("max_partition_span_days"),
        # Uncoerced, so QueryLimits rejects `true`, 2.5 or "300" from YAML too.
        result_cache_s=lim_raw.get("result_cache_s", QueryLimits.result_cache_s),
        actor_requests_per_minute=lim_raw.get("actor_requests_per_minute"),
    )

    fb_raw = _mapping(raw, "feedback", _FEEDBACK_KEYS)
    feedback = FeedbackConfig(
        enabled=_require_bool(fb_raw, "enabled", True, "feedback.enabled"),
        max_summary_chars=int(fb_raw.get("max_summary_chars", 500)),
        rate_limit_per_hour=int(fb_raw.get("rate_limit_per_hour", 10)),
        sovereignty_mode=str(fb_raw.get("sovereignty_mode", "pointer_alert")),
        allowed_kinds=tuple(fb_raw.get("allowed_kinds", FeedbackConfig.allowed_kinds)),
        requester_identity=fb_raw.get("requester_identity", FeedbackConfig.requester_identity),
    )

    tel_raw = _mapping(raw, "telemetry", _TELEMETRY_KEYS)
    actor_id_mode = tel_raw.get("actor_id_mode", "hashed")
    if actor_id_mode != "hashed":
        # `none` and `raw` were never applied: OAuth callers are always hashed and static keys carry no actor.
        raise ValueError(f"`telemetry.actor_id_mode` supports only 'hashed' (got {actor_id_mode!r}).")
    telemetry = TelemetryConfig(
        enabled=_require_bool(tel_raw, "enabled", True, "telemetry.enabled"),
        actor_id_mode=actor_id_mode,
        actor_hash_salt=env.get("REFDESK_ACTOR_HASH_SALT") or str(tel_raw.get("actor_hash_salt") or ""),
        log_refused_sql=_require_bool(
            tel_raw, "log_refused_sql", TelemetryConfig.log_refused_sql, "telemetry.log_refused_sql"),
        log_sql_fingerprint=_require_bool(tel_raw, "log_sql_fingerprint", True, "telemetry.log_sql_fingerprint"),
    )

    tables: list[TableSpec] = []
    metrics: list[MetricSpec] = []
    concepts: list[ConceptSpec] = []
    policies: list[PolicyRule] = []
    codeowners: dict[str, str] = {}
    org = ""
    stringline_root = ""

    sl_cfg = raw.get("stringline")
    if sl_cfg is not None:
        if not isinstance(sl_cfg, dict) or not sl_cfg.get("estate_dir"):
            raise ValueError("`stringline` is configured but `stringline.estate_dir` is missing.")
        _known_keys(sl_cfg, _STRINGLINE_KEYS, "stringline")
        sl_dir = (base_dir / sl_cfg["estate_dir"]).resolve()
        stringline_root = str(sl_dir)
        estate = load_stringline_estate(
            sl_dir,
            default_project=source_project,
            default_dataset=default_dataset,
            dataset_map=sl_cfg.get("dataset_map", {}),
        )
        org = estate.org
        tables.extend(estate.tables)
        metrics.extend(estate.metrics)
        concepts.extend(estate.concepts)
        policies.extend(estate.policies)
        codeowners.update(estate.codeowners)

    # Merge any standalone declarations (allows standalone mode OR hybrid overlays)
    tables.extend(_load_standalone_tables(raw.get("tables", []), source_project, default_dataset))
    metrics.extend(_load_standalone_metrics(raw.get("metrics", [])))
    concepts.extend(_load_standalone_concepts(raw.get("concepts", [])))
    policies.extend(_load_standalone_policies(raw.get("policies", [])))

    # Fail closed: an estate that grants nothing is a broken or partial policy set, not a valid config.
    if stringline_root and not any(r.effect == "permit" and r.resource_kind == "dataset" for r in policies):
        raise PolicyParseError(
            f"Stringline estate `{stringline_root}` defines no dataset `permit` policy (policies/*.cedar); "
            "refusing to load a policy set that grants no access."
        )

    srv_cfg = _mapping(raw, "server", _SERVER_KEYS)
    raw_covers = srv_cfg.get("covers")
    covers = "" if raw_covers is None else normalize_covers(raw_covers, allow_empty=False)
    instructions_extra = yaml_text(srv_cfg.get("instructions"))
    if srv_cfg.get("instructions_file"):
        instructions_extra = (base_dir / srv_cfg["instructions_file"]).read_text(encoding="utf-8")

    env_hosts = [h.strip() for h in env.get("REFDESK_ALLOWED_HOSTS", "").split(",") if h.strip()]
    allowed_hosts = tuple(env_hosts or srv_cfg.get("allowed_hosts", []))

    auth_cfg = _mapping(raw, "auth", _AUTH_KEYS)
    default_groups = tuple(auth_cfg.get("default_groups", ["group:default/analytics"]))
    default_allow_dataset = _load_default_allow_dataset(auth_cfg, bq_cfg)
    allow_static_keys_with_oauth = _require_bool(
        auth_cfg, "allow_static_keys_with_oauth", False, "auth.allow_static_keys_with_oauth"
    )
    triage = _load_triage(raw.get("triage"))
    demand = _load_demand(raw)
    whats_new = _load_whats_new(raw)
    # Absent (or a dangling link) is valid and leaves What's New empty; a ledger that exists but cannot be validated
    # (a missing `shipped.v1` schema included) fails the load.
    shipped, shipped_missing = load_shipped_with_status(base_dir / "shipped.yaml")
    gaps = load_gaps(base_dir / "gaps.yaml", missing_ok=True)
    questions_config = _load_questions_config(raw)
    questions = load_questions(base_dir / "questions.yaml", missing_ok=True, issue_repo=demand.issue_repo)
    source_status = _load_source_status(
        raw, data_project=data_project, default_dataset=default_dataset, project_map=project_map,
    )

    if project_map:
        # Before any access check: every table, metric source, policy and shipped entry names its mapped project.
        tables = mapper.tables(tables)
        metrics = [
            dataclasses.replace(m, source_tables=tuple(
                mapper.table_ref(ref, f"Metric `{m.name}` source table") for ref in m.source_tables
            ))
            for m in metrics
        ]
        policies = [mapper.policy(rule) for rule in policies]
        shipped = map_shipped_entries(shipped, project_map)
        gaps = map_shipped_entries(gaps, project_map, source="gaps.yaml")
        questions = map_shipped_entries(questions, project_map, source="questions.yaml")
        check_authored_budget(questions, source="questions.yaml", issue_repo=demand.issue_repo)  # names grew

    facts = ConfigLoadFacts(whats_new_configured="whats_new" in raw, shipped_missing=shipped_missing)
    return GatewayConfig(
        server_name=srv_cfg.get("name", f"BigQuery {data_project} - governed"),
        billing_project=billing_project,
        data_project=data_project,
        location=location,
        default_dataset=default_dataset,
        allowed_datasets=allowed_datasets,
        authorized_view_upstream_datasets=upstream_datasets,
        instructions_extra=instructions_extra,
        org=org,
        stringline_root=stringline_root,
        tables=tuple(tables),
        metrics=tuple(metrics),
        concepts=tuple(concepts),
        policies=tuple(policies),
        codeowners=codeowners,
        limits=limits,
        feedback=feedback,
        telemetry=telemetry,
        default_groups=default_groups,
        allowed_hosts=allowed_hosts,
        allow_static_keys_with_oauth=allow_static_keys_with_oauth,
        disable_run_query=_require_bool(srv_cfg, "disable_run_query", False, "server.disable_run_query"),
        strict_flat_schema=_require_bool(bq_cfg, "strict_flat_schema", False, "bigquery.strict_flat_schema"),
        default_allow_dataset=default_allow_dataset,
        triage=triage,
        demand=demand,
        whats_new=whats_new,
        shipped=shipped,
        project_map=project_map,
        allow_invalid_metrics=allow_invalid_metrics,
        gaps=gaps,
        questions_config=questions_config,
        questions=questions,
        covers=covers,
        source_status=source_status,
    ), facts
