"""Demand specs: cluster keys, the fail-closed Tier A/B classifier, the GitHub Issue format and `spec-check`.

A spec (`schemas/spec.v1.schema.json`) holds identifiers, enums and numbers only: no user or model text, no SQL,
no email and no command line. Everything a guard needs is re-derived here, in trusted code, from the estate and
from immutable git trees, so a spec edited after it was written can lower its own tier but never raise it.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import os
import posixpath
import re
import subprocess
import tarfile
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema
import yaml

from refdesk.config import (
    COLUMN_IDENTIFIER,
    PERSONAL_DATA_LABEL,
    ColumnSpec,
    GatewayConfig,
    MetricSpec,
    TableSpec,
    canonical_type,
    load_gateway_config,
    load_schema,
    map_shipped_entries,
)
from refdesk.feedback import WHITE_SPACE as _WHITE_SPACE
from refdesk.feedback import unquote_table_ref
from refdesk.policy import PolicyEngine
from refdesk.query_guard import check_executable_metrics

SPEC_VERSION = 1
CLUSTER_KEY = re.compile(r"dc_[0-9a-f]{16}")
FEEDBACK_ID = re.compile(r"fb_[0-9a-f]{16}")
SQL_FINGERPRINT = re.compile(r"[0-9a-f]{16}")
METRIC_SLUG = re.compile(r"[a-z][a-z0-9_]{0,62}")
TABLE_NAME = re.compile(r"[A-Za-z0-9_]+\.[A-Za-z0-9_]+")
JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,1024}")
OWNER = re.compile(r"@?[A-Za-z0-9_.:/-]{1,100}")
DEMAND_TYPES = ("column", "metric", "entity", "query", "feedback")
TIER_A = "tier_a_safe"
TIER_B = "tier_b_human"
MAX_SPEC_BYTES = 64 * 1024
MAX_ISSUE_BODY_CHARS = 65_536
MAX_RELATED_TABLES = 10

# Natural keys: the Python twin of `v_demand_clusters` (terraform/views.tf). The view row is canonical.
_COL_REF = re.compile(r"(?:[a-z0-9-]+\.)?([a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+)")
_REL_TABLE = re.compile(r"(?:[a-z0-9-]+\.)?([a-z0-9_]+\.[a-z0-9_]+)")
_BARE_COLUMN = re.compile(r"[a-z_][a-z0-9_]*")

# Tier reasons. Each failed gate adds one; Tier A means the list is empty.
R_DEMAND_TYPE = "demand_type_not_eligible"
R_CHANGE_DISABLED = "change_type_disabled"
R_MATERIALIZE = "materialize_tier_b_only"
R_NOT_PROBED = "not_probed"
R_TRUNCATED = "probe_truncated"
R_TARGET_UNDECLARED = "target_not_declared"
R_AMBIGUOUS = "ambiguous_target"
R_NO_CONTRACT_FILE = "no_contract_file"
R_UNSAFE_PATH = "unsafe_file_path"
R_NOT_CONTRACTED = "target_not_contracted"
R_NO_GROUPS = "no_permitted_groups"
R_NOT_ON_TARGET = "column_not_on_target"
R_ALREADY_CONTRACTED = "column_already_contracted"
R_UNSAFE_IDENTIFIER = "unsafe_identifier"
R_NESTED = "nested_type"
R_PII_NAME = "pii_name_pattern"
R_NOT_ALLOWLISTED = "column_not_allowlisted"
R_CLASSIFIED = "classified_personal"
R_POLICY_NAMED = "policy_named_column"
R_METRIC_EXISTS = "metric_exists"
R_NO_RELATED = "no_related_tables"
R_RELATED_UNRESOLVED = "related_table_unresolved"
R_RELATED_NOT_CONTRACTED = "related_table_not_contracted"
R_NOT_VISIBLE = "table_not_visible_to_default_groups"
R_NO_SEMANTIC = "no_semantic_target"
R_AMBIGUOUS_SEMANTIC = "ambiguous_semantic_target"
R_TAGS_UNKNOWN = "policy_tags_unknown"
R_TAGGED = "policy_tagged"

# Checks the guard runs itself; the spec only names them, so it carries no command line.
VERIFICATION_TEXT = {
    "spec_check_pre": "`refdesk spec-check --stage pre --live-bq` re-derives the tier from the estate and a fresh "
                      "warehouse probe.",
    "spec_check_post": "`refdesk spec-check --stage post --base <base>` compares the estate at the base and head "
                       "commits.",
    "estate_loads": "The estate loads at both commits, and no policy, mapping or other definition changed.",
    "access_unchanged": "Every group sees the same tables, columns and metrics as before, apart from the one change.",
    "column_non_personal": "The new column is contracted with personalData none and a public or internal "
                           "classification, for exactly the groups already permitted on its table.",
    "metric_visible": "The new metric is visible to the default groups and reads only contracted tables.",
    "aliases_unchanged": "Every existing metric name, display name and synonym resolves to the same metric.",
    "human_review": "A human decides the change; no automatic change applies.",
}
_VERIFICATION = {
    "expose_existing_column": ("spec_check_pre", "spec_check_post", "estate_loads", "access_unchanged",
                               "column_non_personal"),
    "add_canonical_metric": ("spec_check_pre", "spec_check_post", "estate_loads", "access_unchanged",
                             "metric_visible", "aliases_unchanged"),
}

_SAFE_CLASSIFICATIONS = ("", "public", "internal")
_UNCLASSIFIED = "unclassified"
_FILE_PATH = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/){0,8}[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:odcs|ossie)\.yaml")
_FORBIDDEN_DIRS = frozenset({"policies", "terraform", ".github", ".git"})


class SpecCheckError(RuntimeError):
    """The guard could not evaluate a spec (missing commit, git failure, unreadable base). Never a pass."""


# ---------------------------------------------------------------------------
# Cluster keys
# ---------------------------------------------------------------------------


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _related_table(related_tables: Any) -> str | None:
    """The view's `rel_table`: `dataset.table` of the only entry of `related_tables`, plain or in one enclosing
    backtick pair. Anything but a list or tuple of exactly one entry (duplicates and invalid entries count) is None,
    so a scalar string never turns into a table and two tables never pick one."""
    if not isinstance(related_tables, (list, tuple)) or len(related_tables) != 1:
        return None
    ref = related_tables[0]
    if not isinstance(ref, str):
        return None
    match = _REL_TABLE.fullmatch(unquote_table_ref(ref).lower())
    return match.group(1) if match else None


def natural_key(
    *,
    feedback_id: str | None = "",
    missing_entity: str | None = "",
    stuck_metric: str | None = "",
    related_tables: Any = None,
) -> str:
    """The natural key `v_demand_clusters` gives one feedback row: an explicit `dataset.table.column`, then a bare
    column name qualified by the row's only related table, then metric, then entity, then the id.

    NULL and empty inputs are the same, as in the view's IFNULL. A row that falls through to the feedback-id key
    must have an id: an empty one would merge unrelated reports, so it raises ValueError.
    """
    entity = (missing_entity or "").strip(_WHITE_SPACE).lower()
    if match := _COL_REF.fullmatch(entity):
        return f"column:{match.group(1)}"
    if _BARE_COLUMN.fullmatch(entity) and (table := _related_table(related_tables)):
        return f"column:{table}.{entity}"
    if metric := _slug(stuck_metric or ""):
        return f"metric:{metric}"
    if entity_slug := _slug(entity):
        return f"entity:{entity_slug}"
    if not feedback_id:
        raise ValueError("A feedback row with no column, metric or entity needs its feedback_id for a cluster key.")
    return f"feedback:{feedback_id}"


def query_natural_key(sql_fingerprint: str, client: str | None = "") -> str:
    """The natural key of a recurring-query cluster: `query:<fingerprint>:<client>` (NULL client is empty)."""
    if not isinstance(sql_fingerprint, str) or not SQL_FINGERPRINT.fullmatch(sql_fingerprint):
        raise ValueError("A query cluster needs a 16-hex sql_fingerprint.")
    return f"query:{sql_fingerprint}:{client or ''}"


def cluster_key(natural: str) -> str:
    """`dc_` + the first 16 hex of SHA-256 over the UTF-8 natural key, as the view computes it."""
    if not isinstance(natural, str) or ":" not in natural:
        raise ValueError("A natural key has the form <demand_type>:<target>.")
    return "dc_" + hashlib.sha256(natural.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Spec documents
# ---------------------------------------------------------------------------


def _printable_ascii(value: Any) -> bool:
    if isinstance(value, str):
        return value.isascii() and value.isprintable()
    if isinstance(value, dict):
        return all(_printable_ascii(k) and _printable_ascii(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_printable_ascii(item) for item in value)
    if isinstance(value, float):
        return math.isfinite(value)
    return value is None or isinstance(value, (bool, int))


def validate_spec(doc: Any) -> dict[str, Any]:
    """Return `doc` if it is a valid spec v1, else raise ValueError naming the first problem."""
    if not isinstance(doc, dict) or not _printable_ascii(doc):
        raise ValueError("A spec is a JSON object of printable ASCII strings and finite numbers.")
    validator = jsonschema.Draft202012Validator(load_schema("spec.v1"))
    error = jsonschema.exceptions.best_match(validator.iter_errors(doc))
    if error is not None:
        where = "/".join(str(part) for part in error.absolute_path) or "(root)"
        raise ValueError(f"spec.v1: invalid at {where}: {error.message[:200]}")
    return doc


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key[:40]!r}")
        out[key] = value
    return out


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def loads_spec(text: str) -> dict[str, Any]:
    """Parse and validate spec JSON: bounded, no duplicate keys, no NaN or infinite numbers."""
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_SPEC_BYTES:
        raise ValueError(f"A spec is at most {MAX_SPEC_BYTES} bytes of JSON text.")
    try:
        doc = json.loads(
            text, object_pairs_hook=_reject_duplicates, parse_float=_finite_float, parse_constant=_no_constant,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"The spec is not valid JSON: {str(exc)[:200]}") from None
    return validate_spec(doc)


def load_spec_file(path: str | Path) -> dict[str, Any]:
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_SPEC_BYTES + 1)
    if len(data) > MAX_SPEC_BYTES:
        raise ValueError(f"A spec is at most {MAX_SPEC_BYTES} bytes.")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("The spec is not UTF-8.") from None
    return loads_spec(text)


def dumps_spec(spec: dict[str, Any]) -> str:
    return json.dumps(validate_spec(spec), indent=2, sort_keys=True, ensure_ascii=True)


# ---------------------------------------------------------------------------
# Cluster evidence
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClusterEvidence:
    """A `v_demand_clusters` row reduced to validated identifiers and counts. Sample text never enters it."""

    cluster_key: str
    demand_type: str
    target: str
    feedback_ids: tuple[str, ...] = ()
    distinct_actors_28d: int = 0
    shared_clients_28d: int = 0
    feedback_count_28d: int = 0
    denial_count_28d: int = 0
    runs_28d: int = 0
    blocked_count_28d: int = 0
    est_usd_28d: float = 0.0
    max_urgency: str = ""
    first_seen: str = ""
    last_seen: str = ""
    sample_job_id: str = ""

    @property
    def demand_score(self) -> float:
        """The view's transparent score, recomputed from the counts so a spec cannot claim another."""
        urgency_rank = {"high": 3, "normal": 2, "low": 1}.get(self.max_urgency, 0)
        return float(
            (self.distinct_actors_28d + self.shared_clients_28d) * 10
            + min(self.feedback_count_28d + self.denial_count_28d + self.runs_28d, 50)
            + urgency_rank * 5
            + min(self.blocked_count_28d, 3) * 5
            + min(self.est_usd_28d, 50.0)
        )


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return 0
    return max(0, min(int(value), 10**9))


def _timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        return value
    return ""


def _feedback_ids(values: Iterable[Any]) -> tuple[str, ...]:
    ids = {v for v in values or () if isinstance(v, str) and FEEDBACK_ID.fullmatch(v)}
    return tuple(sorted(ids)[:50])


def cluster_from_row(row: dict[str, Any]) -> ClusterEvidence:
    """Validate a `v_demand_clusters` row. A key that does not hash from its own target raises ValueError."""
    key = row.get("cluster_key")
    demand_type = row.get("demand_type")
    target = row.get("target")
    if not (isinstance(key, str) and CLUSTER_KEY.fullmatch(key)):
        raise ValueError("The cluster row has no valid cluster_key.")
    if demand_type not in DEMAND_TYPES or not isinstance(target, str) or not target.isascii() or len(target) > 600:
        raise ValueError(f"Demand cluster {key} has an unsupported demand_type or target.")
    if demand_type == "query":
        # The view keys query clusters by fingerprint and client, and the row has no client, so the key cannot be
        # recomputed here. Query clusters are always Tier B.
        if not SQL_FINGERPRINT.fullmatch(target):
            raise ValueError(f"Demand cluster {key} has an invalid sql_fingerprint.")
    elif cluster_key(f"{demand_type}:{target}") != key:
        raise ValueError(f"Demand cluster {key} does not match the key of its own target.")
    est = row.get("est_usd_28d")
    est_usd = float(est) if isinstance(est, (int, float)) and not isinstance(est, bool) and math.isfinite(est) else 0.0
    job = row.get("sample_job_id")
    return ClusterEvidence(
        cluster_key=key,
        demand_type=demand_type,
        target=target,
        feedback_ids=_feedback_ids(row.get("feedback_ids") or ()),
        distinct_actors_28d=_count(row.get("distinct_actors_28d")),
        shared_clients_28d=_count(row.get("shared_clients_28d")),
        feedback_count_28d=_count(row.get("feedback_count_28d")),
        denial_count_28d=_count(row.get("denial_count_28d")),
        runs_28d=_count(row.get("runs_28d")),
        blocked_count_28d=_count(row.get("blocked_count_28d")),
        est_usd_28d=round(max(0.0, min(est_usd, 1e9)), 4),
        max_urgency=row.get("max_urgency") if row.get("max_urgency") in ("low", "normal", "high") else "",
        first_seen=_timestamp(row.get("first_seen")),
        last_seen=_timestamp(row.get("last_seen")),
        sample_job_id=job if isinstance(job, str) and JOB_ID.fullmatch(job) else "",
    )


def cluster_from_feedback(feedback: Any, *, timestamp: datetime | None = None) -> ClusterEvidence:
    """A one-report cluster for a single feedback event (`refdesk spec --feedback-json` / `--feedback-id`)."""
    natural = natural_key(
        feedback_id=feedback.feedback_id, missing_entity=feedback.missing_entity, stuck_metric=feedback.stuck_metric,
        related_tables=feedback.related_tables,
    )
    demand_type, target = natural.split(":", 1)
    actor = bool((feedback.actor_id or "").strip())
    seen = _timestamp(timestamp) if timestamp is not None else ""
    return ClusterEvidence(
        cluster_key=cluster_key(natural),
        demand_type=demand_type,
        target=target,
        feedback_ids=_feedback_ids([feedback.feedback_id]),
        distinct_actors_28d=int(actor),
        shared_clients_28d=int(not actor and bool((feedback.client or "").strip())),
        feedback_count_28d=1,
        blocked_count_28d=int(feedback.impact == "blocked"),
        max_urgency=feedback.urgency if feedback.urgency in ("low", "normal", "high") else "",
        first_seen=seen,
        last_seen=seen,
    )


@dataclass(frozen=True)
class ProbedColumn:
    project: str
    dataset: str
    table: str
    column: str
    data_type: str
    # 0.3, after the 0.2 fields so a positional 0.2 call keeps its meaning: the BigQuery policy tags on the physical
    # column, read by a live `tables.get`. None: unknown (not probed live, a view, an unreadable table); (): positively
    # none; a non-empty tuple: protected. Only () lets a column reach Tier A.
    policy_tags: tuple[str, ...] | None = None


@dataclass(frozen=True)
class ColumnProbe:
    """A live `INFORMATION_SCHEMA.COLUMNS` probe scoped to one target table and column."""

    probed: bool = False
    truncated: bool = False
    columns: tuple[ProbedColumn, ...] = ()


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

_PII_TOKENS = frozenset({
    "name", "firstname", "lastname", "surname", "fullname", "username", "givenname", "familyname", "nickname",
    "email", "mail", "emailaddress", "phone", "telephone", "tel", "mobile", "msisdn", "fax",
    "address", "street", "zip", "zipcode", "postal", "postcode", "city",
    "ip", "ipv4", "ipv6", "ipaddress", "mac",
    "birth", "birthday", "birthdate", "dob", "dateofbirth", "age", "gender", "sex",
    "ssn", "bsn", "nin", "iban", "passport",
    "lat", "lon", "lng", "latitude", "longitude", "geo", "geohash", "geolocation", "location",
    "userid", "userpseudoid", "pseudoid", "clientid", "customerid", "deviceid", "visitorid", "memberid",
    "accountid", "personid", "contactid", "cookieid", "sessionid", "advertisingid", "idfa", "gaid", "gclid",
    "fbclid", "creditcard", "cardnumber", "nationalid", "taxid",
})
_PII_SUBSTRINGS = (
    "email", "phone", "address", "birth", "passport", "msisdn", "firstname", "lastname", "surname", "fullname",
    "username", "postcode", "zipcode", "ipv4", "ipv6", "latitude", "longitude", "geoloc", "pseudo", "iban",
    "creditcard", "cardnumber", "password", "passwd", "secret", "token", "apikey", "credential",
)


def _name_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    spaced = re.sub(r"([A-Za-z])([0-9])", r"\1 \2", spaced)
    spaced = re.sub(r"([0-9])([A-Za-z])", r"\1 \2", spaced)
    return [token for token in re.split(r"[^0-9a-z]+", spaced.casefold()) if token]


def is_pii_column_name(name: str) -> bool:
    """True when a column name looks personal: case-folded, split on `_`, camelCase and digits, with joined
    neighbours (`user_pseudo_id` -> `userpseudoid`) and distinctive substrings (`useremail`)."""
    tokens = _name_tokens(name)
    candidates = set(tokens)
    for width in (2, 3, 4):
        candidates.update("".join(tokens[i:i + width]) for i in range(len(tokens) - width + 1))
    compact = "".join(tokens)
    return bool(candidates & _PII_TOKENS) or any(part in compact for part in _PII_SUBSTRINGS)


# Types a Tier A change may expose. JSON nests arbitrary fields and GEOGRAPHY holds locations, so both stay human.
_SCALAR_TYPES = frozenset({
    "STRING", "BYTES", "INT64", "FLOAT64", "NUMERIC", "BIGNUMERIC", "BOOL", "DATE", "DATETIME", "TIME", "TIMESTAMP",
})


def base_type(data_type: str) -> str:
    """A BigQuery type reduced to a bounded keyword (`NUMERIC(10, 2)` -> `NUMERIC`, `ARRAY<STRUCT<..>>` ->
    `ARRAY<STRUCT>`, anything unrecognised -> `UNKNOWN`), so nested field names and stray text never reach a spec."""
    canonical = canonical_type(data_type)
    if canonical is not None:
        return canonical
    text = data_type.strip().upper() if isinstance(data_type, str) else ""
    if text.startswith(("STRUCT", "RECORD")):
        return "STRUCT"
    if text.startswith("ARRAY"):
        return "ARRAY<STRUCT>" if re.search(r"STRUCT|RECORD", text) else "ARRAY"
    return "UNKNOWN"


def is_scalar_type(data_type: str) -> bool:
    return canonical_type(data_type) in _SCALAR_TYPES


def safe_estate_path(path: str) -> bool:
    """An estate-relative contract or semantic file path that cannot leave the estate or name a guarded area."""
    if not isinstance(path, str) or len(path) > 256 or not _FILE_PATH.fullmatch(path):
        return False
    parts = PurePosixPath(path).parts
    return ".." not in parts and parts[0].lower() not in _FORBIDDEN_DIRS


def estate_groups(config: GatewayConfig) -> tuple[str, ...]:
    """Every group the estate names: default groups plus every policy principal and exemption."""
    groups = set(config.default_groups)
    for rule in config.policies:
        groups.update(rule.principal_groups)
        groups.update(rule.unless_groups)
    return tuple(sorted(groups))


def permitted_groups(config: GatewayConfig, table: TableSpec, engine: PolicyEngine | None = None) -> tuple[str, ...]:
    engine = engine or PolicyEngine(config)
    return tuple(g for g in estate_groups(config) if engine.can_access_table((g,), table).allowed)


def _contract_files_disagree(config: GatewayConfig, table: TableSpec) -> bool:
    """Two or more Stringline contract files declare `table`'s physical table, so which one a change belongs in is
    ambiguous. A `gateway.yaml` overlay has no contract file: an overlay and one contract are one table."""
    return sum(1 for t in config.tables if t.physical_key == table.physical_key and t.contract_file) > 1


def _unique_table(config: GatewayConfig, name: str) -> TableSpec | None:
    """The served declaration named `name` (short or fully qualified) if exactly one matches and at most one contract
    file declares it. A `gateway.yaml` overlay and the contract it supersedes are one table
    (`GatewayConfig.physical_tables`), resolving to the overlay, which has no contract file for the factory to edit."""
    key = (name or "").strip().strip("`").lower()
    matches = [t for t in config.physical_tables().values() if key in (t.short_name.lower(), t.fq_name.lower())]
    return matches[0] if len(matches) == 1 and not _contract_files_disagree(config, matches[0]) else None


def resolve_column_target(config: GatewayConfig, target: str) -> tuple[TableSpec | None, str]:
    """The table and column of a `column:` cluster target (`dataset.table.column`)."""
    table_name, _, column = target.rpartition(".")
    return _unique_table(config, table_name), column


def _owner(*candidates: str) -> str:
    for candidate in candidates:
        token = (candidate or "").split()[0] if (candidate or "").split() else ""
        if OWNER.fullmatch(token):
            return token
    return ""


@dataclass(frozen=True)
class Classification:
    change_type: str
    risk_tier: str
    reasons: tuple[str, ...]
    root_cause: str
    table: str = ""
    column: str = ""
    metric: str = ""
    related_tables: tuple[str, ...] = ()
    files: tuple[tuple[str, str], ...] = ()
    owner: str = ""
    sql_fingerprint: str = ""
    column_confirmed: bool = False   # the column is in the target's contract or on the live-probed table
    column_protected: bool = False   # the column carries a policy tag: its name never leaves this machine


def _classify_column(cluster: ClusterEvidence, config: GatewayConfig, probe: ColumnProbe | None) -> Classification:
    reasons: list[str] = []
    table_name, _, column = cluster.target.rpartition(".")
    # Served declarations: an overlay and its contract are one table; the same short name in two projects is two, and
    # one table in two contract files stays ambiguous.
    matches = [t for t in config.physical_tables().values() if t.short_name.lower() == table_name.lower()]
    target = matches[0] if len(matches) == 1 and not _contract_files_disagree(config, matches[0]) else None
    if not matches:
        reasons.append(R_TARGET_UNDECLARED)
    elif target is None:
        reasons.append(R_AMBIGUOUS)
    column_ok = bool(COLUMN_IDENTIFIER.fullmatch(column))
    if not column_ok:
        reasons.append(R_UNSAFE_IDENTIFIER)
    files: tuple[tuple[str, str], ...] = ()
    contracted: ColumnSpec | None = None
    physical: ProbedColumn | None = None
    if target is not None:
        if not TABLE_NAME.fullmatch(target.short_name):
            reasons.append(R_UNSAFE_IDENTIFIER)
        if not target.contract_file:
            reasons.append(R_NO_CONTRACT_FILE)
        elif not safe_estate_path(target.contract_file):
            reasons.append(R_UNSAFE_PATH)
        else:
            files = ((target.contract_file, "edit"),)
        if not target.columns:
            reasons.append(R_NOT_CONTRACTED)  # a schema-less table already allows every column
        if not permitted_groups(config, target):
            reasons.append(R_NO_GROUPS)
        contracted = target.column_map().get(column.lower())
        if contracted is not None:
            reasons.append(R_ALREADY_CONTRACTED)
    if probe is None or not probe.probed:
        reasons.append(R_NOT_PROBED)
    elif probe.truncated:
        reasons.append(R_TRUNCATED)
    elif target is not None:
        physical = next(
            (c for c in probe.columns if (c.project, c.dataset, c.table) == (target.project, target.dataset, target.table)
             and c.column.lower() == column.lower()),
            None,
        )
        if physical is None:
            reasons.append(R_NOT_ON_TARGET)
        elif not is_scalar_type(physical.data_type):
            reasons.append(R_NESTED)
        if physical is not None and physical.policy_tags is None:
            reasons.append(R_TAGS_UNKNOWN)  # offline, stale or a view: no positive evidence of no policy tag
        elif physical is not None and physical.policy_tags:
            reasons.append(R_TAGGED)
    if is_pii_column_name(column):
        reasons.append(R_PII_NAME)
    if column.lower() not in {name.lower() for name in config.demand.allow_expose_columns}:
        reasons.append(R_NOT_ALLOWLISTED)
    if any(column.lower() in {name.lower() for name in rule.column_names} for rule in config.policies):
        reasons.append(R_POLICY_NAMED)
    for table in config.tables:
        other = table.column_map().get(column.lower())
        if other is not None and (
            other.personal_data.strip().lower() != "none" or other.classification.lower() not in _SAFE_CLASSIFICATIONS
        ):
            reasons.append(R_CLASSIFIED)
            break

    if contracted is not None:
        root_cause = (
            "policy_restricted" if contracted.personal_data.strip().lower() != "none" else "schema_or_skill_ambiguity"
        )
    elif physical is not None:
        root_cause = "unexposed_existing_column"  # uncontracted_on_target: a contract-only edit
    else:
        root_cause = "unknown"
    candidate = target is not None and contracted is None and column_ok
    protected = bool(physical is not None and physical.policy_tags) or bool(
        contracted is not None and contracted.expected_policy_tag)
    return Classification(
        change_type="expose_existing_column" if candidate else "none",
        risk_tier="",
        reasons=tuple(reasons),
        root_cause=root_cause,
        table=target.short_name if target is not None and TABLE_NAME.fullmatch(target.short_name) else "",
        column=(physical.column if physical is not None and COLUMN_IDENTIFIER.fullmatch(physical.column) else column)
        if column_ok else "",
        column_confirmed=contracted is not None or physical is not None,
        column_protected=protected,
        files=files,
        owner=_owner(target.owner) if target is not None else "",
    )


def _metric_aliases(metric: MetricSpec) -> set[str]:
    names = {metric.name, metric.display_name, metric.metric_id.rsplit("/", 1)[-1], *metric.synonyms}
    return {_slug(name) for name in names if _slug(name)} | {" ".join(n.lower().split()) for n in names if n}


def _classify_metric(
    cluster: ClusterEvidence, config: GatewayConfig, related_tables: Iterable[str],
) -> Classification:
    reasons: list[str] = []
    slug = cluster.target
    slug_ok = bool(METRIC_SLUG.fullmatch(slug))
    if not slug_ok:
        reasons.append(R_UNSAFE_IDENTIFIER)
    exists = any(slug in _metric_aliases(m) or slug.replace("_", " ") in _metric_aliases(m) for m in config.metrics)
    if exists:
        reasons.append(R_METRIC_EXISTS)
    engine = PolicyEngine(config)
    names = list(dict.fromkeys(n.strip().strip("`").lower() for n in related_tables if isinstance(n, str) and n.strip()))
    resolved: list[TableSpec] = []
    if not names:
        reasons.append(R_NO_RELATED)
    for name in names[:MAX_RELATED_TABLES]:
        table = _unique_table(config, name) if len(name) <= 256 else None
        if table is None:
            reasons.append(R_RELATED_UNRESOLVED)
            continue
        if table.fq_name.lower() in {t.fq_name.lower() for t in resolved}:
            continue
        resolved.append(table)
        if not (table.contract_file and table.columns) or not TABLE_NAME.fullmatch(table.short_name):
            reasons.append(R_RELATED_NOT_CONTRACTED)
        if not engine.can_access_table(config.default_groups, table).allowed:
            reasons.append(R_NOT_VISIBLE)
    if len(names) > MAX_RELATED_TABLES:
        reasons.append(R_RELATED_UNRESOLVED)
    related_fq = {t.fq_name.lower() for t in resolved}
    owning = set()
    for metric in config.metrics:
        sources = set()
        for source in metric.source_tables:
            table = _unique_table(config, source)
            if table is not None:
                sources.add(table.fq_name.lower())
        if metric.semantic_file and sources & related_fq:
            owning.add(metric.semantic_file)
    files: tuple[tuple[str, str], ...] = ()
    if resolved and not owning:
        reasons.append(R_NO_SEMANTIC)
    elif len(owning) > 1:
        reasons.append(R_AMBIGUOUS_SEMANTIC)
    elif owning:
        (semantic_file,) = owning
        if safe_estate_path(semantic_file):
            files = ((semantic_file, "edit"),)
        else:
            reasons.append(R_UNSAFE_PATH)
    return Classification(
        change_type="add_canonical_metric" if slug_ok and not exists else "none",
        risk_tier="",
        reasons=tuple(dict.fromkeys(reasons)),
        root_cause="schema_or_skill_ambiguity" if exists else "missing_metric_definition",
        metric=slug if slug_ok else "",
        related_tables=tuple(sorted(t.short_name for t in resolved if TABLE_NAME.fullmatch(t.short_name))),
        files=files,
        owner=_owner(*(t.owner for t in resolved)),
    )


def classify_tier(
    cluster: ClusterEvidence,
    config: GatewayConfig,
    *,
    probe: ColumnProbe | None = None,
    related_tables: Iterable[str] = (),
) -> Classification:
    """Pure and fail-closed: Tier A only when every gate for the change type passes. Unknown, unprobed,
    truncated, ambiguous or unlisted evidence is Tier B, with one reason code per failed gate."""
    if cluster.demand_type == "column":
        result = _classify_column(cluster, config, probe)
    elif cluster.demand_type == "metric":
        result = _classify_metric(cluster, config, related_tables)
    elif cluster.demand_type == "query":
        result = Classification(
            change_type="materialize_recurring_query", risk_tier="", reasons=(R_MATERIALIZE,),
            root_cause="recurring_unmaterialized_query",
            sql_fingerprint=cluster.target if SQL_FINGERPRINT.fullmatch(cluster.target) else "",
        )
    else:
        result = Classification(change_type="none", risk_tier="", reasons=(R_DEMAND_TYPE,), root_cause="unknown")
    reasons = list(result.reasons)
    if result.change_type in _VERIFICATION and result.change_type not in config.demand.tier_a_change_types:
        reasons.append(R_CHANGE_DISABLED)
    if result.change_type == "none" and not reasons:
        reasons.append(R_DEMAND_TYPE)
    reasons = list(dict.fromkeys(reasons))
    return dataclasses.replace(result, reasons=tuple(reasons), risk_tier=TIER_B if reasons else TIER_A)


def _publishable(result: Classification) -> Classification:
    """What a spec, and so a GitHub Issue, may carry. Feedback text becomes an identifier only once it is approved:
    a Tier B metric slug, or a column that neither the contract nor the live probe confirms, stays local. A column a
    policy tag protects stays local too, with its probed type: only the `policy_tagged` reason says one was found. The
    spec then proposes no named change and its issue names the cluster key only."""
    if result.risk_tier == TIER_A:
        return result
    if result.metric:
        result = dataclasses.replace(
            result, metric="", change_type="none" if result.change_type == "add_canonical_metric" else result.change_type,
        )
    if result.column and (result.column_protected or not result.column_confirmed):
        result = dataclasses.replace(
            result, column="",
            change_type="none" if result.change_type == "expose_existing_column" else result.change_type,
        )
    return result


def _priority(cluster: ClusterEvidence) -> str:
    people = cluster.distinct_actors_28d + cluster.shared_clients_28d
    events = cluster.feedback_count_28d + cluster.denial_count_28d + cluster.runs_28d
    if cluster.max_urgency == "high" or cluster.blocked_count_28d or people >= 3 or events >= 10:
        return "P1"
    if cluster.max_urgency == "normal" or events >= 2:
        return "P2"
    return "P3"


def _schema_facts(
    classification: Classification, config: GatewayConfig, probe: ColumnProbe | None,
) -> dict[str, Any]:
    facts: dict[str, Any] = {
        "probed": bool(probe and probe.probed), "truncated": bool(probe and probe.truncated), "columns": [],
    }
    if probe is None or not classification.table or not classification.column:
        return facts
    table = _unique_table(config, classification.table)
    if table is None:
        return facts
    for found in probe.columns:
        if (found.project, found.dataset, found.table) != (table.project, table.dataset, table.table):
            continue
        if found.column.lower() != classification.column.lower() or not COLUMN_IDENTIFIER.fullmatch(found.column):
            continue
        contracted = table.column_map().get(found.column.lower())
        # An unlabelled contracted column is unclassified, exactly like an uncontracted one.
        personal = (contracted.personal_data.strip() if contracted is not None else "") or _UNCLASSIFIED
        facts["columns"].append({
            "project": table.project if re.fullmatch(r"[A-Za-z0-9.:-]{1,128}", table.project) else "",
            "dataset": table.dataset,
            "table": table.table,
            "column": found.column,
            "data_type": base_type(found.data_type),
            "personal_data": personal if PERSONAL_DATA_LABEL.fullmatch(personal) else "invalid",
            # Only a positive "no tag" is recorded: a tagged column never reaches here (`_publishable`) and an
            # unknown one stays unknown, so a later offline rederivation sees exactly what the live probe saw.
            **({"policy_tags": []} if found.policy_tags == () else {}),
        })
        if len(facts["columns"]) >= 50:
            break
    return facts


def build_spec(
    cluster: ClusterEvidence,
    config: GatewayConfig,
    *,
    probe: ColumnProbe | None = None,
    related_tables: Iterable[str] = (),
) -> dict[str, Any]:
    """Classify a cluster and assemble its validated spec v1."""
    result = _publishable(classify_tier(cluster, config, probe=probe, related_tables=related_tables))
    spec = {
        "refdesk_spec_version": SPEC_VERSION,
        "cluster_key": cluster.cluster_key,
        "demand_type": cluster.demand_type,
        "change_type": result.change_type,
        "root_cause": result.root_cause,
        "risk_tier": result.risk_tier,
        "tier_reasons": list(result.reasons),
        "priority": _priority(cluster),
        "owner": result.owner,
        "feedback_ids": list(cluster.feedback_ids),
        "demand": {
            "distinct_actors_28d": cluster.distinct_actors_28d,
            "shared_clients_28d": cluster.shared_clients_28d,
            "feedback_count_28d": cluster.feedback_count_28d,
            "denial_count_28d": cluster.denial_count_28d,
            "runs_28d": cluster.runs_28d,
            "blocked_count_28d": cluster.blocked_count_28d,
            "est_usd_28d": cluster.est_usd_28d,
            "max_urgency": cluster.max_urgency,
            "demand_score": cluster.demand_score,
            "first_seen": cluster.first_seen,
            "last_seen": cluster.last_seen,
        },
        "target": {
            "path_base": "estate_root",
            "table": result.table,
            "column": result.column,
            "metric": result.metric,
            "related_tables": list(result.related_tables),
            "sql_fingerprint": result.sql_fingerprint,
            "sample_job_id": cluster.sample_job_id if cluster.demand_type == "query" else "",
            "files": [{"path": path, "action": action} for path, action in result.files],
        },
        "schema_facts": _schema_facts(result, config, probe) if cluster.demand_type == "column" else {
            "probed": False, "truncated": False, "columns": [],
        },
        "verification": list(_VERIFICATION.get(result.change_type, ())) if result.risk_tier == TIER_A
        else ["human_review"],
    }
    return validate_spec(spec)


# ---------------------------------------------------------------------------
# GitHub Issue
# ---------------------------------------------------------------------------

_TOP_MARKER = re.compile(r"<!-- refdesk:spec v1 cluster=(dc_[0-9a-f]{16}) -->")
_BEGIN = "<!-- refdesk:spec:begin -->"
_END = "<!-- refdesk:spec:end -->"
_FENCED_JSON = re.compile(r"\n*```json\n(.+)\n```\n*", re.DOTALL)


def issue_title(spec: dict[str, Any]) -> str:
    """A fixed template over validated identifiers; the cluster key alone when they are missing."""
    target = spec["target"]
    short = spec["cluster_key"][:11]
    if spec["change_type"] == "expose_existing_column" and target["table"] and target["column"]:
        return f"Expose {target['table']}.{target['column']} ({short})"
    if spec["change_type"] == "add_canonical_metric" and target["metric"]:
        return f"Add canonical metric {target['metric']} ({short})"
    if spec["change_type"] == "materialize_recurring_query" and target["sql_fingerprint"]:
        return f"Materialize recurring query {target['sql_fingerprint']} ({short})"
    return f"Review {spec['demand_type']} demand {spec['cluster_key']}"


def _proposed_change(spec: dict[str, Any]) -> list[str]:
    target = spec["target"]
    files = ", ".join(f"`{f['path']}`" for f in target["files"]) or "no file"
    if spec["change_type"] == "expose_existing_column" and target["table"] and target["column"]:
        lines = [
            f"Add column `{target['column']}` to the data contract {files} for `{target['table']}`. Label it "
            "`personalData: none` explicitly (unlabelled columns are refused unconditionally), keep its classification "
            "empty, `public` or `internal`, and declare the probed physical type.",
        ]
        for fact in spec["schema_facts"]["columns"]:
            lines.append(f"Probed type: `{fact['data_type']}`.")
        return lines
    if spec["change_type"] == "add_canonical_metric" and target["metric"]:
        tables = ", ".join(f"`{t}`" for t in target["related_tables"]) or "no resolved table"
        return [
            f"Add the canonical metric `{target['metric']}` to {files}, reading only from {tables}. No name, "
            "display name or synonym may match an existing metric.",
        ]
    if spec["change_type"] == "materialize_recurring_query":
        return [
            f"Recurring query `{target['sql_fingerprint'] or 'unknown'}` ran {spec['demand']['runs_28d']} times in "
            "28 days. Materializing it creates a table and a contract, so a human plans it.",
        ]
    return ["No automatic change applies. A human reviews this demand cluster."]


def render_issue(spec: dict[str, Any]) -> str:
    """The issue body: fixed templates over a validated spec, then the machine block. No feedback text, SQL or
    email: the triage engineer reads those locally through `synthesize_ticket`."""
    spec = validate_spec(spec)
    demand = spec["demand"]
    reasons = ", ".join(f"`{r}`" for r in spec["tier_reasons"]) or "none"
    owner = f"`{spec['owner']}`" if spec["owner"] else "unassigned"
    lines = [
        f"<!-- refdesk:spec v1 cluster={spec['cluster_key']} -->",
        f"## {issue_title(spec)}",
        "",
        f"Tier: `{spec['risk_tier']}` · Priority: `{spec['priority']}` · Owner: {owner}",
        f"Demand (28d): {demand['distinct_actors_28d'] + demand['shared_clients_28d']} people · "
        f"{demand['feedback_count_28d']} feedback · {demand['denial_count_28d']} denials · "
        f"{demand['runs_28d']} runs · score {demand['demand_score']:g}",
        f"Tier reasons: {reasons}",
        "",
        "### Proposed change",
        *_proposed_change(spec),
        "",
        "### Verification",
        *(f"- {VERIFICATION_TEXT[v]}" for v in spec["verification"]),
        "",
        "<details><summary>Machine spec</summary>",
        "",
        _BEGIN,
        "```json",
        dumps_spec(spec),
        "```",
        _END,
        "</details>",
        "",
    ]
    return "\n".join(lines)


def issue_marker_cluster(body: Any) -> str | None:
    """The cluster key of the spec marker on an issue body's first line; None when the body does not open with
    one. A key mentioned anywhere else (a cross-reference) is not a marker."""
    if not isinstance(body, str):
        return None
    first = body.partition("\n")[0].removesuffix("\r")
    marker = _TOP_MARKER.fullmatch(first)
    return marker.group(1) if marker else None


def parse_issue_spec(body: str) -> dict[str, Any]:
    """The spec of an issue body. Exactly one top marker on the first line, one begin/end pair, schema-valid JSON,
    and the marker's cluster equal to the spec's; anything else raises ValueError."""
    if not isinstance(body, str) or len(body) > MAX_ISSUE_BODY_CHARS:
        raise ValueError("The issue body is missing or too long.")
    body = body.replace("\r\n", "\n")
    first, _, _ = body.partition("\n")
    top = _TOP_MARKER.fullmatch(first)
    if top is None:
        raise ValueError("The issue body does not start with a refdesk spec marker.")
    if body.count("refdesk:spec") != 3 or body.count(_BEGIN) != 1 or body.count(_END) != 1:
        raise ValueError("The issue body must hold exactly one spec marker and one machine block.")
    start = body.index(_BEGIN) + len(_BEGIN)
    end = body.index(_END)
    if end < start:
        raise ValueError("The machine block ends before it begins.")
    fenced = _FENCED_JSON.fullmatch(body[start:end])
    if fenced is None:
        raise ValueError("The machine block is not one fenced JSON block.")
    spec = loads_spec(fenced.group(1))
    if spec["cluster_key"] != top.group(1):
        raise ValueError("The spec marker and the machine block name different clusters.")
    return spec


# ---------------------------------------------------------------------------
# spec-check --stage pre
# ---------------------------------------------------------------------------


def _cluster_from_spec(spec: dict[str, Any]) -> tuple[ClusterEvidence, list[str]]:
    target = spec["target"]
    reasons: list[str] = []
    if spec["change_type"] == "expose_existing_column":
        natural = f"column:{target['table'].lower()}.{target['column'].lower()}"
        demand_type, body = "column", f"{target['table'].lower()}.{target['column'].lower()}"
    else:
        natural = f"metric:{target['metric']}"
        demand_type, body = "metric", target["metric"]
    if spec["demand_type"] != demand_type or cluster_key(natural) != spec["cluster_key"]:
        reasons.append("cluster_key_mismatch")
    return ClusterEvidence(cluster_key=spec["cluster_key"], demand_type=demand_type, target=body), reasons


def probe_from_spec(spec: dict[str, Any]) -> ColumnProbe:
    facts = spec["schema_facts"]
    return ColumnProbe(
        probed=facts["probed"],
        truncated=facts["truncated"],
        columns=tuple(
            ProbedColumn(
                c["project"], c["dataset"], c["table"], c["column"], c["data_type"],
                () if c.get("policy_tags") == [] else None,
            )
            for c in facts["columns"]
        ),
    )


def _rederive(spec: dict[str, Any], config: GatewayConfig, probe: ColumnProbe | None) -> list[str]:
    """Re-run the classifier on the estate and compare every field it decides with the spec."""
    if spec["risk_tier"] != TIER_A:
        return ["not_tier_a"]
    if spec["change_type"] not in config.demand.tier_a_change_types:
        return [R_CHANGE_DISABLED]
    cluster, reasons = _cluster_from_spec(spec)
    result = classify_tier(cluster, config, probe=probe, related_tables=spec["target"]["related_tables"])
    reasons.extend(f"gate:{reason}" for reason in result.reasons)
    target = spec["target"]
    derived = {
        "change_type": (result.change_type, spec["change_type"]),
        "table": (result.table, target["table"]),
        "column": (result.column.lower(), target["column"].lower()),
        "metric": (result.metric, target["metric"]),
        "related_tables": (list(result.related_tables), target["related_tables"]),
        "files": ([{"path": p, "action": a} for p, a in result.files], target["files"]),
    }
    reasons.extend(f"spec_mismatch:{field}" for field, (mine, theirs) in derived.items() if mine != theirs)
    if spec["change_type"] == "expose_existing_column":
        reasons.extend(_probe_binding(spec, _schema_facts(result, config, probe), gated=bool(result.reasons)))
    return reasons


def _probe_binding(spec: dict[str, Any], probed: dict[str, Any], *, gated: bool) -> list[str]:
    """The spec's schema facts must be the probe's: the same target column with the same canonical scalar type.
    Post-check compares the contract's declared type with these facts, so a spec that recorded another type than
    the warehouse holds would otherwise carry that type through both stages."""
    mine, theirs = probed["columns"], spec["schema_facts"]["columns"]
    if not mine:
        return [] if gated else ["spec_mismatch:schema_facts"]  # a gate (not probed, not on target) already refuses
    mine_types = sorted(canonical_type(c["data_type"]) or "" for c in mine)
    their_types = sorted(canonical_type(c["data_type"]) or "" for c in theirs)
    if "" in mine_types or mine_types != their_types:
        return ["spec_mismatch:data_type"]

    def normalized(columns: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted((dict(c, data_type=canonical_type(c["data_type"])) for c in columns),
                      key=lambda c: json.dumps(c, sort_keys=True))

    return [] if normalized(mine) == normalized(theirs) else ["spec_mismatch:schema_facts"]


def check_spec_pre(
    spec: Any, config: GatewayConfig, *, probe: ColumnProbe | None = None, offline_trust_spec: bool = False,
) -> list[str]:
    """Refusal reasons for starting work on `spec`; an empty list passes.

    `expose_existing_column` needs a fresh live `probe`; the spec's own probe facts are used only when
    `offline_trust_spec` is set explicitly, so the default fails closed. ValueError (the guard cannot evaluate) when
    an executable metric of `config` cannot run, even in a config loaded with `allow_invalid_metrics`.
    """
    check_executable_metrics(config)
    try:
        spec = validate_spec(spec)
    except ValueError:
        return ["invalid_spec"]
    if spec["change_type"] == "expose_existing_column" and probe is None:
        if not offline_trust_spec:
            return ["live_probe_required"]
        probe = probe_from_spec(spec)
    reasons = _rederive(spec, config, probe)
    if not reasons and config.stringline_root:
        root = Path(config.stringline_root)
        for item in spec["target"]["files"]:
            path = root / item["path"]
            if item["action"] == "edit" and (path.is_symlink() or not path.is_file()):
                reasons.append("target_file_missing")
    elif not reasons:
        reasons.append("no_estate")
    return reasons


# ---------------------------------------------------------------------------
# spec-check --stage post: immutable git trees and a semantic diff of the loaded estates
# ---------------------------------------------------------------------------

_GIT = (
    "git", "-c", "core.hooksPath=/dev/null", "-c", "diff.external=", "-c", "core.fsmonitor=false",
    "-c", "core.attributesFile=/dev/null",
)
_GIT_ENV_DROP = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_EXTERNAL_DIFF", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_NAMESPACE",
    "GIT_ATTR_SOURCE", "GIT_DIFF_OPTS", "GIT_CEILING_DIRECTORIES",
)
_ZERO_MODE = "000000"
_FILE_MODE = "100644"
_MAX_TREE_FILE = 1024 * 1024
_MAX_TREE_BYTES = 64 * 1024 * 1024
_MAX_TREE_ENTRIES = 20_000


def git(root: str | Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    """Run git with hooks, external diff, fsmonitor and global attributes disabled, and literal pathspecs."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_DROP and not k.startswith("GIT_CONFIG_KEY")
           and not k.startswith("GIT_CONFIG_VALUE")}
    env.update(GIT_LITERAL_PATHSPECS="1", GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0")
    try:
        proc = subprocess.run([*_GIT, "-C", str(root), *args], capture_output=True, env=env, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SpecCheckError(f"git {args[0]} could not run: {exc}") from None
    if check and proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise SpecCheckError(f"git {args[0]} failed: {(detail[-1] if detail else '')[:200]}")
    return proc


def repo_root(start: str | Path) -> Path:
    out = git(start, "rev-parse", "--show-toplevel").stdout.decode("utf-8").strip()
    return Path(out).resolve()


def resolve_commit(root: Path, rev: str) -> str:
    if not isinstance(rev, str) or not rev or rev.startswith("-") or not rev.isprintable():
        raise SpecCheckError("A revision must be a non-empty name that does not start with '-'.")
    proc = git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}", check=False)
    sha = proc.stdout.decode("ascii", "replace").strip()
    if proc.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
        raise SpecCheckError(f"Commit {rev[:80]!r} is not available in this repository.")
    return sha


def tree_entry(root: Path, commit: str, path: str) -> tuple[str, str, str] | None:
    """`(mode, type, object id)` of `path` at `commit`; None when the path is absent there."""
    out = git(root, "ls-tree", "-z", "--full-tree", commit, "--", path).stdout
    entries = [e for e in out.split(b"\0") if e]
    for entry in entries:
        meta, _, name = entry.partition(b"\t")
        if name.decode("utf-8", "surrogateescape") == path:
            mode, kind, oid = meta.decode("ascii").split()
            return mode, kind, oid
    return None


def read_blob(root: Path, commit: str, path: str, *, max_bytes: int = _MAX_TREE_FILE) -> bytes | None:
    """Raw bytes of a regular file at `commit` (no textconv, no filters); None when absent."""
    entry = tree_entry(root, commit, path)
    if entry is None:
        return None
    mode, kind, oid = entry
    if kind != "blob" or mode not in (_FILE_MODE, "100755"):
        raise SpecCheckError(f"{path} at {commit[:12]} is not a regular file.")
    size = int(git(root, "cat-file", "-s", oid).stdout.strip() or 0)
    if size > max_bytes:
        raise SpecCheckError(f"{path} at {commit[:12]} is larger than {max_bytes} bytes.")
    return git(root, "cat-file", "blob", oid).stdout


def _diff_entries(root: Path, base: str, head: str) -> tuple[list[tuple[str, str]], dict[str, tuple[str, str]]]:
    common = ("--no-renames", "--no-ext-diff", "--no-textconv", "-z", base, head, "--")
    status_out = git(root, "diff", "--name-status", *common).stdout.split(b"\0")
    statuses: list[tuple[str, str]] = []
    for i in range(0, len(status_out) - 1, 2):
        statuses.append((status_out[i].decode("ascii", "replace"), status_out[i + 1].decode("utf-8", "surrogateescape")))
    raw_out = git(root, "diff", "--raw", *common).stdout.split(b"\0")
    modes: dict[str, tuple[str, str]] = {}
    for i in range(0, len(raw_out) - 1, 2):
        meta = raw_out[i].decode("ascii", "replace").lstrip(":").split()
        if len(meta) < 5:
            raise SpecCheckError("git diff --raw printed an unexpected line.")
        modes[raw_out[i + 1].decode("utf-8", "surrogateescape")] = (meta[0], meta[1])
    if {path for _, path in statuses} != set(modes):
        raise SpecCheckError("git diff --name-status and --raw disagree.")
    return statuses, modes


def _norm_rel(base: str, rel: str) -> str | None:
    joined = posixpath.normpath(posixpath.join(base or ".", rel))
    if joined.startswith("../") or joined == ".." or joined.startswith("/"):
        return None
    return "" if joined == "." else joined


def _object_format(root: Path) -> str:
    out = git(root, "rev-parse", "--show-object-format", check=False)
    fmt = out.stdout.decode("ascii", "replace").strip()
    return fmt if out.returncode == 0 and fmt in ("sha1", "sha256") else "sha1"


def _tree_blobs(root: Path, commit: str, pathspec: list[str]) -> tuple[dict[str, str], list[str]]:
    """`{path: blob id}` under `pathspec` at `commit`, from `git ls-tree -r -l`, and the refusal when the listing
    holds a symlink or gitlink, a file over `_MAX_TREE_FILE`, or more than `_MAX_TREE_BYTES` / `_MAX_TREE_ENTRIES`
    in all. Sizes come from the tree objects, so nothing oversized is ever read."""
    listing = git(root, "ls-tree", "-r", "-l", "-z", "--full-tree", commit, "--", *pathspec).stdout
    blobs: dict[str, str] = {}
    total = 0
    for entry in (e for e in listing.split(b"\0") if e):
        meta, _, raw_name = entry.partition(b"\t")
        fields = meta.decode("ascii", "replace").split()
        if len(fields) != 4:
            raise SpecCheckError("git ls-tree printed an unexpected line.")
        mode, kind, oid, size = fields
        if mode == "120000":
            return {}, ["symlink_in_tree"]
        if mode == "160000" or kind != "blob" or not size.isdigit():
            return {}, ["gitlink_in_tree"]
        if int(size) > _MAX_TREE_FILE:
            return {}, ["tree_file_too_large"]
        total += int(size)
        if total > _MAX_TREE_BYTES or len(blobs) >= _MAX_TREE_ENTRIES:
            return {}, ["tree_too_large"]
        blobs[raw_name.decode("utf-8", "surrogateescape")] = oid
    return blobs, []


def extract_tree(root: Path, commit: str, paths: list[str], dest: Path) -> list[str]:
    """Write `paths` at `commit` into `dest` with git archive, refusing anything but regular files and directories,
    then check every file against `git ls-tree`: an export-ignore or export-subst attribute cannot alter it.
    Blob sizes are checked from the tree listing before the archive is produced."""
    pathspec = [p for p in paths if p] or []
    expected, problems = _tree_blobs(root, commit, pathspec)
    if problems:
        return problems
    archive = git(root, "archive", "--format=tar", commit, "--", *pathspec).stdout
    dest_resolved = dest.resolve()
    with tempfile.TemporaryFile() as handle:
        handle.write(archive)
        handle.seek(0)
        with tarfile.open(fileobj=handle, mode="r:") as tar:
            for member in tar.getmembers():
                name = PurePosixPath(member.name)
                if name.is_absolute() or ".." in name.parts:
                    return ["unsafe_tree_entry"]
                if member.issym() or member.islnk():
                    return ["symlink_in_tree"]
                if not (member.isfile() or member.isdir()):
                    return ["unsafe_tree_entry"]
                target = (dest_resolved / member.name).resolve()
                if dest_resolved not in target.parents and target != dest_resolved:
                    return ["unsafe_tree_entry"]
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if member.size > _MAX_TREE_FILE:
                    return ["tree_file_too_large"]
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                target.write_bytes(source.read() if source else b"")
    digest = hashlib.sha256 if _object_format(root) == "sha256" else hashlib.sha1
    found = {p.relative_to(dest_resolved).as_posix() for p in dest_resolved.rglob("*") if p.is_file()}
    if found != set(expected):
        return ["archive_mismatch"]
    for name, oid in expected.items():
        data = (dest_resolved / name).read_bytes()
        if digest(b"blob %d\0" % len(data) + data).hexdigest() != oid:
            return ["archive_mismatch"]
    return []


class StrictYamlLoader(yaml.SafeLoader):
    """SafeLoader for factory-edited files: no anchors, aliases, merge keys, explicit tags, duplicate keys,
    non-string or non-ASCII keys, or backslash escapes beyond `\\\\ \\" \\n \\t \\r \\/`."""

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent):
            raise yaml.composer.ComposerError(None, None, "aliases are not allowed", event.start_mark)
        if getattr(event, "anchor", None) is not None:
            raise yaml.composer.ComposerError(None, None, "anchors are not allowed", event.start_mark)
        if getattr(event, "tag", None) is not None:
            raise yaml.composer.ComposerError(None, None, "explicit tags are not allowed", event.start_mark)
        if isinstance(event, yaml.ScalarEvent) and event.style == '"':
            raw = event.start_mark.buffer[event.start_mark.pointer:event.end_mark.pointer] if event.start_mark.buffer \
                else ""
            if re.search(r"\\[^\\\"ntr/\n]", raw):
                raise yaml.composer.ComposerError(None, None, "escape sequences are not allowed", event.start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen: set[str] = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge" or getattr(key_node, "value", None) == "<<":
                raise yaml.constructor.ConstructorError(None, None, "merge keys are not allowed", key_node.start_mark)
            if not isinstance(key_node, yaml.ScalarNode):
                raise yaml.constructor.ConstructorError(None, None, "keys must be scalars", key_node.start_mark)
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or not key.isascii() or not key.isprintable():
                raise yaml.constructor.ConstructorError(
                    None, None, "keys must be printable ASCII strings", key_node.start_mark,
                )
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key[:40]!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def strict_yaml_load(text: str) -> Any:
    return yaml.load(text, Loader=StrictYamlLoader)


def _ossie_sources(config: GatewayConfig) -> dict[str, tuple[str, str, str]]:
    from refdesk.stringline_loader import _estate_files, _parse_ossie_semantic

    if not config.stringline_root:
        return {}
    sources: dict[str, tuple[str, str, str]] = {}
    for path, rel in _estate_files(Path(config.stringline_root), "semantic", "*.ossie.yaml"):
        sources.update(_parse_ossie_semantic(path, rel)[1])
    return sources


_CONFIG_FIELDS = (
    "server_name", "org", "billing_project", "data_project", "location", "default_dataset", "allowed_datasets",
    "authorized_view_upstream_datasets", "instructions_extra", "codeowners", "limits", "feedback", "telemetry",
    "default_groups", "allowed_hosts", "allow_static_keys_with_oauth", "default_allow_dataset", "triage", "demand", "whats_new", "concepts",
    "policies", "disable_run_query", "strict_flat_schema", "project_map", "gaps", "questions", "questions_config",
    "source_status",
)


def _duplicates(values: Iterable[str]) -> bool:
    items = list(values)
    return len(items) != len(set(items))


def _alias_keys(metric: MetricSpec) -> set[str]:
    return {" ".join(n.lower().split()) for n in (metric.name, metric.display_name, *metric.synonyms) if n} | {
        _slug(n) for n in (metric.name, metric.display_name, *metric.synonyms) if _slug(n)
    }


def _safe_metric_text(metric: MetricSpec) -> bool:
    for value, limit in ((metric.display_name, 120), (metric.description, 500), (metric.caveats, 500)):
        if not isinstance(value, str) or len(value) > limit or not value.isascii():
            return False
        if not all(ch.isprintable() or ch in "\n" for ch in value) or re.search(r"[<>`@]|://", value):
            return False
    return True


def _approved_tables(spec: dict[str, Any], config: GatewayConfig) -> set[str]:
    """Fully qualified names of the spec's target and related tables in `config`; empty when any name does not
    resolve to exactly one declared table, so an unresolvable approval approves nothing."""
    approved: set[str] = set()
    for name in (spec["target"]["table"], *spec["target"]["related_tables"]):
        if not name:
            continue
        table = _unique_table(config, name)
        if table is None:
            return set()
        approved.add(table.fq_name.lower())
    return approved


def _semantic_diff(
    spec: dict[str, Any], base: GatewayConfig, head: GatewayConfig, target: TableSpec | None,
) -> list[str]:
    reasons: list[str] = []
    for name in _CONFIG_FIELDS:
        if getattr(base, name) != getattr(head, name):
            reasons.append(f"changed:{name}")
    if _ossie_sources(base) != _ossie_sources(head):
        reasons.append("changed:ossie_sources")
    # Lookups keep the last writer, so a duplicate in either tree makes "which definition applies" ambiguous.
    for config in (base, head):
        if _duplicates(t.fq_name.lower() for t in config.tables):
            reasons.append("duplicate_fq_name")
        if _duplicates(t.dataset_id.lower() for t in config.tables):
            reasons.append("duplicate_dataset_id")
        if any(_duplicates(c.name.lower() for c in t.columns) for t in config.tables):
            reasons.append("duplicate_column")
        if _duplicates(m.metric_id.lower() for m in config.metrics) or _duplicates(m.name.lower() for m in config.metrics):
            reasons.append("duplicate_metric")
    if [(t.dataset_id, t.fq_name) for t in base.tables] != [(t.dataset_id, t.fq_name) for t in head.tables]:
        reasons.append("changed:table_set")
    if reasons:
        return list(dict.fromkeys(reasons))

    change = spec["change_type"]
    target_fq = target.fq_name.lower() if target is not None else ""
    base_tables = {t.fq_name.lower(): t for t in base.tables}
    head_tables = {t.fq_name.lower(): t for t in head.tables}
    new_column: ColumnSpec | None = None
    for fq, before in base_tables.items():
        after = head_tables[fq]
        if after == before:
            continue
        if change != "expose_existing_column" or fq != target_fq:
            reasons.append("changed:table")
            continue
        if dataclasses.replace(after, columns=()) != dataclasses.replace(before, columns=()):
            reasons.append("changed:table")
        before_cols = before.column_map()
        after_cols = after.column_map()
        if set(before_cols) - set(after_cols):
            reasons.append("removed_column")
        if any(after_cols.get(name) != col for name, col in before_cols.items() if name in after_cols):
            reasons.append("changed:column")
        added = [c for name, c in after_cols.items() if name not in before_cols]
        if len(added) != 1 or added[0].name.lower() != spec["target"]["column"].lower():
            reasons.append("not_exactly_one_new_column")
        else:
            new_column = added[0]

    base_engine, head_engine = PolicyEngine(base), PolicyEngine(head)
    if change == "expose_existing_column":
        if new_column is None:
            reasons.append("not_exactly_one_new_column")
        else:
            if new_column.personal_data.strip().lower() != "none":
                reasons.append("new_column_personal")
            if new_column.classification.lower() not in _SAFE_CLASSIFICATIONS:
                reasons.append("new_column_classified")
            declared = canonical_type(new_column.data_type)
            if declared is None:
                reasons.append("new_column_type_invalid")
            elif declared not in _SCALAR_TYPES:
                reasons.append("new_column_nested")
            probed = {canonical_type(c["data_type"]) for c in spec["schema_facts"]["columns"]}
            if declared is None or probed != {declared}:
                reasons.append("declared_type_mismatch")
            head_target = head_tables[target_fq]
            permitted = {g for g in estate_groups(base) if base_engine.can_access_table((g,), base_tables[target_fq]).allowed}
            allowed = {g for g in estate_groups(head) if head_engine.can_access_column((g,), head_target, new_column).allowed}
            if not permitted or allowed != permitted:
                reasons.append("new_column_groups_mismatch")

    from refdesk.semantic import SemanticEngine

    base_metrics = {m.metric_id: m for m in base.metrics}
    head_metrics = {m.metric_id: m for m in head.metrics}
    if set(base_metrics) - set(head_metrics):
        reasons.append("removed_metric")
    if any(head_metrics.get(mid) != m for mid, m in base_metrics.items() if mid in head_metrics):
        reasons.append("changed:metric")
    added_metrics = [m for mid, m in head_metrics.items() if mid not in base_metrics]
    new_metric: MetricSpec | None = None
    if change == "add_canonical_metric":
        if len(added_metrics) != 1 or added_metrics[0].name != spec["target"]["metric"]:
            reasons.append("not_exactly_one_new_metric")
        else:
            new_metric = added_metrics[0]
    elif added_metrics:
        reasons.append("unexpected_new_metric")
    base_semantic = SemanticEngine(base, base_engine)
    head_semantic = SemanticEngine(head, head_engine)
    if new_metric is not None:
        files = [f["path"] for f in spec["target"]["files"]]
        if [new_metric.semantic_file] != files:
            reasons.append("metric_file_mismatch")
        existing_aliases = set().union(*(_alias_keys(m) for m in base.metrics)) if base.metrics else set()
        if _alias_keys(new_metric) & existing_aliases:
            reasons.append("alias_collision")
        sources = [_unique_table(head, s) for s in new_metric.source_tables]
        if not sources or any(t is None or not (t.contract_file and t.columns) for t in sources):
            reasons.append("metric_source_not_contracted")
        approved = _approved_tables(spec, base)
        source_fq = {t.fq_name.lower() if t is not None else None for t in sources}
        if not approved or not source_fq or not source_fq <= approved:
            reasons.append("metric_source_out_of_scope")
        if not head_semantic.is_metric_visible(new_metric, head.default_groups):
            reasons.append("metric_not_visible_to_default_groups")
        if not _safe_metric_text(new_metric):
            reasons.append("unsafe_metric_text")
        if new_metric.executable:  # a new run_metric query surface is a human decision, never an automated one
            reasons.append("new_metric_executable")
    if base.source_status is not None and base.table_date_columns != head.table_date_columns:
        reasons.append("changed:source_status_date_columns")
    if new_metric is not None:
        for group_set in (None, *((g,) for g in estate_groups(base))):
            for metric in base.metrics:
                for alias in {metric.name, metric.display_name, *metric.synonyms}:
                    before = [m.metric_id for m in base_semantic.search_metrics(alias, group_set)][:1]
                    after = [m.metric_id for m in head_semantic.search_metrics(alias, group_set)][:1]
                    if before != after:
                        reasons.append("alias_shadowed")
                        break

    # Per-group visibility: head may add only the one authorized column or metric.
    extra_column = (target_fq, new_column.name.lower()) if new_column is not None else None
    extra_metric = new_metric.metric_id if new_metric is not None else None
    groups = estate_groups(base)
    for group_set in (*((g,) for g in groups), groups, ()):
        base_visible = {t.fq_name.lower() for t in base_engine.visible_tables(group_set)}
        head_visible = {t.fq_name.lower() for t in head_engine.visible_tables(group_set)}
        if not head_visible <= base_visible:
            reasons.append("visibility_regression:tables")
        for fq in head_visible & base_visible:
            before_allowed = {c.name.lower() for c in base_tables[fq].columns
                              if base_engine.can_access_column(group_set, base_tables[fq], c).allowed}
            after_allowed = {c.name.lower() for c in head_tables[fq].columns
                             if head_engine.can_access_column(group_set, head_tables[fq], c).allowed}
            gained = {(fq, name) for name in after_allowed - before_allowed}
            if gained - ({extra_column} if extra_column else set()):
                reasons.append("visibility_regression:columns")
        before_metrics = {m.metric_id for m in base.metrics if base_semantic.is_metric_visible(m, group_set)}
        after_metrics = {m.metric_id for m in head.metrics if head_semantic.is_metric_visible(m, group_set)}
        if after_metrics - before_metrics - ({extra_metric} if extra_metric else set()):
            reasons.append("visibility_regression:metrics")
    return list(dict.fromkeys(reasons))


def _shipped_diff(spec: dict[str, Any], base_dir: Path, head_dir: Path, head: GatewayConfig) -> list[str]:
    from refdesk.shipped import load_shipped

    try:
        before = load_shipped(base_dir / "shipped.yaml", missing_ok=True)
        after = load_shipped(head_dir / "shipped.yaml", missing_ok=True)
    except (OSError, ValueError):
        return ["shipped_invalid"]
    if after[:len(before)] != before:
        return ["shipped_prior_entries_changed"]
    added = after[len(before):]
    if len(added) > 1:
        return ["shipped_too_many_entries"]
    if not added:
        return ["shipped_entry_missing"]  # a passing change is announced through exactly one new entry
    try:
        (entry,) = map_shipped_entries(added, head.project_map)  # names head's tables, as the gateway reads them
    except ValueError:
        return ["shipped_invalid"]
    target = spec["target"]
    ok = entry.id == spec["cluster_key"] and entry.change_type == spec["change_type"]
    ok = ok and set(entry.feedback_ids) <= set(spec["feedback_ids"])
    tables = [_unique_table(head, name) for name in entry.tables]
    if any(t is None for t in tables):
        ok = False
    elif spec["change_type"] == "expose_existing_column":
        ok = ok and entry.column.lower() == target["column"].lower() and not entry.metric
        ok = ok and {t.short_name for t in tables} == {target["table"]}
    else:
        ok = ok and entry.metric == target["metric"] and not entry.column
        ok = ok and {t.short_name for t in tables} <= set(target["related_tables"])
    return [] if ok else ["shipped_entry_mismatch"]


def estate_layout(root: Path, commit: str, config_rel: str, *, label: str) -> tuple[str, str, dict[str, Any]]:
    """The repository-relative gateway and Stringline directories, and the gateway document at `commit`."""
    gateway_text = read_blob(root, commit, config_rel)
    if gateway_text is None:
        raise SpecCheckError(f"{config_rel} does not exist at the {label} commit.")
    try:
        gateway_doc = yaml.safe_load(gateway_text.decode("utf-8")) or {}
    except (ValueError, yaml.YAMLError):
        raise SpecCheckError(f"{config_rel} at the {label} commit is not valid YAML.") from None
    config_dir = posixpath.dirname(config_rel)
    if not isinstance(gateway_doc, dict):
        raise SpecCheckError(f"{config_rel} at the {label} commit must contain a mapping.")
    stringline = gateway_doc.get("stringline") or {}
    if not isinstance(stringline, dict):
        raise SpecCheckError("stringline must contain a mapping.")
    estate_value = stringline.get("estate_dir")
    if estate_value and (not isinstance(estate_value, str) or not estate_value.isprintable()):
        raise SpecCheckError("stringline.estate_dir must be a relative directory path.")
    estate_rel = _norm_rel(config_dir, estate_value) if estate_value else config_dir
    if estate_rel is None:
        raise SpecCheckError("stringline.estate_dir points outside the repository.")
    return config_dir, estate_rel, gateway_doc


def tree_paths(config_dir: str, estate_rel: str) -> list[str]:
    """The fewest repository paths that hold both directories (`[""]` for the whole tree)."""
    paths = sorted({config_dir, estate_rel})
    if "" in paths:
        return [""]
    if len(paths) == 2 and (paths[1] + "/").startswith(paths[0] + "/"):
        return [paths[0]]
    return paths


def check_spec_post(spec: Any, config_path: str | Path, *, base: str, head: str = "HEAD") -> list[str]:
    """Refusal reasons for the change between two commits; an empty list passes.

    Every input comes from immutable trees: the repository root (never a relative diff), commit ids resolved once,
    the full-repository diff with renames off, and both estates extracted with git archive and loaded from there.
    With `head` = HEAD the working tree must be clean. Raises SpecCheckError when it cannot evaluate.
    """
    try:
        spec = validate_spec(spec)
    except ValueError:
        return ["invalid_spec"]
    config_file = Path(config_path)
    config_file = config_file.parent.resolve() / config_file.name
    root = repo_root(config_file.parent)
    try:
        config_rel = config_file.relative_to(root).as_posix()
    except ValueError:
        raise SpecCheckError("--config is outside the git repository.") from None
    base_sha = resolve_commit(root, base)
    head_sha = resolve_commit(root, head)
    reasons: list[str] = []
    if head == "HEAD":
        status = git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=no",
                     "--ignore-submodules=none").stdout
        if status.strip(b"\0"):
            reasons.append("dirty_worktree")

    config_dir, estate_rel, _ = estate_layout(root, base_sha, config_rel, label="base")

    allowed: dict[str, str] = {}
    for item in spec["target"]["files"]:
        repo_path = _norm_rel(estate_rel, item["path"])
        if repo_path is None or not safe_estate_path(item["path"]):
            return ["unsafe_file_path"]
        allowed[repo_path] = item["action"]
    shipped_rel = _norm_rel(config_dir, "shipped.yaml") or "shipped.yaml"
    allowed.setdefault(shipped_rel, "shipped")
    allowed.setdefault(shipped_rel + ".lock", "lock")  # `shipped-add` creates it; it must stay empty

    statuses, modes = _diff_entries(root, base_sha, head_sha)
    if not statuses:
        reasons.append("no_change")
    for status, path in statuses:
        action = allowed.get(path)
        old_mode, new_mode = modes[path]
        if action is None:
            reasons.append("path_not_allowed")
        if status == "D":
            reasons.append("deletion")
        elif status == "T":
            reasons.append("type_change")
        elif status not in ("M", "A"):
            reasons.append("unsupported_change")
        if "120000" in (old_mode, new_mode):
            reasons.append("symlink")
        if "160000" in (old_mode, new_mode):
            reasons.append("gitlink")
        if status == "M" and (old_mode, new_mode) != (_FILE_MODE, _FILE_MODE):
            reasons.append("mode_change")
        if status == "A" and (old_mode, new_mode) != (_ZERO_MODE, _FILE_MODE):
            reasons.append("mode_change")
        if status == "A" and action == "edit":
            reasons.append("unexpected_new_file")
        if status == "M" and action == "create":
            reasons.append("expected_new_file")
        if action == "lock" and status in ("A", "M"):
            try:
                empty = read_blob(root, head_sha, path, max_bytes=0) == b""
            except SpecCheckError:
                empty = False
            if not empty:
                reasons.append("lock_file_not_empty")
    if reasons:
        return list(dict.fromkeys(reasons))

    paths = tree_paths(config_dir, estate_rel)
    with tempfile.TemporaryDirectory(prefix="refdesk-spec-check-") as tmp:
        trees: dict[str, Path] = {}
        for side, sha in (("base", base_sha), ("head", head_sha)):
            dest = Path(tmp) / side
            dest.mkdir()
            problems = extract_tree(root, sha, paths, dest)
            if problems:
                if side == "base":
                    raise SpecCheckError(f"The base tree cannot be checked: {problems[0]}.")
                return problems
            trees[side] = dest
        for _, path in statuses:
            if path.endswith((".yaml", ".yml")):
                try:
                    strict_yaml_load((trees["head"] / path).read_bytes().decode("utf-8"))
                except (UnicodeDecodeError, yaml.YAMLError):
                    reasons.append("strict_yaml_rejected")
        if reasons:
            return list(dict.fromkeys(reasons))
        # Both commits' configs from their files alone (`env={}`): environment overrides would apply to both.
        try:
            base_cfg = load_gateway_config(trees["base"] / config_rel, env={})
        except Exception as exc:
            raise SpecCheckError(f"The estate does not load at the base commit: {str(exc)[:200]}") from None
        try:
            head_cfg = load_gateway_config(trees["head"] / config_rel, env={})
        except Exception:
            return ["head_estate_does_not_load"]

        reasons.extend(_rederive(spec, base_cfg, probe_from_spec(spec)))
        target = None
        if spec["change_type"] == "expose_existing_column":
            target = _unique_table(base_cfg, spec["target"]["table"])
        reasons.extend(_semantic_diff(spec, base_cfg, head_cfg, target))
        shipped_dir = posixpath.dirname(shipped_rel)
        reasons.extend(_shipped_diff(spec, trees["base"] / shipped_dir, trees["head"] / shipped_dir, head_cfg))
    return list(dict.fromkeys(reasons))
