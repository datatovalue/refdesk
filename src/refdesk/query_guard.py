"""4-layer GoogleSQL safety, policy, and cost guard for BigQuery MCP.

Layer 1 — Lexer-aware `code_view()`:
  Blocks DDL/DML, scripts, temp UDFs, comment/quote tricks, non-ASCII outside literals,
  and calls to function families that bill outside `maximum_bytes_billed` or egress
  (`ML.*`, `AI.*`, `KEYS.*`, `AEAD.*`, `OBJ.*`, `VECTOR_SEARCH`, `EXTERNAL_QUERY`,
  `EXTERNAL_OBJECT_TRANSFORM`). Matching runs on the code view only, so string literals
  and comments never trigger it, and table aliases such as `ai` stay usable.

Layer 2 — Scope-aware BigQuery SQL AST analysis (`sqlglot`, dialect='bigquery'):
  Walks every SELECT scope (`sqlglot.optimizer.scope.traverse_scope`) and records, per real
  table: the columns referenced on it, whether it is read whole-row (`*`, `t.*`, bare `t`),
  and which columns have a constant top-level `AND` predicate in the WHERE of each scope
  that reads it. CTE and derived-table names are resolved per scope (case-insensitively, as
  BigQuery does), so a CTE cannot shadow a real table elsewhere in the query. A `JOIN ... USING`
  key is read on one table of each side of the join (a side with several tables is resolved in
  Layer 3 against their contracts); PIVOT/UNPIVOT inputs are read on the table they apply
  to and their output names are not its columns. Any table, SELECT, column or `*` the scope
  walk does not account for rejects the query (fail closed).

Layer 3 — Policy Engine authorization (Stringline Cedar or standalone YAML):
  Enforces per-group dataset AND column permissions before BigQuery is ever called.
  On contracted tables the contract is the column allowlist: uncontracted columns and
  whole-row reads are rejected, and the message lists the permitted columns. Tables that
  require a partition filter must be filtered on their partition column in every scope
  that reads them, against a constant (literals and stable date/time expressions; no
  subqueries or volatile functions). With `limits.max_partition_span_days` set, those filters
  must also provably bound the column on both sides to at most that many partition dates, both
  ends counted (fail closed when either bound cannot be evaluated). MONTH/QUARTER/YEAR steps on
  one exact DATE use BigQuery's calendar arithmetic; on anything else they take their extremes.
  `pin_current_date` turns `CURRENT_DATE` calls into DATE literals first, so a bound in a named
  time zone (`CURRENT_DATE('America/Los_Angeles')`) can be evaluated too (not when the query also
  reads CURRENT_TIMESTAMP, CURRENT_DATETIME or CURRENT_TIME, which keeps every clock unpinned).

Layer 4 — BigQuery Dry-Run validation:
  Enforces dataset containment and the cost ceiling on what BigQuery will actually read.
  Verifies `statement_type == 'SELECT'`, empty `referencedRoutines`, all `referenced_tables`
  within `allowed_datasets` (plus `authorized_view_upstream_datasets` when every table the
  SQL names directly is inside `allowed_datasets`; dry runs list the base tables behind a
  view, not the view), blocks wildcards & `INFORMATION_SCHEMA`, and enforces
  `bytes_processed <= limits.dry_run_cap` (`max_dry_run_bytes`, else `max_bytes_billed`).
"""
from __future__ import annotations

import calendar
import datetime
import decimal
import functools
import hashlib
import json
import re
import zoneinfo
from collections.abc import Container
from dataclasses import dataclass, field
from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.scope import Scope, traverse_scope, walk_in_scope
from sqlglot.tokens import Token, TokenType

from refdesk._metric_sql import metric_columns
from refdesk.config import (
    ColumnSpec,
    GatewayConfig,
    MetricSpec,
    TableSpec,
    canonical_type,
    dataset_key,
    is_flat_scalar_type,
    physical_key,
)
from refdesk.policy import PolicyEngine
from refdesk.telemetry import tool_visible

_NAME_PART_CHARS = 1024  # BigQuery allows up to 1,024 characters in a dataset or table name
TABLE_NAME = re.compile(rf"^[A-Za-z0-9_]{{1,{_NAME_PART_CHARS}}}$")
# The longest name `check_table_name` accepts: `project.dataset.table`, each part at most a TABLE_NAME.
MAX_TABLE_REF_CHARS = 3 * _NAME_PART_CHARS + 2
# GCP project IDs: 6-30 chars, lowercase letters, digits and hyphens, starting with a letter.
PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_METADATA_PREFIXES = ("INFORMATION_SCHEMA", "__TABLES")

_NAMESPACED_FUNCTION_FAMILIES = frozenset({"ML", "AI", "KEYS", "AEAD", "OBJ"})
# Functions that return who runs the query (the gateway's one service account) instead of warehouse data. Only
# calls count: a bare `current_user` is a column (see `_bare_current_user_as_column`).
_IDENTITY_FUNCTIONS = frozenset({"SESSION_USER", "SECURE_CONTEXT", "CURRENT_USER"})
_STANDALONE_BLOCKED_FUNCTIONS = frozenset({"VECTOR_SEARCH", "EXTERNAL_QUERY", "EXTERNAL_OBJECT_TRANSFORM"}) | _IDENTITY_FUNCTIONS
_BLOCKED_FUNCTIONS = re.compile(
    r"(?i)\b(?:(ML|AI|KEYS|AEAD|OBJ)\s*\.\s*[A-Za-z_][A-Za-z0-9_]*"
    r"|(VECTOR_SEARCH|EXTERNAL_QUERY|EXTERNAL_OBJECT_TRANSFORM|SESSION_USER|SECURE_CONTEXT|CURRENT_USER))\s*\("
)
# A BigQuery system variable (`@@project_id`, `@@session_id`, `@@script.job_id`): the job's environment, not data.
_SYSTEM_VARIABLE = re.compile(r"@\s*@")
# A named (`@start_date`, `@`p0``, `@1`) or positional (`?`) query parameter, on the view with strings, comments and
# quoted names blanked. Only run_metric's compiled queries carry any, with values the gateway binds; a run_query call
# has no way to bind one, so it is refused here rather than by BigQuery.
_QUERY_PARAMETER = re.compile(r"@\s*[A-Za-z0-9_]|\?")
_IDENT_CHAR = re.compile(r"[A-Za-z0-9_]")
_EOL = re.compile(r"[\r\n]")
_UNSAFE_CHAR = re.compile(r"[^\t\n\r\x20-\x7e]")

_COMPARISONS = (exp.EQ, exp.LT, exp.LTE, exp.GT, exp.GTE)
# Node types a constant partition bound may consist of (see `_is_constant`).
_CONSTANT_NODES = frozenset(
    {
        exp.Literal, exp.Boolean, exp.Null, exp.Paren, exp.Neg, exp.Add, exp.Sub, exp.Mul, exp.Div,
        exp.Interval, exp.Cast, exp.TryCast, exp.DataType, exp.DataTypeParam,
        exp.CurrentDate, exp.CurrentTimestamp, exp.CurrentDatetime,
        exp.Date, exp.DateFromParts,                                   # DATE(...)
        exp.Timestamp,                                                 # TIMESTAMP(...)
        exp.Datetime, exp.TsOrDsToDatetime, exp.TimestampFromParts,   # DATETIME(...)
        exp.DateAdd, exp.DateSub, exp.TimestampAdd, exp.TimestampSub,
        exp.DateTrunc, exp.TimestampTrunc, exp.LastDay,
        exp.StrToDate, exp.StrToTime,                                  # PARSE_DATE, PARSE_TIMESTAMP
    }
)
_ALIAS_CLAUSES = ("order", "group", "having", "qualify")
_MAX_LISTED_COLUMNS = 100  # bounds rejection messages for very wide contracts
# Clock functions other than CURRENT_DATE. BigQuery evaluates every clock function of a statement at one instant.
_OTHER_CLOCK_NODES = (exp.CurrentDatetime, exp.CurrentTime, exp.CurrentTimestamp)
_OTHER_CLOCK_NAMES = frozenset({"CURRENT_DATETIME", "CURRENT_TIME", "CURRENT_TIMESTAMP"})
# Expressions that can return another value each time the same SQL runs (`exp.Uuid` is GENERATE_UUID). A pinned
# CURRENT_DATE is a DATE literal by the time Layer 2 sees it, so only unpinned calls count. Identity functions
# (SESSION_USER, ...) never get this far: `_reject_blocked_calls` refuses them first.
_VOLATILE_NODES = (exp.CurrentDate, *_OTHER_CLOCK_NODES, exp.Rand, exp.Uuid)
_VOLATILE_NAMES = _OTHER_CLOCK_NAMES | {"CURRENT_DATE", "RAND", "GENERATE_UUID"}

TableKey = tuple[str, str, str]  # (project, dataset, table) as written, defaults applied


class QueryRejected(ValueError):
    """The query violated a gateway rule; message is safe to show to the model.

    `log_reason` replaces the message in telemetry when raw SQL logging is off: set it wherever the message quotes
    the caller's SQL (parser excerpts, SQL fragments), which can carry literals such as an email address.
    """

    def __init__(
        self,
        message: str,
        error_class: str = "other",
        policy_rule: str | None = None,
        denied_resource: str | None = None,
        *,
        log_reason: str | None = None,
    ):
        super().__init__(message)
        self.error_class = error_class
        self.policy_rule = policy_rule
        self.denied_resource = denied_resource
        self.log_reason = log_reason

    @property
    def telemetry_reason(self) -> str:
        """The message without any quoted SQL: what telemetry records when `log_refused_sql` is off."""
        return self.log_reason if self.log_reason is not None else str(self)


@dataclass(frozen=True)
class TableRead:
    """One real table read directly by one SELECT scope."""

    table: TableKey
    predicates: tuple[tuple[str, exp.Expr], ...]  # (lowercased column, predicate) per constant top-level AND predicate of that scope's WHERE

    @property
    def filtered_columns(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(column for column, _ in self.predicates))


@dataclass(frozen=True)
class ConditionalRef:
    """A name that may resolve to `table` through a correlated subquery, or that may be a column of it.

    Layer 3 ignores it when `unless_table` is contracted and has a column called `name`
    (BigQuery resolves the name there first). Otherwise a whole-row ref is treated as `*`
    on `table`, and a column ref is checked against the caller's restricted columns. A
    correlated column ref (`unless_table` set) is also checked against `table`'s contract;
    SELECT-list aliases and PIVOT/UNPIVOT output names (`unless_table` None) are not.
    """

    table: TableKey
    name: str
    whole_row: bool
    unless_table: TableKey | None = None


@dataclass(frozen=True)
class UsingSide:
    """One side of a `JOIN ... USING (key)` that holds real table(s); exactly one source supplies `key`.

    BigQuery rejects a USING key that is ambiguous on either side, so Layer 3 charges `key` to the
    tables whose contract declares it (plus schema-less tables) when at least one real table or
    derived/CTE operand on the side supplies it, and to every table on the side otherwise.
    """

    key: str
    tables: tuple[TableKey, ...]
    derived_provides_key: bool = False


@dataclass(frozen=True)
class AstFacts:
    direct_tables: tuple[TableKey, ...]                 # real tables, query order, deduplicated
    referenced_columns: tuple[str, ...]                 # lowercased column names across all tables
    has_select_star: bool                               # some real table is read with `*` or whole-row
    has_date_filter: bool                               # some table read has a constant WHERE predicate
    table_columns: dict[TableKey, tuple[str, ...]]      # columns referenced on each real table
    star_tables: tuple[TableKey, ...]                   # real tables read with `*`, `t.*` or whole-row `t`
    table_reads: tuple[TableRead, ...]                  # one entry per (scope, real table) read
    conditional_refs: tuple[ConditionalRef, ...]        # possible correlated / alias-shadowed references
    using_sides: tuple[UsingSide, ...] = ()             # multi-table USING sides; resolved against contracts in Layer 3
    qualified_sql: str | None = None                    # set only when 2-part table refs need explicit data_project catalog
    has_volatile_expression: bool = False               # CURRENT_TIMESTAMP, RAND, GENERATE_UUID, unpinned CURRENT_DATE, ...


@dataclass(frozen=True)
class DryRunFacts:
    statement_type: str | None
    referenced_tables: list[tuple[str, str, str]]       # (project, dataset, table)
    referenced_routines: list[str]
    bytes_processed: int
    # The result's columns as the dry run reports them, (name, type, mode); None when it reported no schema. Read only
    # under `bigquery.strict_flat_schema`, which refuses a result it cannot confirm is flat.
    output_fields: tuple[tuple[str, str, str], ...] | None = None


def dry_run_output_fields(schema: object) -> tuple[tuple[str, str, str], ...] | None:
    """A job's result schema (a dry run's `QueryJob.schema`, an executed job's `RowIterator.schema`) as
    DryRunFacts.output_fields; None when it has none."""
    if not schema:
        return None
    return tuple(
        (str(getattr(f, "name", "")), str(getattr(f, "field_type", "") or ""), str(getattr(f, "mode", "") or "NULLABLE"))
        for f in schema  # type: ignore[attr-defined]
    )


def _check_chars(segment: str, where: str) -> None:
    if _UNSAFE_CHAR.search(segment):
        raise QueryRejected(
            f"Non-ASCII or control characters are not allowed in {where}; put non-ASCII text inside string literals.",
            error_class="syntax_error",
        )


def code_view(sql: str, max_chars: int = 100_000, *, blank_names: bool = False) -> str:
    """GoogleSQL lexer view: comments -> space, string/bytes literals -> '', backticks unquoted. `blank_names`: each
    backtick-quoted name -> `_`, so only what is SQL syntax is left (an `@` inside a quoted alias is no parameter)."""
    if len(sql) > max_chars:
        raise QueryRejected(f"The query is longer than {max_chars:,} characters.", error_class="syntax_error")

    out: list[str] = []
    i, n = 0, len(sql)
    prev_was_literal = False

    while i < n:
        c = sql[i]
        if sql.startswith("--", i) or c == "#":
            m = _EOL.search(sql, i)
            j = m.start() if m else n
            _check_chars(sql[i:j], "comments")
            out.append(" ")
            i = j
            prev_was_literal = False
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            if j == -1:
                raise QueryRejected("Unterminated /* comment.", error_class="syntax_error")
            _check_chars(re.sub(r"[^\x00-\x7f]", " ", sql[i:j]), "comments")
            out.append(" ")
            i = j + 2
            prev_was_literal = False
        elif c == "`":
            j = sql.find("`", i + 1)
            if j == -1:
                raise QueryRejected("Unterminated backtick-quoted name.", error_class="syntax_error")
            name = sql[i + 1 : j]
            if "\\" in name or "\n" in name or "\r" in name:
                raise QueryRejected("Backslashes and line breaks are not allowed in backtick-quoted names.", error_class="syntax_error")
            _check_chars(name, "backtick-quoted names")
            out.append(" _ " if blank_names else f" {name} ")
            i = j + 1
            prev_was_literal = False
        elif c in ("'", '"') or (
            c in "rRbB"
            and i + 1 < n
            and (
                sql[i + 1] in ("'", '"')
                or (sql[i + 1] in "rRbB" and sql[i + 1].lower() != c.lower() and i + 2 < n and sql[i + 2] in ("'", '"'))
            )
            and (i == 0 or not _IDENT_CHAR.match(sql[i - 1]))
        ):
            if prev_was_literal:
                raise QueryRejected("Adjacent string literals without whitespace are not allowed.", error_class="syntax_error")
            prefix_end = i
            is_raw = False
            while prefix_end < n and sql[prefix_end] in "rRbB":
                if sql[prefix_end] in "rR":
                    is_raw = True
                prefix_end += 1
            q = sql[prefix_end]
            triple = sql.startswith(q * 3, prefix_end)
            delim = q * 3 if triple else q
            j = prefix_end + len(delim)
            closed = False
            while j < n:
                if sql.startswith(delim, j):
                    j += len(delim)
                    closed = True
                    break
                if sql[j] == "\\":
                    if is_raw and j + 1 < n and sql[j + 1] == q:
                        raise QueryRejected("Raw string with backslash before quote is not allowed.", error_class="syntax_error")
                    j += 2
                    continue
                if not triple and sql[j] in ("\n", "\r"):
                    raise QueryRejected("Unterminated string literal.", error_class="syntax_error")
                j += 1
            if not closed:
                raise QueryRejected("Unterminated string literal.", error_class="syntax_error")
            out.append(" '' ")
            i = j
            prev_was_literal = True
        else:
            _check_chars(c, "SQL")
            out.append(c)
            i += 1
            if not c.isspace():
                prev_was_literal = False

    return "".join(out)


def _blocked_function_error(name: str) -> QueryRejected:
    if name in _IDENTITY_FUNCTIONS:
        return QueryRejected(
            f"`{name}()` is not allowed: it returns the identity running the query, not warehouse data.",
            error_class="blocked_function",
        )
    return QueryRejected(
        f"`{name}` functions are not allowed; use plain SQL over approved tables.",
        error_class="blocked_function",
    )


def _system_variable_error() -> QueryRejected:
    return QueryRejected(
        "System variables (`@@project_id`, `@@session_id`, ...) are not allowed: they describe the job, not warehouse "
        "data.",
        error_class="blocked_function",
    )


def _query_parameter_error() -> QueryRejected:
    return QueryRejected(
        "Query parameters (`@name`, `?`) are not allowed: write the values into the query.",
        error_class="unsupported_construct",
    )


def check_sql_text(sql: str, max_chars: int = 100_000, *, allow_parameters: bool = False) -> str:
    """Layer 1 text/lexer check. Returns `code_view` for downstream fingerprinting. `allow_parameters`: run_metric's
    compiled query, whose `@p0`, `@p1`, ... the gateway binds."""
    if not (sql or "").strip():
        raise QueryRejected("SQL cannot be empty.", error_class="non_select")
    code = code_view(sql, max_chars=max_chars)
    if not re.match(r"(?i)[\s(]*(select|with)\b", code):
        raise QueryRejected(
            "Only a single SELECT statement (optionally starting with WITH) is allowed; no DDL, DML, CREATE or DECLARE.",
            error_class="non_select",
        )
    blocked = _BLOCKED_FUNCTIONS.search(code)
    if blocked:
        raise _blocked_function_error((blocked.group(1) or blocked.group(2)).upper())
    # `@` and `?` are syntax only outside quoted names: `amount@source` in backticks is an alias, not a parameter.
    syntax = code_view(sql, max_chars=max_chars, blank_names=True)
    if _SYSTEM_VARIABLE.search(syntax):
        raise _system_variable_error()
    if not allow_parameters and _QUERY_PARAMETER.search(syntax):
        raise _query_parameter_error()
    return code


# ---------------------------------------------------------------------------
# Layer 2
# ---------------------------------------------------------------------------


def _unsupported(message: str, *, log_reason: str | None = None) -> QueryRejected:
    """`log_reason` is the message without SQL text, for messages that quote the caller's SQL."""
    suffix = " Use plain SELECT ... FROM ... over approved tables."
    return QueryRejected(
        f"Unsupported SQL construct: {message}{suffix}",
        error_class="unsupported_construct",
        log_reason=None if log_reason is None else f"Unsupported SQL construct: {log_reason}{suffix}",
    )


def _dotted_names(node: exp.Expr) -> list[str]:
    if isinstance(node, exp.Dot):
        return _dotted_names(node.this) + _dotted_names(node.expression)
    if isinstance(node, (exp.Column, exp.Table)):
        return [p.name for p in node.parts]
    return [node.name] if isinstance(node, (exp.Identifier, exp.Var)) else []


def _bare_current_user_as_column(tree: exp.Expr) -> None:
    """GoogleSQL has no niladic CURRENT_USER, so a bare `current_user` is a column, but sqlglot parses it as the
    function. A call written with parentheses carries its source position and a bare name does not (as with
    CURRENT_DATE in `pin_current_date`), so only the bare ones become columns again: the contract, policy and
    partition checks then see them, and SQL regenerated from the tree keeps a column there."""
    for node in list(tree.find_all(exp.CurrentUser)):
        if "start" not in node.meta:
            node.replace(exp.column(exp.to_identifier("current_user", quoted=True)))


def _reject_blocked_calls(tree: exp.Expr, allow_parameters: bool = False) -> None:
    """Independent AST check for the Layer 1 function families, system variables and (unless `allow_parameters`)
    query parameters, plus table-valued functions."""
    for node in tree.walk():
        if isinstance(node, exp.Parameter) and isinstance(node.this, exp.Parameter):  # `@@name`
            raise _system_variable_error()
        if isinstance(node, (exp.Parameter, exp.Placeholder)) and not allow_parameters:  # `@name`, `?`
            raise _query_parameter_error()
        if isinstance(node, exp.Dot) and isinstance(node.expression, exp.Func):
            for part in _dotted_names(node.this):
                if part.upper() in _NAMESPACED_FUNCTION_FAMILIES:
                    raise _blocked_function_error(part.upper())
        elif isinstance(node, exp.Table) and isinstance(node.this, exp.Func):
            for part in (node.args.get("catalog"), node.args.get("db")):
                if part is not None and part.name.upper() in _NAMESPACED_FUNCTION_FAMILIES:
                    raise _blocked_function_error(part.name.upper())
        elif isinstance(node, exp.Func):
            name = (node.name if isinstance(node, exp.Anonymous) else node.sql_name()).upper()
            if name in _STANDALONE_BLOCKED_FUNCTIONS:
                raise _blocked_function_error(name)
            if "." in name and name.split(".")[0] in _NAMESPACED_FUNCTION_FAMILIES:  # quoted `ML.PREDICT`(...)
                raise _blocked_function_error(name.split(".")[0])
            if isinstance(node.parent, exp.Table) and node.parent.this is node:
                raise QueryRejected(
                    "Table-valued functions are not allowed; query approved tables directly.",
                    error_class="blocked_function",
                )


def _contains_call(tree: exp.Expr, nodes: tuple[type[exp.Expr], ...], names: frozenset[str]) -> bool:
    """Whether `tree` holds one of `nodes`, or a function sqlglot did not parse (`exp.Anonymous`) named in `names`."""
    return any(
        isinstance(node, nodes) or (isinstance(node, exp.Anonymous) and node.name.upper() in names)
        for node in tree.walk()
    )


@dataclass(frozen=True)
class _RealTable:
    node: exp.Table
    key: TableKey
    names: frozenset[str]  # lowercased range-variable names: alias, table name and PIVOT/UNPIVOT alias
    generated: frozenset[str] = frozenset()  # lowercased PIVOT/UNPIVOT output names; not stored columns


@dataclass(frozen=True)
class _FromClause:
    reals: tuple[_RealTable, ...] = ()
    others: dict[str, frozenset[str] | None] = field(default_factory=dict)  # CTE / derived / UNNEST range var -> output columns (None = unknown)
    # `USING` key -> (real tables on that side, whether a derived/CTE operand on that side explicitly outputs `key`)
    using: dict[str, tuple[tuple[tuple[_RealTable, ...], bool], ...]] = field(default_factory=dict)


_EMPTY_FROM = _FromClause()


def _query_output_columns(query: exp.Expr, alias_columns: list[str]) -> frozenset[str] | None:
    if alias_columns:
        return frozenset(c.lower() for c in alias_columns)
    while isinstance(query, (exp.Subquery, exp.SetOperation)):
        query = query.this
    if not isinstance(query, exp.Select) or query.args.get("kind"):
        return None
    names = query.named_selects
    if any("*" in n for n in names):
        return None
    return frozenset(n.lower() for n in names if n)


def _source_alias(node: exp.Expr) -> str:
    alias = node.args.get("alias")
    if node.alias:
        return node.alias
    if isinstance(alias, exp.TableAlias) and len(alias.columns) == 1:
        return alias.columns[0].name
    return ""


def _from_nodes(select: exp.Select) -> list[exp.Expr]:
    """FROM/JOIN items of one SELECT, with parenthesized join groups `(a JOIN b ...)` flattened."""
    from_ = select.args.get("from_")
    pending: list[exp.Expr] = ([from_.this] if from_ else []) + [j.this for j in select.args.get("joins") or []]
    items: list[exp.Expr] = []
    i = 0
    while i < len(pending):
        node = pending[i]
        i += 1
        pending.extend(j.this for j in node.args.get("joins") or [])
        if _is_join_group(node):
            if node.args.get("pivots"):
                raise _unsupported("PIVOT or UNPIVOT on a parenthesized join.")
            pending.append(node.this)
        else:
            items.append(node)
    return items


def _is_join_group(node: exp.Expr) -> bool:
    """`(a JOIN b ...)`: parentheses around FROM items, not a derived table."""
    return isinstance(node, exp.Subquery) and not node.alias and not isinstance(node.this, (exp.Select, exp.SetOperation))


def _using_sides(select: exp.Select) -> dict[str, list[list[exp.Expr]]]:
    """`USING` key -> both sides of every join on it: the items left of its JOIN in that join chain, and the right item(s)."""
    keys: dict[str, list[list[exp.Expr]]] = {}

    def chain(left: list[exp.Expr], joins: list[exp.Join]) -> list[exp.Expr]:
        for join in joins:
            right = side(join.this)
            for ident in join.args.get("using") or []:
                keys.setdefault(ident.name.lower(), []).extend((list(left), list(right)))
            left = [*left, *right]
        return left

    def side(node: exp.Expr) -> list[exp.Expr]:
        return chain(side(node.this) if _is_join_group(node) else [node], list(node.args.get("joins") or []))

    from_ = select.args.get("from_")
    if from_ is not None:
        chain(side(from_.this), list(select.args.get("joins") or []))
    return keys


def _pivot_outputs(item: exp.Expr) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Lowercased (output names, aliases, input names) of the PIVOT/UNPIVOT operators applied to one FROM item.

    UNPIVOT creates its value and name columns; PIVOT creates the columns sqlglot names in `columns`
    (e.g. `total_Q1`). Input names are every name part of every column the operators read.
    """
    generated: set[str] = set()
    aliases: set[str] = set()
    inputs: set[str] = set()
    for pivot in item.args.get("pivots") or []:
        if pivot.find(exp.Select, exp.SetOperation, exp.Subquery):
            raise _unsupported("subqueries inside PIVOT or UNPIVOT.")
        if pivot.args.get("unpivot"):
            outputs = [*pivot.expressions, *(f.this for f in pivot.args.get("fields") or [])]
        else:
            outputs = list(pivot.args.get("columns") or [])
        for node in outputs:
            for ident in node.expressions if isinstance(node, exp.Tuple) else [node]:
                if ident.name:
                    generated.add(ident.name.lower())
        inputs.update(p.name.lower() for col in pivot.find_all(exp.Column) for p in col.parts)
        if pivot.alias:
            aliases.add(pivot.alias.lower())
    return frozenset(generated), frozenset(aliases), frozenset(inputs)


def _conjuncts(node: exp.Expr) -> list[exp.Expr]:
    """Top-level AND conjuncts; never descends into OR / NOT."""
    out: list[exp.Expr] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        while isinstance(cur, exp.Paren):
            cur = cur.this
        if isinstance(cur, exp.And):
            stack.extend((cur.expression, cur.this))
        else:
            out.append(cur)
    return out


def _partition_operand(node: exp.Expr | None) -> exp.Column | None:
    """`P`, `DATE(P)`, `TIMESTAMP(P)` or `CAST(P AS DATE)` -> the column `P`."""
    while isinstance(node, exp.Paren):
        node = node.this
    if isinstance(node, (exp.Date, exp.Timestamp)) or (
        isinstance(node, exp.Cast) and node.to.is_type(exp.DataType.Type.DATE)
    ):
        node = node.this
    if isinstance(node, exp.Column) and not isinstance(node.this, exp.Star) and len(node.parts) <= 2:
        return node
    return None


def _is_constant(node: object) -> bool:
    """A partition bound fixed before BigQuery reads a row: literals, casts, intervals, the stable date/time
    functions in `_CONSTANT_NODES` and arithmetic over them. Columns, subqueries, parameters and every other
    function (`RAND`, `GENERATE_UUID`, `ERROR`, ...) are not."""
    if isinstance(node, list):
        return bool(node) and all(_is_constant(v) for v in node)
    if isinstance(node, exp.Var):  # date part keyword: `INTERVAL 1 DAY`, `DATE_TRUNC(d, MONTH)`
        return node.arg_key == "unit"
    # Exact types, so a subclass of a listed node is not trusted by inheritance.
    return type(node) in _CONSTANT_NODES and all(_is_constant(child) for child in node.iter_expressions())


def _constant_predicate_column(pred: exp.Expr) -> exp.Column | None:
    if isinstance(pred, _COMPARISONS):
        for col_side, other in ((pred.this, pred.expression), (pred.expression, pred.this)):
            col = _partition_operand(col_side)
            if col is not None and _is_constant(other):
                return col
        return None
    if isinstance(pred, exp.Between):
        col = _partition_operand(pred.this)
        if col is not None and _is_constant(pred.args.get("low")) and _is_constant(pred.args.get("high")):
            return col
        return None
    if isinstance(pred, exp.In):
        col = _partition_operand(pred.this)
        values = [v for k, v in pred.args.items() if k != "this" and v is not None and not isinstance(v, bool)]
        if col is not None and values and all(_is_constant(v) for v in values):
            return col
    return None


class _Analyzer:
    def __init__(self, tree: exp.Expr, scopes: list[Scope], default_project: str, default_dataset: str):
        self.tree = tree
        self.scopes = scopes
        self.default_project = default_project
        self.default_dataset = default_dataset
        self.from_clauses: dict[int, _FromClause] = {}
        self.table_columns: dict[TableKey, dict[str, None]] = {}
        self.star_tables: dict[TableKey, None] = {}
        self.conditional: dict[ConditionalRef, None] = {}
        self.using_sides: dict[UsingSide, None] = {}
        self.reads: list[TableRead] = []
        # Column read by a PIVOT/UNPIVOT -> (its FROM item: a real table, or that item's output columns, None =
        # unknown; the item's range-variable names)
        self.pivot_inputs: dict[int, tuple[_RealTable | frozenset[str] | None, frozenset[str]]] = {}

    # -- tables -------------------------------------------------------------

    def _table_key(self, table: exp.Table) -> TableKey:
        parts = [s for p in table.parts for s in p.name.split(".")]
        if not parts or any(not p for p in parts):
            raise _unsupported(f"malformed table name `{table.sql(dialect='bigquery')}`.",
                               log_reason="malformed table name.")
        if len(parts) == 1:
            return (self.default_project, self.default_dataset, parts[0])
        if len(parts) == 2:
            return (self.default_project, parts[0], parts[1])
        # 4+ parts (e.g. `proj.ds.INFORMATION_SCHEMA.TABLES`) keep a dotted table name; Layer 3 rejects it.
        return (parts[0], parts[1], ".".join(parts[2:]))

    def _from_clause(self, scope: Scope, accounted: set[int]) -> _FromClause:
        select = scope.expression
        if not isinstance(select, exp.Select):
            return _EMPTY_FROM
        items = _from_nodes(select)
        real_ids = {id(v) for v in scope.sources.values() if isinstance(v, exp.Table)}
        # CTE names are case-insensitive; inner WITH clauses come later in `cte_sources` and shadow outer ones.
        ctes = {name.lower(): source for name, source in scope.cte_sources.items()}
        reals: list[_RealTable] = []
        others: dict[str, frozenset[str] | None] = {}
        derived_outputs: dict[int, frozenset[str] | None] = {}
        for item in items:
            generated, pivot_aliases, pivot_inputs = _pivot_outputs(item)
            source: _RealTable | frozenset[str] | None = None  # what the item's PIVOT/UNPIVOT reads
            names = {_source_alias(item).lower()}
            if isinstance(item, exp.Table):
                if not isinstance(item.this, (exp.Identifier, exp.Dot)):
                    raise _unsupported(f"`{item.sql(dialect='bigquery')}` is not a plain table name.",
                                       log_reason="a FROM item is not a plain table name.")
                names = {item.alias_or_name.lower()}
                if not item.args.get("db") and item.name.lower() in ctes:
                    cte_scope = ctes[item.name.lower()]
                    if not isinstance(cte_scope, Scope):
                        raise _unsupported(f"CTE reference `{item.name}` could not be resolved.")
                    source = _query_output_columns(cte_scope.expression, [])
                elif id(item) in real_ids:
                    real_names = frozenset({*names, item.name.lower(), *pivot_aliases})
                    source = _RealTable(item, self._table_key(item), real_names, generated)
                    reals.append(source)
                else:
                    raise _unsupported(f"table `{item.sql(dialect='bigquery')}` could not be resolved in its scope.",
                                       log_reason="a table could not be resolved in its scope.")
                accounted.add(id(item))
            elif isinstance(item, exp.Subquery):
                source = _query_output_columns(item.this, item.alias_column_names)
            elif not isinstance(item, exp.Unnest):
                raise _unsupported(f"`{type(item).__name__}` in FROM is not supported.")
            names |= pivot_aliases
            if not isinstance(source, _RealTable):
                # A PIVOT/UNPIVOT replaces the columns it reads with the ones it creates.
                outputs = source if source is None or not item.args.get("pivots") else (source - pivot_inputs) | generated
                others.update(dict.fromkeys(names, outputs))
                derived_outputs[id(item)] = outputs
            offset = item.args.get("offset") if isinstance(item, exp.Unnest) else None
            if isinstance(offset, exp.Expr):
                others[offset.name.lower()] = frozenset()
            input_names = source.names if isinstance(source, _RealTable) else frozenset(names)
            for pivot in item.args.get("pivots") or []:
                for col in pivot.find_all(exp.Column):
                    self.pivot_inputs[id(col)] = (source, input_names)
        participants = {id(r.node): r for r in reals}
        using: dict[str, tuple[tuple[tuple[_RealTable, ...], bool], ...]] = {}
        for key, sides in _using_sides(select).items():
            resolved_sides: list[tuple[tuple[_RealTable, ...], bool]] = []
            for s in sides:
                side_reals = tuple({id(n): participants[id(n)] for n in s if id(n) in participants}.values())
                if not side_reals:
                    continue
                derived_provides = any(
                    (outputs := derived_outputs.get(id(n))) is not None and key in outputs
                    for n in s
                    if id(n) not in participants
                )
                resolved_sides.append((side_reals, derived_provides))
            using[key] = tuple(resolved_sides)
        return _FromClause(reals=tuple(reals), others=others, using=using)

    def _clause(self, scope: Scope | None) -> _FromClause:
        return self.from_clauses.get(id(scope), _EMPTY_FROM) if scope is not None else _EMPTY_FROM

    # -- recording ----------------------------------------------------------

    def _add_column(self, real: _RealTable, name: str) -> None:
        if name.lower() in real.generated:  # a PIVOT/UNPIVOT output: checked like a SELECT alias
            self._add_conditional(real, name.lower(), whole_row=False, unless=None)
            return
        self.table_columns.setdefault(real.key, {})[name.lower()] = None

    def _add_star(self, real: _RealTable) -> None:
        self.star_tables[real.key] = None

    def _add_conditional(self, real: _RealTable, name: str, whole_row: bool, unless: _RealTable | None) -> None:
        if not whole_row and name in real.generated:
            unless = None  # resolves to a PIVOT/UNPIVOT output, never to a stored column of `real`
        self.conditional[ConditionalRef(real.key, name, whole_row, unless.key if unless else None)] = None

    # -- name resolution ----------------------------------------------------

    def _range_var(self, scope: Scope, name: str) -> tuple[_RealTable, ...] | None:
        """Nearest FROM item named `name`: its real tables, () for a CTE/derived/UNNEST source, None if absent."""
        key = name.lower()
        cur: Scope | None = scope
        while cur is not None:
            clause = self._clause(cur)
            reals = tuple(r for r in clause.reals if key in r.names)
            if reals:
                return reals
            if key in clause.others:
                return ()
            cur = cur.parent
        return None

    def _is_select_alias_ref(self, scope: Scope, col: exp.Column, name: str) -> bool:
        select = scope.expression
        if not isinstance(select, exp.Select) or name not in {n.lower() for n in select.named_selects}:
            return False
        node: exp.Expr = col
        while node.parent is not None and node.parent is not select:
            if isinstance(node.parent, exp.AggFunc):
                return False
            node = node.parent
        return node.parent is select and node.arg_key in _ALIAS_CLAUSES

    def _resolve_name(self, scope: Scope, col: exp.Column, name: str, whole_row: bool) -> None:
        """Resolve an unqualified name (or the leftmost part of a struct path) the way BigQuery does, fail closed."""
        if self._is_select_alias_ref(scope, col, name):
            for real in self._clause(scope).reals:
                self._add_conditional(real, name, whole_row=False, unless=None)
            return

        cur: Scope | None = scope
        while cur is not None:
            clause = self._clause(cur)
            others = clause.others
            if whole_row:
                reals = [r for r in clause.reals if name in r.names]
                if reals:
                    for real in reals:
                        self._add_star(real)
                    return
                if name in others:
                    return
            if name in clause.using:
                return  # the merged USING column: `run` records its read on each join side
            if any(cols is not None and name in cols for cols in others.values()):
                return
            if len(clause.reals) >= 2:
                aliases = ", ".join(f"`{r.node.alias_or_name}`" for r in clause.reals)
                raise QueryRejected(
                    f"Qualify column names with table aliases when joining multiple tables: `{name}` could come from {aliases}.",
                    error_class="unqualified_column",
                )
            if len(clause.reals) == 1:
                nearest = clause.reals[0]
                self._add_column(nearest, name)
                if name not in nearest.generated:
                    self._add_correlated_candidates(cur.parent, name, whole_row, nearest)
                return
            cur = cur.parent

    def _add_correlated_candidates(self, scope: Scope | None, name: str, whole_row: bool, nearest: _RealTable) -> None:
        """Outer tables `name` would resolve to if `nearest` has no such column (e.g. schema-less tables)."""
        cur = scope
        while cur is not None:
            clause = self._clause(cur)
            if whole_row:
                reals = [r for r in clause.reals if name in r.names]
                if reals:
                    for real in reals:
                        self._add_conditional(real, name, whole_row=True, unless=nearest)
                    return
                if name in clause.others:
                    return
            for real in clause.reals:
                self._add_conditional(real, name, whole_row=False, unless=nearest)
            cur = cur.parent

    def _column(self, scope: Scope, col: exp.Column) -> None:
        parts = [p.name for p in col.parts]
        if isinstance(col.this, exp.Star):  # `t.*` or `struct_col.*`
            qualifier = parts[:-1]
            target = self._range_var(scope, qualifier[0])
            if target is None:
                self._resolve_name(scope, col, qualifier[0].lower(), whole_row=False)
            for real in target or ():
                if len(qualifier) == 1:
                    self._add_star(real)
                else:
                    self._add_column(real, qualifier[1])
            return
        if len(parts) == 1:
            self._resolve_name(scope, col, parts[0].lower(), whole_row=True)
            return
        target = self._range_var(scope, parts[0])
        if target is None:  # `struct_col.field`
            self._resolve_name(scope, col, parts[0].lower(), whole_row=False)
        for real in target or ():
            self._add_column(real, parts[1])

    def _pivot_input(self, scope: Scope, col: exp.Column, source: _RealTable | frozenset[str] | None, names: frozenset[str]) -> None:
        """A column a PIVOT/UNPIVOT reads from the FROM item it is applied to."""
        if isinstance(col.this, exp.Star):
            raise _unsupported("`*` inside PIVOT or UNPIVOT.")
        parts = [p.name.lower() for p in col.parts]
        name = parts[1] if len(parts) > 1 and parts[0] in names else parts[0]
        if isinstance(source, _RealTable):
            # A stored column even when an output shares its name, so it is never treated as a generated name.
            self.table_columns.setdefault(source.key, {})[name] = None
            self._add_correlated_candidates(scope.parent, name, whole_row=False, nearest=source)
        elif source is None or name not in source:
            self._column(scope, col)  # not a known column of the item: resolve it as usual (fail closed)

    def _star(self, scope: Scope, star: exp.Star) -> None:
        if isinstance(star.parent, (exp.Count, exp.Column, exp.Dot)):
            return  # COUNT(*) reads no columns; `t.*` is handled with its Column; `expr.*` expands a value
        for real in self._clause(scope).reals:
            self._add_star(real)

    # -- partition predicates -------------------------------------------------

    def _record_reads(self, scope: Scope) -> None:
        clause = self._clause(scope)
        if not clause.reals:
            return
        predicates: dict[int, list[tuple[str, exp.Expr]]] = {id(r.node): [] for r in clause.reals}
        where = scope.expression.args.get("where")
        for pred in _conjuncts(where.this) if where is not None else []:
            col = _constant_predicate_column(pred)
            if col is None:
                continue
            parts = [p.name.lower() for p in col.parts]
            if len(parts) == 1:
                targets = clause.reals if len(clause.reals) == 1 else ()
            else:
                targets = tuple(r for r in clause.reals if parts[0] in r.names)
            for real in targets:
                if parts[-1] not in real.generated:  # a PIVOT/UNPIVOT output does not bound the partition
                    predicates[id(real.node)].append((parts[-1], pred))
        for real in clause.reals:
            self.reads.append(TableRead(real.key, tuple(predicates[id(real.node)])))

    # -- driver -------------------------------------------------------------

    def run(self) -> AstFacts:
        for with_ in self.tree.find_all(exp.With):  # CTE lookup is case-insensitive, so names must be too
            cte_names = [cte.alias_or_name.lower() for cte in with_.expressions]
            if len(set(cte_names)) != len(cte_names):
                raise _unsupported("duplicate CTE names in one WITH clause (CTE names are case-insensitive).")

        accounted_tables: set[int] = set()
        scope_selects: set[int] = set()
        for scope in self.scopes:
            if isinstance(scope.expression, exp.Select):
                if id(scope.expression) in scope_selects:
                    raise _unsupported("a SELECT was scoped twice.")
                scope_selects.add(id(scope.expression))
            self.from_clauses[id(scope)] = self._from_clause(scope, accounted_tables)

        # Fail closed: every table and SELECT in the tree must belong to exactly the scopes analysed above.
        for table in self.tree.find_all(exp.Table):
            if id(table) not in accounted_tables:
                raise _unsupported(f"table reference `{table.sql(dialect='bigquery')}` is not in a FROM or JOIN clause.",
                                   log_reason="a table reference is not in a FROM or JOIN clause.")
        for select in self.tree.find_all(exp.Select):
            if id(select) not in scope_selects:
                raise _unsupported("a nested SELECT could not be scoped.")

        owned: set[int] = set()
        for scope in self.scopes:
            clause = self._clause(scope)
            for name, sides in clause.using.items():  # `JOIN ... USING (col)` reads `col` on one source of each side
                for side_reals, derived_provides in sides:
                    if not derived_provides and (len(side_reals) == 1 or any(name in r.generated for r in side_reals)):
                        for real in side_reals:
                            self._add_column(real, name)
                    else:
                        self.using_sides[
                            UsingSide(name, tuple(dict.fromkeys(r.key for r in side_reals)), derived_provides_key=derived_provides)
                        ] = None
            for node in walk_in_scope(scope.expression):
                if isinstance(node, exp.Column):
                    owned.add(id(node))
                    if id(node) in self.pivot_inputs:
                        self._pivot_input(scope, node, *self.pivot_inputs[id(node)])
                    else:
                        self._column(scope, node)
                elif isinstance(node, exp.Star):
                    owned.add(id(node))
                    self._star(scope, node)
            self._record_reads(scope)
        for node in self.tree.find_all(exp.Column, exp.Star):
            if id(node) not in owned:
                raise _unsupported(f"`{node.sql(dialect='bigquery')}` is outside every SELECT scope.",
                                   log_reason="a column reference is outside every SELECT scope.")

        position = {id(t): i for i, t in enumerate(self.tree.find_all(exp.Table))}
        reals = sorted((r for s in self.scopes for r in self._clause(s).reals), key=lambda r: position[id(r.node)])
        table_columns = {k: tuple(v) for k, v in self.table_columns.items()}
        using_keys = {side.key for side in self.using_sides}
        # BigQuery resolves 2-part `dataset.table` names against the job's billing project, not `default_dataset.project`.
        # Populate `catalog` only when a real table omits it, so 3-part and 1-part queries execute verbatim.
        qualified_sql: str | None = None
        two_part = [r.node for r in reals if r.node.db and not r.node.catalog]
        if two_part:
            for node in two_part:
                node.set("catalog", exp.to_identifier(self.default_project, quoted=True))
            qualified_sql = self.tree.sql(dialect="bigquery")
        return AstFacts(
            direct_tables=tuple(dict.fromkeys(r.key for r in reals)),
            referenced_columns=tuple(sorted({c for cols in table_columns.values() for c in cols} | using_keys)),
            has_select_star=bool(self.star_tables),
            has_date_filter=any(read.filtered_columns for read in self.reads),
            table_columns=table_columns,
            star_tables=tuple(self.star_tables),
            table_reads=tuple(self.reads),
            conditional_refs=tuple(self.conditional),
            using_sides=tuple(self.using_sides),
            qualified_sql=qualified_sql,
            has_volatile_expression=_contains_call(self.tree, _VOLATILE_NODES, _VOLATILE_NAMES),
        )


def analyze_sql_ast(
    sql: str, default_project: str, default_dataset: str, *, allow_parameters: bool = False,
) -> AstFacts:
    """Layer 2: scope-aware extraction of real tables, per-table columns, whole-row reads and partition predicates.
    `allow_parameters`: run_metric's compiled query, whose `@p0`, `@p1`, ... the gateway binds."""
    try:
        statements = sqlglot.parse(sql, read="bigquery")
    except Exception as exc:
        raise QueryRejected(f"SQL parse error: {exc}", error_class="syntax_error",
                            log_reason=f"SQL parse error ({type(exc).__name__}).") from exc

    statements = [s for s in statements if s is not None]
    if len(statements) != 1:
        raise QueryRejected("Exactly one SELECT statement is allowed.", error_class="non_select")

    tree = statements[0]
    if not isinstance(tree, (exp.Select, exp.Union, exp.Subquery)):
        raise QueryRejected(
            f"Only SELECT queries are allowed (got {type(tree).__name__}).",
            error_class="non_select",
        )

    _bare_current_user_as_column(tree)
    _reject_blocked_calls(tree, allow_parameters)
    try:
        scopes = traverse_scope(tree)
        if not scopes:
            raise _unsupported("the query has no SELECT scope.")
        return _Analyzer(tree, scopes, default_project, default_dataset).run()
    except (SqlglotError, RecursionError) as exc:
        raise _unsupported(f"{exc}.", log_reason=f"the query could not be analysed ({type(exc).__name__}).") from exc


# ---------------------------------------------------------------------------
# CURRENT_DATE pinning
# ---------------------------------------------------------------------------


def _utc_now(now_utc: datetime.datetime | None) -> datetime.datetime:
    """`now_utc` (default: now) as an aware UTC datetime; a naive value is rejected rather than read as local time."""
    if now_utc is None:
        return datetime.datetime.now(datetime.UTC)
    if now_utc.utcoffset() is None:
        raise ValueError(f"now_utc must be timezone-aware (got {now_utc!r}).")
    return now_utc.astimezone(datetime.UTC)


@functools.lru_cache(maxsize=1)
def _zone_names() -> frozenset[str]:
    return frozenset(zoneinfo.available_timezones())


def _zone(name: str) -> zoneinfo.ZoneInfo | None:
    """The IANA zone spelled exactly `name`, or None (a case-insensitive file system must not widen the match)."""
    if name not in _zone_names():
        return None
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return None


def _pinnable_call(sql: str, tokens: list[Token], i: int, node: exp.CurrentDate | None) -> tuple[int, int, str, zoneinfo.ZoneInfo | None] | None:
    """`CURRENT_DATE()` or `CURRENT_DATE('<zone>')` starting at `tokens[i]`: (start, end, label, zone), else None.

    The argument must be a plain single- or double-quoted literal without escapes that names an IANA zone, and the
    call must hold no comment, so the replaced span is exactly the call.
    """
    if node is None or (i and tokens[i - 1].token_type == TokenType.DOT):  # `SAFE.CURRENT_DATE()` keeps its prefix
        return None
    span = tokens[i : i + 4]
    if len(span) >= 3 and span[2].token_type == TokenType.R_PAREN and node.this is None:
        span, label, zone = span[:3], "CURRENT_DATE()", None
    elif len(span) == 4 and span[2].token_type == TokenType.STRING and span[3].token_type == TokenType.R_PAREN:
        name = span[2].text
        if sql[span[2].start : span[2].end + 1] not in (f"'{name}'", f'"{name}"'):
            return None
        zone = _zone(name)
        literal = node.this
        if zone is None or not (isinstance(literal, exp.Literal) and literal.is_string and literal.this == name):
            return None
        label = f"CURRENT_DATE('{name}')"
    else:
        return None
    if any(sql[a.end + 1 : b.start].strip() for a, b in zip(span, span[1:])):
        return None
    return span[0].start, span[-1].end + 1, label, zone


def _may_name_current_date(scope: Scope | None) -> bool:
    """Whether a bare `current_date` in `scope` could be a column, range variable or SELECT alias, which BigQuery
    resolves before the function: true when this or an enclosing scope outputs that name or reads a FROM item
    whose columns cannot be listed here (a real table, UNNEST, PIVOT, `*`)."""
    while scope is not None:
        expression = scope.expression
        outputs = _query_output_columns(expression, [])
        if outputs is None or "current_date" in outputs:
            return True
        if isinstance(expression, exp.Select):
            ctes = {name.lower(): source for name, source in scope.cte_sources.items()}
            for item in _from_nodes(expression):
                if item.args.get("pivots") or item.alias_or_name.lower() == "current_date":
                    return True
                if isinstance(item, exp.Table) and not item.args.get("db") and isinstance(ctes.get(item.name.lower()), Scope):
                    columns = _query_output_columns(ctes[item.name.lower()].expression, [])
                elif isinstance(item, exp.Subquery):
                    columns = _query_output_columns(item.this, item.alias_column_names)
                else:
                    return True
                if columns is None or "current_date" in columns:
                    return True
        scope = scope.parent
    return False


def _bare_calls_are_functions(tree: exp.Expr, nodes: list[exp.CurrentDate]) -> bool:
    """Whether every bare `CURRENT_DATE` in `nodes` provably calls the function (see `_may_name_current_date`)."""
    try:
        owner: dict[int, Scope] = {}
        for scope in traverse_scope(tree):
            for node in walk_in_scope(scope.expression):
                if isinstance(node, exp.CurrentDate):
                    owner[id(node)] = scope
        return all(id(n) in owner and not _may_name_current_date(owner[id(n)]) for n in nodes)
    except (SqlglotError, RecursionError, QueryRejected):
        return False


def pin_current_date(sql: str, now_utc: datetime.datetime | None = None) -> tuple[str, dict[str, str]]:
    """Replace the `CURRENT_DATE` calls BigQuery would evaluate with the `DATE 'YYYY-MM-DD'` they return at `now_utc`.

    Rewrites `CURRENT_DATE()` (UTC), `CURRENT_DATE('<IANA zone>')` (a plain quoted literal naming a zone exactly)
    and bare `CURRENT_DATE` when no column, range variable or SELECT alias named `current_date` can be in scope
    (with a real table in scope the bare name may be its column). Spans are located by sqlglot token positions and
    confirmed against its BigQuery AST, so the rest of the SQL stays byte-identical: string literals, comments,
    backticked and qualified names, `SAFE.` calls, dynamic or unknown zones, `NULL`, and CURRENT_TIMESTAMP /
    CURRENT_DATETIME / CURRENT_TIME are never touched. SQL that also calls one of those three comes back unchanged:
    BigQuery evaluates every clock of a statement at one instant, so pinning only CURRENT_DATE could make
    `CURRENT_DATE() = DATE(CURRENT_TIMESTAMP())` false across midnight, and such a query is never cached anyway.
    SQL that sqlglot cannot tokenize or parse comes back unchanged, for `check_sql_text` / `analyze_sql_ast` to
    reject with their typed errors. Each call adds 5 characters, so run `check_sql_text` on the SQL as written.

    Returns the SQL and `{normalized call: pinned ISO date}`, e.g. `{"CURRENT_DATE('America/Los_Angeles')":
    "2026-12-16"}`; empty when nothing was rewritten.
    """
    now = _utc_now(now_utc)
    try:
        tokens = sqlglot.tokenize(sql, read="bigquery")
        statements = [s for s in sqlglot.parse(sql, read="bigquery") if s is not None]
    except Exception:  # sqlglot raises several error types on malformed SQL; the guard layers classify them
        return sql, {}
    if len(statements) != 1:
        return sql, {}
    tree = statements[0]
    if _contains_call(tree, _OTHER_CLOCK_NODES, _OTHER_CLOCK_NAMES):
        return sql, {}  # one statement instant for all clocks: never pin CURRENT_DATE apart from them
    calls = list(tree.find_all(exp.CurrentDate))
    positioned = {n.meta["start"]: n for n in calls if "start" in n.meta}
    identifiers = {n.meta["start"] for n in tree.find_all(exp.Identifier) if "start" in n.meta}

    spans: list[tuple[int, int, str, zoneinfo.ZoneInfo | None]] = []
    paren_starts: set[int] = set()
    bare: list[int] = []
    for i, tok in enumerate(tokens):
        if tok.token_type != TokenType.CURRENT_DATE:
            continue
        if i + 1 < len(tokens) and tokens[i + 1].token_type == TokenType.L_PAREN:
            paren_starts.add(tok.start)
            if (call := _pinnable_call(sql, tokens, i, positioned.get(tok.start))) is not None:
                spans.append(call)
        elif tok.start not in identifiers:  # aliases and qualified names are identifiers; the rest are bare calls
            bare.append(i)
    # sqlglot keeps no position for a bare call, so the bare tokens stand for the bare nodes only as a whole.
    bare_nodes = [n for n in calls if n.meta.get("start") not in paren_starts]
    if (
        bare
        and len(bare) == len(bare_nodes)
        and not any(tokens[j].token_type == TokenType.DOT for i in bare for j in (i - 1, i + 1) if 0 <= j < len(tokens))
        and _bare_calls_are_functions(tree, bare_nodes)
    ):
        spans.extend((tokens[i].start, tokens[i].end + 1, "CURRENT_DATE()", None) for i in bare)
    if not spans:
        return sql, {}

    pinned: dict[str, str] = {}
    parts: list[str] = []
    pos = 0
    for start, end, label, zone in sorted(spans, key=lambda s: s[0]):
        day = (now.astimezone(zone) if zone else now).date().isoformat()
        parts += [sql[pos:start], f"DATE '{day}'"]
        pos = end
        pinned[label] = day
    pinned_sql = "".join(parts) + sql[pos:]
    try:  # fail safe: the rewrite must leave one statement with exactly the calls it did not pin
        rewritten = [s for s in sqlglot.parse(pinned_sql, read="bigquery") if s is not None]
    except Exception:
        return sql, {}
    if len(rewritten) != 1 or len(list(rewritten[0].find_all(exp.CurrentDate))) != len(calls) - len(spans):
        return sql, {}
    return pinned_sql, pinned


# ---------------------------------------------------------------------------
# Layer 3
# ---------------------------------------------------------------------------


def _is_metadata_name(part: str) -> bool:
    return not TABLE_NAME.match(part) or part.upper().startswith(_METADATA_PREFIXES)


def _permitted_columns(spec: TableSpec, restricted: Container[str]) -> str:
    names = [c.name for c in spec.columns if c.name.lower() not in restricted]
    if len(names) <= _MAX_LISTED_COLUMNS:
        return ", ".join(names)
    shown = ", ".join(names[:_MAX_LISTED_COLUMNS])
    more = f"{shown}, ... {len(names) - _MAX_LISTED_COLUMNS} more"
    return f"{more}; see describe_table" if tool_visible("describe_table") else more


@dataclass(frozen=True)
class PolicyFacts:
    """What Layer 3 resolved. `specs`: each real table the query reads, by its AST key, as the declaration of that
    physical table (`GatewayConfig.find_physical`); `reads`: the lowercased names it may read on each, the ones Layer 3
    checks against the caller's restricted columns (direct and USING columns, and correlated names the nearest table
    cannot have resolved), so a name an inner contracted table resolves is never charged to an outer one."""
    specs: dict[TableKey, TableSpec]
    reads: dict[TableKey, tuple[str, ...]]

    @property
    def tables(self) -> list[TableSpec]:
        return list(self.specs.values())


def _refusal_rule(rule_id: str, message: str, *, case_variant: bool) -> dict[str, str]:
    """The telemetry of a layer 3 table refusal. A name that differs only in letter case from a declared table not
    served to the caller gets the refusal any unknown table gets, so it never confirms the declaration; only the rule
    and the logged reason say why."""
    if not case_variant:
        return {"policy_rule": rule_id}
    return {
        "policy_rule": "gateway.table_name_case",
        "log_reason": f"{message} (differs only in letter case from a declared table not served to this caller)",
    }


def check_ast_and_policies(
    ast_facts: AstFacts,
    config: GatewayConfig,
    policy_engine: PolicyEngine,
    actor_groups: tuple[str, ...] | list[str],
    *,
    now_utc: datetime.datetime | None = None,
) -> PolicyFacts:
    """Layer 3: dataset allowlist, table policies, column policies, contract allowlist and partition filters.

    `now_utc` (default: now) is the instant CURRENT_DATE/DATETIME/TIMESTAMP bounds are evaluated at; pass the one
    given to `pin_current_date` so both agree.
    """
    allowed_ds = {dataset_key(p, d) for p, d in config.allowed_datasets}
    specs: dict[TableKey, TableSpec] = {}
    reads: dict[TableKey, tuple[str, ...]] = {}

    for key in ast_facts.direct_tables:
        proj, ds, tbl = key
        if _is_metadata_name(ds) or _is_metadata_name(tbl):
            raise QueryRejected(
                f"Query named tables only; wildcard and metadata tables are not allowed: `{proj}.{ds}.{tbl}`.",
                error_class="wildcard_or_metadata",
            )
        if dataset_key(proj, ds) not in allowed_ds:  # BigQuery dataset names are case-sensitive
            raise QueryRejected(
                # Never the allowlist itself: it names datasets this caller may hold no grant on.
                f"Table `{proj}.{ds}.{tbl}` is outside the approved datasets for this gateway.",
                error_class="outside_dataset",
                denied_resource=f"{proj}.{ds}.{tbl}",
            )

        # By warehouse identity: never a table whose `dataset_id` alias reads like this one's name.
        spec = config.find_physical(proj, ds, tbl)
        declared = config.find_case_variant(proj, ds, tbl) if spec is None else None
        # A dataset with case-insensitive names reads a case variant as the declared table: never let it bypass that
        # table's contract and rules as an undeclared one. A case-sensitive dataset holds two tables. Only a caller the
        # declared table is served to (`list_tables` lists it, `describe_table` describes it) is told the spelling.
        if declared is not None and policy_engine.can_access_table(actor_groups, declared).allowed and (
            declared.columns or not config.strict_flat_schema
        ):
            raise QueryRejected(
                f"Table `{ds}.{tbl}` differs only in letter case from a declared table. BigQuery dataset and table "
                "names are case-sensitive: name the table exactly as it is declared.",
                error_class="policy_denied",
                policy_rule="gateway.table_name_case",
                denied_resource=f"{ds}.{tbl}",
            )
        spec = spec or TableSpec(dataset_id=f"{ds}.{tbl}", project=proj, dataset=ds, table=tbl)
        decision = policy_engine.can_access_table(actor_groups, spec)
        if declared is not None and decision.allowed and not config.strict_flat_schema:
            # e.g. a grant on exactly this spelling: still never past the declared table
            decision = policy_engine.default_denial(actor_groups, spec)
        if not decision.allowed:
            raise QueryRejected(
                decision.reason,
                error_class="policy_denied",
                denied_resource=spec.dataset_id,
                **_refusal_rule(decision.rule_id, decision.reason, case_variant=declared is not None),
            )
        if config.strict_flat_schema and not spec.columns:
            # The strict profile serves contracted columns only: a table without a column contract has none.
            message = (
                f"Table `{spec.short_name}` has no column contract; this server serves only the contracted flat columns "
                "of declared tables."
            )
            raise QueryRejected(
                message,
                error_class="uncontracted_column",
                denied_resource=spec.dataset_id,
                **_refusal_rule("bigquery.strict_flat_schema", message, case_variant=declared is not None),
            )
        specs[key] = spec

    # A USING key comes from exactly one table on each join side (BigQuery rejects a key that is ambiguous
    # on a side). If some table's contract declares it, only declaring and schema-less tables can supply
    # it: a contracted table that also physically had it would make the key ambiguous. If none declares
    # it, any table may hold it as an uncontracted column, so it is charged to every table on the side.
    using_columns: dict[TableKey, dict[str, None]] = {}
    for side in ast_facts.using_sides:
        declaring = {t for t in side.tables if side.key in specs[t].column_map()}
        supplied = bool(declaring) or side.derived_provides_key
        for t in side.tables:
            if not supplied or t in declaring or not specs[t].columns:
                using_columns.setdefault(t, {})[side.key] = None

    for key in ast_facts.direct_tables:
        spec = specs[key]
        columns = tuple(dict.fromkeys((*ast_facts.table_columns.get(key, ()), *using_columns.get(key, ()))))
        # Column-level enforcement (Cedar forbid personalData != "none" or YAML column rules)
        restricted = policy_engine.restricted_columns(actor_groups, spec)
        restricted_map = {c.name.lower(): (c, dec) for c, dec in restricted}

        # A correlated name only matters when the table nearest to it cannot have resolved it.
        possible: list[ConditionalRef] = []
        for ref in ast_facts.conditional_refs:
            if ref.table != key:
                continue
            inner = specs.get(ref.unless_table) if ref.unless_table else None
            if inner is not None and inner.columns and ref.name in inner.column_map():
                continue
            possible.append(ref)

        reads[key] = tuple(dict.fromkeys((*columns, *(r.name for r in possible if not r.whole_row))))
        # Rule A: restricted columns for the caller's groups
        for col_name in reads[key]:
            if col_name in restricted_map:
                col_spec, col_dec = restricted_map[col_name]
                raise QueryRejected(
                    col_dec.reason,
                    error_class="policy_denied",
                    policy_rule=col_dec.rule_id,
                    denied_resource=f"{spec.dataset_id}.{col_spec.name}",
                )

        # `SELECT *`, `t.*` and whole-row references (`t`, `TO_JSON_STRING(t)`, ...)
        if key in ast_facts.star_tables or any(r.whole_row for r in possible):
            if restricted:
                names = ", ".join(c.name for c, _ in restricted)
                raise QueryRejected(
                    f"`SELECT *` and whole-row references are not allowed on `{spec.short_name}` because column(s) [{names}] "
                    f"are restricted for your group. Select only the permitted columns explicitly: [{_permitted_columns(spec, restricted_map)}].",
                    error_class="select_star_restricted",
                    policy_rule=restricted[0][1].rule_id,
                    denied_resource=f"{spec.dataset_id}.*",
                )
            if spec.columns:
                raise QueryRejected(
                    f"`SELECT *` and whole-row references (`t.*`, `TO_JSON_STRING(t)`, ...) are not allowed on contracted table "
                    f"`{spec.short_name}`. Select the columns you need explicitly from: [{_permitted_columns(spec, restricted_map)}].",
                    error_class="uncontracted_column",
                    policy_rule="contract.uncontracted_column",
                    denied_resource=f"{spec.dataset_id}.*",
                )

        # Rule B: the data contract is the column allowlist (schema-less tables skip it). It covers correlated
        # names that may resolve here; SELECT aliases and PIVOT/UNPIVOT outputs (no `unless_table`) are not columns.
        if spec.columns:
            contract = spec.column_map()
            correlated = (r.name for r in possible if not r.whole_row and r.unless_table is not None)
            for col_name in dict.fromkeys((*columns, *correlated)):
                if col_name not in contract:
                    offer = (  # only where `report_feedback` is registered and this caller's selectors show it
                        " If the user needs this column, you may optionally offer to log it via "
                        f"`report_feedback(kind='data_gap', missing_entity='{spec.short_name}.{col_name}')` after confirming with them."
                        if config.feedback.enabled and tool_visible("report_feedback") else ""
                    )
                    raise QueryRejected(
                        f"Column `{col_name}` is not in the data contract for `{spec.short_name}`. "
                        f"Permitted columns: [{_permitted_columns(spec, restricted_map)}]. Qualify UNNEST and subquery "
                        f"fields with their alias.{offer}",
                        error_class="uncontracted_column",
                        policy_rule="contract.uncontracted_column",
                        denied_resource=f"{spec.short_name}.{col_name}",
                    )

    # Partition-filter guardrails: every scope that reads the table must filter its partition column and,
    # with `max_partition_span_days` set, bound it on both sides to at most that many partition dates.
    max_span = config.limits.max_partition_span_days
    now = _utc_now(now_utc).replace(tzinfo=None)
    for read in ast_facts.table_reads:
        spec = specs[read.table]
        field_name = spec.partition_field
        if not (spec.require_partition_filter and field_name):
            continue
        # An example filter that passes every check below: with a span cap it covers exactly `max_span` dates.
        example = (
            f"`{field_name} >= DATE_SUB(CURRENT_DATE(), INTERVAL 30 DAY)`" if max_span is None
            else f"`{field_name} BETWEEN DATE_SUB(CURRENT_DATE(), INTERVAL {max_span - 1} DAY) AND CURRENT_DATE()`"
        )
        if field_name.lower() not in read.filtered_columns:
            raise QueryRejected(
                f"Table `{spec.short_name}` requires a WHERE filter on partition column `{field_name}` "
                f"in every SELECT that reads it: a top-level AND condition comparing it to a constant, e.g. {example}.",
                error_class="missing_partition_filter",
            )
        if max_span is None:
            continue
        first, last = _partition_dates([p for c, p in read.predicates if c == field_name.lower()], now)
        if first is None or last is None:
            missing = " or ".join(side for side, date in (("lower", first), ("upper", last)) if date is None)
            found = f"has no {missing} bound refdesk can evaluate"
        elif (days := (last - first).days + 1) > max_span:  # both end dates are read
            found = f"covers {days:,} partition days"
        else:
            continue
        raise QueryRejected(
            f"Table `{spec.short_name}` allows at most {max_span} days of partition column `{field_name}` per SELECT "
            f"(max_partition_span_days, counting both end dates); this filter {found}. Bound it on both sides with "
            f"date/timestamp literals or relative to today, e.g. {example}. For year-over-year or multi-period "
            "comparisons, read each period in its own CTE with its own bounded partition filter.",
            error_class="partition_span_exceeded",
        )

    return PolicyFacts(specs=specs, reads=reads)


# Shortest and longest length of one INTERVAL unit; calendar units take their extremes so a span is never underestimated,
# except on one exact DATE, where `_add_months` applies BigQuery's calendar arithmetic.
_DAY = datetime.timedelta(days=1)
_INTERVAL_UNITS = {
    "SECOND": (datetime.timedelta(seconds=1),) * 2,
    "MINUTE": (datetime.timedelta(minutes=1),) * 2,
    "HOUR": (datetime.timedelta(hours=1),) * 2,
    "DAY": (_DAY, _DAY),
    "WEEK": (7 * _DAY, 7 * _DAY),
    "MONTH": (28 * _DAY, 31 * _DAY),
    "QUARTER": (89 * _DAY, 92 * _DAY),
    "YEAR": (365 * _DAY, 366 * _DAY),
}
_MONTHS_PER_UNIT = {"MONTH": 1, "QUARTER": 3, "YEAR": 12}
_TIME_TYPES = (exp.DataType.Type.DATE, exp.DataType.Type.DATETIME, exp.DataType.Type.TIMESTAMP, exp.DataType.Type.TIMESTAMPTZ)
_Range = tuple[datetime.datetime, datetime.datetime]  # earliest and latest value of a constant, naive UTC


def _is_utc(zone: exp.Expr | None) -> bool:
    return zone is None or (isinstance(zone, exp.Literal) and zone.is_string and zone.this.upper() == "UTC")


def _integer(count: exp.Expr) -> int | None:
    """The value of an integer literal, optionally negated; None for anything else."""
    sign = 1
    if isinstance(count, exp.Neg):
        count, sign = count.this, -1
    if not isinstance(count, exp.Literal):
        return None
    try:
        return sign * int(count.this)
    except ValueError:
        return None


def _interval(count: exp.Expr, unit: exp.Expr | None) -> tuple[datetime.timedelta, datetime.timedelta] | None:
    """Shortest and longest length of `INTERVAL count unit`; None unless `count` is an integer literal."""
    lengths = _INTERVAL_UNITS.get(unit.name.upper()) if isinstance(unit, exp.Var) else None
    n = _integer(count)
    if lengths is None or n is None:
        return None
    shortest, longest = lengths[0] * n, lengths[1] * n
    return (shortest, longest) if shortest <= longest else (longest, shortest)


def _calendar_months(count: exp.Expr, unit: exp.Expr | None) -> int | None:
    """Signed months in `INTERVAL count MONTH|QUARTER|YEAR` with an integer literal count; None for other units."""
    per_unit = _MONTHS_PER_UNIT.get(unit.name.upper()) if isinstance(unit, exp.Var) else None
    n = _integer(count)
    return None if per_unit is None or n is None else per_unit * n


def _add_months(day: datetime.date, months: int) -> datetime.date | None:
    """`day` moved by `months` calendar months, clamped to the last day of the target month as BigQuery's DATE_ADD
    does (2024-03-31 - 1 MONTH = 2024-02-29); None outside years 1-9999."""
    year, month = divmod(day.year * 12 + day.month - 1 + months, 12)
    if not datetime.MINYEAR <= year <= datetime.MAXYEAR:
        return None
    return day.replace(year=year, month=month + 1, day=min(day.day, calendar.monthrange(year, month + 1)[1]))


def _constant_range(node: exp.Expr | None, now: datetime.datetime) -> _Range | None:
    """Earliest and latest value a constant DATE/TIMESTAMP bound can take; None unless refdesk can evaluate it.

    Evaluates ISO string literals, casts to DATE/DATETIME/TIMESTAMP, `DATE('...')`/`TIMESTAMP('...')` of a UTC
    string, CURRENT_DATE/DATETIME/TIMESTAMP (UTC) and `+`/`-`/DATE_ADD/DATE_SUB/TIMESTAMP_ADD/TIMESTAMP_SUB of an
    integer INTERVAL (or `DATE - n` days) on those. Anything else (PARSE_DATE, DATE_TRUNC, another time zone,
    CAST ... FORMAT, ...) is not evaluated.
    """
    value = _constant_value(node, now)
    return None if value is None else (value[0], value[1])


def _constant_value(node: exp.Expr | None, now: datetime.datetime) -> tuple[datetime.datetime, datetime.datetime, bool] | None:
    """`_constant_range`, plus whether the value is DATE-typed: a MONTH/QUARTER/YEAR step on one exact DATE (DATE_ADD,
    DATE_SUB, `+`/`-` INTERVAL) is exact calendar arithmetic, while on a range or a DATETIME/TIMESTAMP it takes the
    unit's shortest and longest length. `DATE ± INTERVAL` is a DATETIME in BigQuery; `DATE ± n` days stays a DATE.
    """
    while isinstance(node, exp.Paren):
        node = node.this
    kind = type(node)  # exact types, as in `_is_constant`
    if kind is exp.Literal and node.is_string:  # its type comes from the other operand, so never treated as a DATE
        try:
            value = datetime.datetime.fromisoformat(node.this)
        except ValueError:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(datetime.UTC).replace(tzinfo=None)
        return value, value, False
    if kind in (exp.Date, exp.Timestamp):
        value = _utc_constructor_value(node)
        if value is None:
            return None
        if kind is exp.Date:
            value = datetime.datetime.combine(value.date(), datetime.time())
        return value, value, kind is exp.Date
    if node is None or any(v is not None and v is not False for k, v in node.args.items() if k not in ("this", "expression", "to", "unit")):
        return None
    if kind is exp.Cast:
        inner = _constant_value(node.this, now) if node.to.is_type(*_TIME_TYPES) else None
        if inner is None:
            return None
        if not node.to.is_type(exp.DataType.Type.DATE):
            return inner[0], inner[1], False
        return datetime.datetime.combine(inner[0].date(), datetime.time()), datetime.datetime.combine(inner[1].date(), datetime.time()), True
    if kind in (exp.CurrentDate, exp.CurrentDatetime, exp.CurrentTimestamp):
        if not _is_utc(node.this):
            return None  # another time zone can move the date
        value = datetime.datetime.combine(now.date(), datetime.time()) if kind is exp.CurrentDate else now
        return value, value, kind is exp.CurrentDate
    if kind in (exp.DateAdd, exp.DateSub, exp.TimestampAdd, exp.TimestampSub):
        count, unit, keeps_date = node.expression, node.args.get("unit"), kind in (exp.DateAdd, exp.DateSub)
    elif kind in (exp.Add, exp.Sub):
        right = node.expression
        if isinstance(right, exp.Interval):
            count, unit, keeps_date = right.this, right.args.get("unit"), False
        else:
            count, unit, keeps_date = right, exp.var("DAY"), True
    else:
        return None
    base = _constant_value(node.this, now)
    if base is None:
        return None
    earliest, latest, is_date = base
    is_date = is_date and kind not in (exp.TimestampAdd, exp.TimestampSub)  # their operand is a TIMESTAMP
    subtract = kind in (exp.Sub, exp.DateSub, exp.TimestampSub)
    months = _calendar_months(count, unit) if is_date and earliest == latest else None
    if months is not None:
        day = _add_months(earliest.date(), -months if subtract else months)
        if day is None:
            return None
        value = datetime.datetime.combine(day, datetime.time())
        return value, value, keeps_date
    step = _interval(count, unit)
    if step is None:
        return None
    shortest, longest = step
    if subtract:
        return earliest - longest, latest - shortest, is_date and keeps_date
    return earliest + shortest, latest + longest, is_date and keeps_date


def _utc_constructor_value(node: exp.Date | exp.Timestamp) -> datetime.datetime | None:
    """The naive UTC value of single-argument `DATE('...')` or `TIMESTAMP('...')` over an ISO string literal.

    Only an offset-free, `Z` or `+00:00` string (and at most an explicit 'UTC' zone argument) is evaluated: a
    string's offset or a zone argument could otherwise move the date BigQuery derives from it.
    """
    literal = node.this
    if not (type(literal) is exp.Literal and literal.is_string) or not _is_utc(node.args.get("zone")):
        return None
    if any(v is not None and v is not False and v != [] for k, v in node.args.items() if k not in ("this", "zone", "with_tz")):
        return None
    try:
        value = datetime.datetime.fromisoformat(literal.this)
    except ValueError:
        return None
    if value.tzinfo is not None:
        if value.utcoffset() != datetime.timedelta(0):
            return None
        value = value.replace(tzinfo=None)
    return value


# BigQuery's DATETIME/TIMESTAMP resolution: a strict bound excludes only its own instant.
_TICK = datetime.timedelta(microseconds=1)


def _predicate_bounds(pred: exp.Expr, now: datetime.datetime) -> tuple[datetime.datetime | None, datetime.datetime | None]:
    """Earliest and latest value one constant predicate (see `_constant_predicate_column`) lets its column take.

    A strict bound moves by one tick: `P < DATE '2026-12-02'` ends at 2026-12-01 23:59:59.999999. The column may
    be a TIMESTAMP, so `P > DATE '2026-12-01'` still starts on 2026-12-01 (one date more than a DATE column reads).
    """
    if isinstance(pred, exp.Between):
        if pred.args.get("symmetric") or _zone_shifted(pred.this):
            return None, None
        low, high = _constant_range(pred.args.get("low"), now), _constant_range(pred.args.get("high"), now)
        return (low[0] if low else None), (high[1] if high else None)
    if isinstance(pred, exp.In):
        ranges = [_constant_range(v, now) for v in pred.expressions]
        if _zone_shifted(pred.this) or not ranges or not all(ranges):
            return None, None
        return min(r[0] for r in ranges), max(r[1] for r in ranges)
    column_left = _partition_operand(pred.this) is not None
    operand, value = (pred.this, pred.expression) if column_left else (pred.expression, pred.this)
    bound = _constant_range(value, now)
    if bound is None or _zone_shifted(operand):
        return None, None
    if isinstance(pred, exp.EQ):
        return bound
    lower_ops = (exp.GT, exp.GTE) if column_left else (exp.LT, exp.LTE)
    tick = _TICK if isinstance(pred, (exp.GT, exp.LT)) else datetime.timedelta(0)
    return (bound[0] + tick, None) if isinstance(pred, lower_ops) else (None, bound[1] - tick)


def _zone_shifted(operand: exp.Expr) -> bool:
    """`DATE(P, 'tz')` or `TIMESTAMP(P, 'tz')`: a non-UTC time zone can move the partition date."""
    while isinstance(operand, exp.Paren):
        operand = operand.this
    return isinstance(operand, (exp.Date, exp.Timestamp)) and not _is_utc(operand.args.get("zone"))


def _partition_dates(predicates: list[exp.Expr], now: datetime.datetime) -> tuple[datetime.date | None, datetime.date | None]:
    """First and last UTC partition date the ANDed `predicates` allow, or None for a side none of them bounds.

    A predicate that cannot be evaluated is skipped: ANDed, it can only narrow what the others prove. A missing
    upper bound is never assumed to be today, because a table can hold future-dated partitions.
    """
    lowers: list[datetime.datetime] = []
    uppers: list[datetime.datetime] = []
    for pred in predicates:
        try:
            lower, upper = _predicate_bounds(pred, now)
        except OverflowError:  # date arithmetic outside datetime's range
            continue
        if lower is not None:
            lowers.append(lower)
        if upper is not None:
            uppers.append(upper)
    return (max(lowers).date() if lowers else None), (min(uppers).date() if uppers else None)


def resolve_table_date_column(config: GatewayConfig, table_key: TableKey) -> str | None:
    """Resolve the single known date-axis column for `table_key` when extracting query date windows (O(1) cached).

    Precedence:
    1. Explicit `source_status.date_columns` entry for this physical table/view (including `None` opt-out).
    2. `TableSpec.partition_field` (physical partition column).
    3. Unique `date_field` agreed on by all executable single-table metrics declared on this physical table/view
       (validated against the table's contract as DATE/DATETIME/TIMESTAMP when contracted).

    Returns None when opted out or when no unambiguous date-axis column is known, so callers fall back to table-level
    matching.
    """
    return config.table_date_columns.get(physical_key(*table_key))


_MAX_DISJOINT_IN_WINDOWS = 64


def _date_column_windows(
    predicates: list[exp.Expr], now: datetime.datetime, *, is_date_only: bool,
) -> list[tuple[datetime.date | None, datetime.date | None]]:
    """Extract one or more `(start_date, end_date)` windows from ANDed `predicates` on a table's date-axis column.

    For a known `DATE` column (`is_date_only=True`), a strict lower bound (`date > DATE '2026-12-21'`) advances to the
    next whole day (`2026-12-22`), and evaluable `IN (...)` lists of up to 64 values produce disjoint point windows
    intersected with any other ANDed bounds so `exact_date_tables` does not warn on excluded middle dates.
    """
    lowers: list[datetime.date] = []
    uppers: list[datetime.date] = []
    in_sets: list[list[tuple[datetime.date, datetime.date]]] = []
    for pred in predicates:
        if (
            isinstance(pred, exp.In)
            and not _zone_shifted(pred.this)
            and 1 <= len(pred.expressions) <= _MAX_DISJOINT_IN_WINDOWS
        ):
            try:
                ranges = [_constant_range(v, now) for v in pred.expressions]
            except OverflowError:
                continue
            if ranges and all(ranges):
                in_sets.append([(r[0].date(), r[1].date()) for r in ranges if r is not None])
                continue
        try:
            lower, upper = _predicate_bounds(pred, now)
        except OverflowError:
            continue
        if lower is not None:
            d_lo = lower.date()
            if is_date_only and lower.time() != datetime.time(0, 0) and d_lo < datetime.date.max:
                d_lo = d_lo + datetime.timedelta(days=1)
            lowers.append(d_lo)
        if upper is not None:
            uppers.append(upper.date())
    env_start = max(lowers) if lowers else None
    env_end = min(uppers) if uppers else None
    if not in_sets:
        return [] if (env_start is None and env_end is None) else [(env_start, env_end)]
    intervals: list[tuple[datetime.date | None, datetime.date | None]] = [(env_start, env_end)]
    for choices in in_sets:
        next_intervals: list[tuple[datetime.date | None, datetime.date | None]] = []
        for a, b in intervals:
            for c, d in choices:
                lo = max(x for x in (a, c) if x is not None) if (a is not None or c is not None) else None
                hi = min(x for x in (b, d) if x is not None) if (b is not None or d is not None) else None
                if lo is not None and hi is not None and lo > hi:
                    continue
                next_intervals.append((lo, hi))
        if len(next_intervals) > _MAX_DISJOINT_IN_WINDOWS:
            lo_all = min((x[0] for x in next_intervals if x[0] is not None), default=None)
            hi_all = max((x[1] for x in next_intervals if x[1] is not None), default=None)
            intervals = [(lo_all, hi_all)]
        else:
            intervals = list(dict.fromkeys(next_intervals))
    if not intervals:
        # Contradictory ANDed bounds: fall back to the conservative overall envelope.
        first, last = _partition_dates(predicates, now)
        return [] if (first is None and last is None) else [(first, last)]
    return intervals


def extract_query_date_windows(
    ast_facts: AstFacts,
    config: GatewayConfig,
    now_utc: datetime.datetime,
) -> dict[str, tuple[tuple[datetime.date | None, datetime.date | None], ...] | None]:
    """Per-table `(start_date, end_date)` windows extracted from `ast_facts.table_reads`.

    Keyed by `physical_key(project, dataset, table)`. Uses `config.table_date_columns` (explicit `date_columns`,
    `partition_field`, or unique executable metric `date_field`). A value of `None` means at least one read of that
    table has no known date-axis column (or was opted out via `date_columns: {table: null}`) or has no evaluable
    predicate on it (`OR`, `DATE_TRUNC`, subquery, wrong date column), so callers fall back to table-level matching.
    """
    windows: dict[str, list[tuple[datetime.date | None, datetime.date | None]] | None] = {}
    # Match check_ast_and_policies: `_partition_dates` compares naive UTC datetimes.
    now = _utc_now(now_utc).replace(tzinfo=None)
    date_cols = config.table_date_columns
    physical = config.physical_tables()
    for read in ast_facts.table_reads:
        key = physical_key(*read.table)
        if key in windows and windows[key] is None:
            continue
        date_col = date_cols.get(key)
        if not date_col:
            windows[key] = None
            continue
        preds = [p for c, p in read.predicates if c == date_col.lower()]
        if not preds:
            windows[key] = None
            continue
        spec = physical.get(key)
        col_spec = spec.column_map().get(date_col.lower()) if spec is not None and spec.columns else None
        is_date_only = col_spec is not None and canonical_type(col_spec.data_type) == "DATE"
        extracted = _date_column_windows(preds, now, is_date_only=is_date_only)
        if not extracted:
            windows[key] = None
            continue
        bucket = windows.setdefault(key, [])
        assert bucket is not None
        bucket.extend(extracted)
    return {key: (tuple(val) if val is not None else None) for key, val in windows.items()}


# ---------------------------------------------------------------------------
# Layer 4
# ---------------------------------------------------------------------------


def format_bytes(n: int) -> str:
    """Human-readable binary size: B, KiB, MiB or GiB."""
    if n < 2**10:
        return f"{n} B"
    for unit, size in (("KiB", 2**10), ("MiB", 2**20)):
        if n < size * 2**10:
            return f"{n / size:.2f} {unit}"
    return f"{n / 2**30:.2f} GiB"


def check_dry_run(
    facts: DryRunFacts,
    config: GatewayConfig,
    ast_facts: AstFacts | None = None,
) -> None:
    """Layer 4: statement type, routines, dataset containment, metadata tables and the dry-run byte cap.

    A dry run lists the base tables behind a view, not the view, so `authorized_view_upstream_datasets`
    are accepted only when every table the SQL names directly (Layer 2) is inside `allowed_datasets`.
    """
    if facts.statement_type != "SELECT":
        raise QueryRejected(
            f"Only a single SELECT statement is allowed (got {facts.statement_type or 'unknown'}).",
            error_class="non_select",
        )
    if facts.referenced_routines:
        raise QueryRejected(
            "Functions and routines are not allowed; use plain SQL.",
            error_class="blocked_function",
        )
    if not facts.referenced_tables:
        raise QueryRejected(
            "Query must reference at least one approved table.",
            error_class="outside_dataset",
        )

    allowed_direct = {dataset_key(p, d) for p, d in config.allowed_datasets}
    allowed_with_views = allowed_direct | {dataset_key(p, d) for p, d in config.authorized_view_upstream_datasets}
    direct_all_allowed = bool(
        ast_facts
        and ast_facts.direct_tables
        and all(dataset_key(p, d) in allowed_direct for p, d, _ in ast_facts.direct_tables)
    )
    permitted_set = allowed_with_views if direct_all_allowed else allowed_direct
    # The dry run also lists the base tables behind views, which the caller may not know exist. A refusal names
    # tables only when the query itself names every one of them; otherwise it names none.
    # By exact dataset and table spelling: a base table that differs from a named view only in letter case is another
    # table, which the query never named.
    typed = {physical_key(*key) for key in (ast_facts.direct_tables if ast_facts else ())}

    def all_typed(refs: list[tuple[str, str, str]]) -> bool:
        return all(physical_key(*ref) in typed for ref in refs)

    outside = [(p, d, t) for p, d, t in facts.referenced_tables if dataset_key(p, d) not in permitted_set]
    if outside and all_typed(outside):
        names = ", ".join(sorted(f"{p}.{d}.{t}" for p, d, t in outside))
        raise QueryRejected(
            f"Only approved datasets can be queried; not allowed: {names}.",
            error_class="outside_dataset",
            denied_resource=names,
        )
    if outside:
        raise QueryRejected(
            "The query reads a table outside the approved datasets that it does not name itself, for example "
            "through a view. Ask the data team to review the view's upstream datasets.",
            error_class="outside_dataset",
            denied_resource="upstream_outside_allowed_datasets",
        )

    special = [(p, d, t) for p, d, t in facts.referenced_tables if _is_metadata_name(t)]
    if special and all_typed(special):
        raise QueryRejected(
            "Query named tables only; wildcard and metadata tables are not allowed: "
            f"{', '.join(sorted(t for _, _, t in special))}.",
            error_class="wildcard_or_metadata",
        )
    if special:
        raise QueryRejected(
            "The query reads a wildcard or metadata table that it does not name itself, for example through a view. "
            "Query named tables only.",
            error_class="wildcard_or_metadata",
            denied_resource="upstream_wildcard_or_metadata",
        )

    max_bytes = config.limits.dry_run_cap
    if facts.bytes_processed > max_bytes:
        raise QueryRejected(
            f"The query would scan {format_bytes(facts.bytes_processed)}; the hard limit is {format_bytes(max_bytes)}. "
            "Add a tighter partition/date filter or select fewer columns.",
            error_class="bytes_cap",
        )

    if config.strict_flat_schema:
        # What leaves the warehouse, whatever the contract declares: a mistyped contract column, STRUCT(...),
        # ARRAY_AGG(...) or a JSON function result is a container in the dry run's result schema.
        check_flat_output(facts.output_fields, "dry run")


def check_flat_output(fields: tuple[tuple[str, str, str], ...] | None, stage: str) -> None:
    """`bigquery.strict_flat_schema`: refuse a result schema (`dry_run_output_fields`) that is missing or holds a
    container column. Checked on the dry run and again on the executed job's own schema, which a view or table changed
    in between can make differ."""
    if not fields:
        raise QueryRejected(
            f"BigQuery's {stage} reported no result schema, so this server cannot confirm the result is flat.",
            error_class="internal",
            policy_rule="bigquery.strict_flat_schema",
        )
    nested = next((name for name, kind, mode in fields if not is_flat_scalar_type(kind, mode)), None)
    if nested is not None:
        raise QueryRejected(
            f"Result column `{nested[:MAX_TABLE_REF_CHARS]}` is a STRUCT, ARRAY, JSON or other non-scalar value; this "
            "server returns only flat scalar columns. Select flat columns, or aggregate to one scalar per column.",
            error_class="unsupported_construct",
            policy_rule="bigquery.strict_flat_schema",
            log_reason="A result column is a STRUCT, ARRAY, JSON or other non-scalar value (strict_flat_schema).",
        )


# ---------------------------------------------------------------------------
# Executable metrics (`run_metric`)
# ---------------------------------------------------------------------------

METRIC_VALUE_COLUMN = "metric_value"
# The range variable every compiled metric query reads its table through (`__refdesk_src_1`, `_2`, ... when a
# contract column has that name, letter case aside). BigQuery resolves a bare name that is also its table's name to
# the whole row, a STRUCT, so `COUNT(daily) FROM ds.daily` would count rows instead of the column: every column of a
# compiled query is qualified with this alias.
METRIC_SOURCE_ALIAS = "__refdesk_src"
# Constructs Stringline's metric SQL never holds. sqlglot finding one in text that definition accepted means the two
# read it differently, so the metric fails closed.
_METRIC_FOREIGN_NODES = (
    exp.Query, exp.Subquery, exp.Table, exp.Window, exp.Parameter, exp.Placeholder, exp.Anonymous, exp.Dot,
)


def parse_metric_aggregate(sql: str) -> tuple[exp.Expr, tuple[str, ...]]:
    """One executable metric expression and the lowercased columns it reads, sorted; ValueError naming what is not
    allowed.

    What is allowed is Stringline's metric SQL (`_metric_sql.metric_columns`, vendored with its conformance cases):
    the text is checked as written first, because sqlglot repairs text outside that definition (`COUNT()`, `SUM(,a)`,
    `a::INT64`, `NVL(...)`, a CASE without THEN, an out-of-range number, ...) and so never decides what is allowed.
    sqlglot then parses the accepted text for compilation; it must read exactly the same columns, all bare, and no
    construct outside the definition, or the metric fails closed.
    """
    columns = metric_columns(sql)
    try:
        tree = sqlglot.parse_one(sql, read="bigquery")
    except (SqlglotError, RecursionError) as exc:
        raise ValueError(f"refdesk cannot compile it ({type(exc).__name__})") from None
    read = list(tree.find_all(exp.Column))
    if (
        any(isinstance(node, _METRIC_FOREIGN_NODES) for node in tree.walk())
        or any(isinstance(node, exp.Star) and type(node.parent) is not exp.Count for node in tree.walk())
        or any(len(node.parts) != 1 for node in read)
        or sorted({node.name.lower() for node in read}) != columns
    ):
        raise ValueError("refdesk's SQL compiler reads it differently from the metric SQL definition")
    return tree, tuple(columns)


def _metric_source_alias(table: TableSpec) -> str:
    """`METRIC_SOURCE_ALIAS`, or the first numbered variant no contract column of `table` is named, letter case aside:
    BigQuery resolves `a.b` to the range variable `a` before a column `a`, but no compiled query relies on that."""
    taken = {column.name.lower() for column in table.columns}
    alias, number = METRIC_SOURCE_ALIAS, 0
    while alias.lower() in taken:
        number += 1
        alias = f"{METRIC_SOURCE_ALIAS}_{number}"
    return alias


# run_metric's scalar query also counts the rows it aggregated, so an empty filter match reads as one.
METRIC_MATCHED_ROWS_COLUMN = "_refdesk_matched_rows"
# Each multi-value filter's match bitmask column (`MetricFilterMask`): `_refdesk_fmask_0`, `_refdesk_fmask_1`, ...,
# numbered by filter, or `_refdesk_fmask1_0`, ... when a group_by dimension already has one of those names.
METRIC_FILTER_MASK_PREFIX = "_refdesk_fmask"
METRIC_DATE_BUCKET_COLUMN = "date_bucket"
# `date_grain` -> the DATE_TRUNC part: weeks start on Monday (ISO 8601 weeks), never BigQuery's default Sunday.
METRIC_DATE_GRAINS = {"day": "DAY", "week": "WEEK(MONDAY)", "month": "MONTH"}
# The types a dimension may have (agreed with Stringline): categorical flat scalars a typed parameter can hold.
METRIC_DIMENSION_TYPES = ("STRING", "INT64", "BOOL", "DATE")
MAX_METRIC_FILTERS = 10
MAX_METRIC_FILTER_VALUES = 50
MAX_METRIC_GROUP_BY = 3
MAX_METRIC_STRING_VALUE_CHARS = 512
# A refusal lists at most this many dimensions or enum values, then how many more there are.
MAX_LISTED_CHOICES = 25
_ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)


@dataclass(frozen=True)
class MetricFilter:
    """One checked run_metric filter: a caller-allowed dimension (its contract spelling and canonical type) and the
    values, each checked against that type and the dimension's enum. `many`: given as `values` (`IN`), else `value`."""

    column: str
    data_type: str
    values: tuple[str | int | bool, ...]
    many: bool

    def echo(self) -> dict[str, Any]:
        return {"column": self.column, **({"values": list(self.values)} if self.many else {"value": self.values[0]})}


@dataclass(frozen=True)
class MetricRequest:
    """What a run_metric call adds to the metric's own query: filters, groups (contract spellings) and a date grain."""

    filters: tuple[MetricFilter, ...] = ()
    group_by: tuple[str, ...] = ()
    date_grain: str | None = None

    @property
    def grouped(self) -> bool:
        return bool(self.group_by) or self.date_grain is not None


@dataclass(frozen=True)
class MetricFilterMask:
    """Which values of one multi-value filter matched any aggregated row, read in the same query: the INT64 column
    `name` has bit k set when a row held `values[k]`. `values` are the filter's distinct values in the caller's order,
    and `offsets` each one's first position in the query parameter `parameter`."""

    column: str
    name: str
    parameter: str
    values: tuple[str | int | bool, ...]
    offsets: tuple[int, ...]

    def unmatched(self, mask: int) -> list[str | int | bool]:
        """The values whose bit `mask` lacks, in the caller's order."""
        return [value for bit, value in enumerate(self.values) if not mask >> bit & 1]


@dataclass(frozen=True)
class MetricParameter:
    """One BigQuery query parameter of a compiled metric query: `= @name` with one value, or `IN UNNEST(@name)`."""

    name: str
    data_type: str
    values: tuple[str | int | bool, ...]
    array: bool

    def typed_values(self) -> list[str | int | bool | datetime.date]:
        """The values as BigQuery's client sends them: DATE values as dates."""
        if self.data_type == "DATE":
            return [datetime.date.fromisoformat(value) for value in self.values]
        return list(self.values)

    def cache_material(self) -> list[Any]:
        """Name, type, shape and each value tagged with its Python type, so `1`, `"1"` and `true` never collide."""
        return [self.name, self.data_type, self.array, [[type(value).__name__, value] for value in self.values]]


def _format_metric_literal(data_type: str, value: str | int | bool) -> str:
    """Format one validated `run_metric` filter value as a readable GoogleSQL literal for display SQL only.
    Executed queries still bind typed BigQuery parameters (`@p0`, ...); never use this output to bypass binding."""
    if data_type == "STRING":
        return exp.Literal.string(str(value)).sql(dialect="bigquery")
    if data_type == "BOOL":
        return "TRUE" if value else "FALSE"
    if data_type == "DATE":
        return f"DATE '{value}'"
    return str(value)


@dataclass(frozen=True)
class ExecutableMetric:
    """A metric `run_metric` may run: its aggregate over its one contracted source table, bounded on `date_field`."""

    metric: MetricSpec
    table: TableSpec
    date_field: str              # the contract's spelling
    columns: tuple[str, ...]     # the contract spelling of every column the expression reads
    expression_sql: str          # the expression, each column quoted in its contract spelling and `source_alias`-qualified
    source_alias: str = METRIC_SOURCE_ALIAS  # the table's range variable (`_metric_source_alias`)

    @property
    def table_key(self) -> TableKey:
        return (self.table.project, self.table.dataset, self.table.table)

    def column_sql(self, name: str) -> str:
        """`name` (a contract spelling) as the compiled query reads it: quoted and qualified with `source_alias`."""
        return exp.column(name, table=self.source_alias, quoted=True).sql(dialect="bigquery")

    def sql(self, start: datetime.date, end: datetime.date) -> str:
        """The scalar query `run_metric` runs for start..end with no filters (`query`)."""
        return self.query(start, end)[0]

    def filter_masks(self, request: MetricRequest) -> tuple[MetricFilterMask, ...]:
        """One match bitmask for each filter of `request` with at least two distinct values (`MetricFilterMask`), named
        so that no group_by dimension shares the name, letter case aside."""
        taken = {name.lower() for name in request.group_by}
        candidates = [
            (number, item, list(dict.fromkeys((type(value), value) for value in item.values)))
            for number, item in enumerate(request.filters)
        ]
        candidates = [(number, item, distinct) for number, item, distinct in candidates if len(distinct) >= 2]
        prefix, attempt = f"{METRIC_FILTER_MASK_PREFIX}_", 0
        while any(f"{prefix}{number}".lower() in taken for number, _, _ in candidates):
            attempt += 1
            prefix = f"{METRIC_FILTER_MASK_PREFIX}{attempt}_"
        return tuple(
            MetricFilterMask(
                column=item.column, name=f"{prefix}{number}", parameter=f"p{number}",
                values=tuple(value for _, value in distinct),
                offsets=tuple(
                    next(i for i, value in enumerate(item.values) if (type(value), value) == key) for key in distinct
                ),
            )
            for number, item, distinct in candidates
        )

    def _mask_sql(self, mask: MetricFilterMask) -> str:
        """`mask` as a projection: each row's bit for the value it holds, OR-ed over the rows aggregated (0 for none).
        A simple CASE names the column once, so ten 50-value filters on long column names stay far below
        `max_sql_chars`. It stops at the first equal value, so on a case-insensitive collated column two spellings of
        one value set only the first bit (accepted: such columns are rare, and the metric value is unaffected)."""
        cases = " ".join(
            f"WHEN @{mask.parameter}[OFFSET({offset})] THEN {1 << bit}" for bit, offset in enumerate(mask.offsets)
        )
        name = exp.to_identifier(mask.name, quoted=True).sql(dialect="bigquery")
        return f"COALESCE(BIT_OR(CASE {self.column_sql(mask.column)} {cases} ELSE 0 END), 0) AS {name}"

    def query(
        self, start: datetime.date, end: datetime.date, request: MetricRequest | None = None, *,
        include_masks: bool = True, literals: bool = False,
    ) -> tuple[str, tuple[MetricParameter, ...]]:
        """The one query `run_metric` runs for start..end, both days included, and its query parameters.

        Dates are emitted as typed DATE literals from date objects and every identifier is the operator's own, quoted;
        caller values reach BigQuery only as typed query parameters (`= @p0`, `IN UNNEST(@p1)`), never as SQL text.
        The table is read through `source_alias`, and every column is qualified with it. Without `group_by` or
        `date_grain` the query returns one row, the value and the number of rows it aggregated; with them, one row per
        group, ordered by the groups. Each filter with two or more distinct values adds its match bitmask
        (`filter_masks`), computed from the rows already read: no column or byte more. `include_masks=False` leaves
        them out (the same query otherwise). `literals` writes the filter values as text, for `display_sql` only."""
        for day in (start, end):
            if type(day) is not datetime.date:
                raise TypeError(f"run_metric dates must be datetime.date (got {type(day).__name__})")
        request = request or MetricRequest()
        table = exp.Table(
            this=exp.to_identifier(self.table.table, quoted=True),
            db=exp.to_identifier(self.table.dataset, quoted=True),
            catalog=exp.to_identifier(self.table.project, quoted=True),
            alias=exp.TableAlias(this=exp.to_identifier(self.source_alias, quoted=True)),
        ).sql(dialect="bigquery")
        field = self.column_sql(self.date_field)
        where = [f"{field} >= DATE '{start.isoformat()}'", f"{field} <= DATE '{end.isoformat()}'"]
        parameters: list[MetricParameter] = []
        for number, item in enumerate(request.filters):
            parameter = MetricParameter(f"p{number}", item.data_type, item.values, item.many)
            operator = f"IN UNNEST(@{parameter.name})" if item.many else f"= @{parameter.name}"
            if literals:
                shown = ", ".join(_format_metric_literal(item.data_type, value) for value in item.values)
                operator = f"IN ({shown})" if item.many else f"= {shown}"
            where.append(f"{self.column_sql(item.column)} {operator}")
            parameters.append(parameter)
        source = f"FROM {table} WHERE {' AND '.join(where)}"
        masks = "".join(f", {self._mask_sql(mask)}" for mask in self.filter_masks(request)) if include_masks else ""
        if not request.grouped:
            return (
                f"SELECT {self.expression_sql} AS {METRIC_VALUE_COLUMN}, COUNT(*) AS {METRIC_MATCHED_ROWS_COLUMN}{masks} "
                f"{source}",
                tuple(parameters),
            )
        keys = [(self.column_sql(column), column) for column in request.group_by]
        if request.date_grain is not None:
            keys.insert(0, (f"DATE_TRUNC({field}, {METRIC_DATE_GRAINS[request.date_grain]})", METRIC_DATE_BUCKET_COLUMN))
        selected = ", ".join(f"{key} AS {exp.to_identifier(name, quoted=True).sql(dialect='bigquery')}" for key, name in keys)
        return (
            f"SELECT {selected}, {self.expression_sql} AS {METRIC_VALUE_COLUMN}{masks} {source} "
            f"GROUP BY {', '.join(key for key, _ in keys)} ORDER BY {', '.join(f'{key} ASC' for key, _ in keys)}",
            tuple(parameters),
        )

    def display_sql(self, start: datetime.date, end: datetime.date, request: MetricRequest | None = None) -> str:
        """`query` without its match bitmasks and with each filter value written as a literal: shown, never executed."""
        return self.query(start, end, request, include_masks=False, literals=True)[0]


def executable_metric(metric: MetricSpec, config: GatewayConfig) -> ExecutableMetric:
    """`metric` checked as an executable metric of `config`; ValueError naming what keeps it discovery-only."""

    def fail(why: str) -> ValueError:
        return ValueError(
            f"Metric `{metric.name}` is marked executable, but {why} Set `executable: false` to keep it "
            "discovery-only (get_metric), or back it with a curated view."
        )

    if len(metric.source_tables) != 1:
        raise fail(
            f"run_metric reads exactly one source table (it declares {len(metric.source_tables)}); a multi-table "
            "metric is never joined implicitly."
        )
    found = config.find_table(metric.source_tables[0])
    # The effective declaration of that physical table, as Layer 3 enforces it: a `gateway.yaml` overlay with another
    # `id` supersedes the contract the metric's source names, for its columns, dimensions and policy tags alike.
    table = config.find_physical(found.project, found.dataset, found.table) if found is not None else None
    if table is None or not table.columns:
        raise fail(f"its source table `{metric.source_tables[0]}` is not a declared table with a column contract.")
    if dataset_key(table.project, table.dataset) not in {dataset_key(p, d) for p, d in config.allowed_datasets}:
        raise fail(f"its source table `{table.fq_name}` is outside allowed_datasets.")
    try:
        check_table_name(table.fq_name)
    except QueryRejected:
        raise fail("its source table name is not a plain BigQuery table name.") from None
    contract = table.column_map()
    date_column = contract.get(metric.date_field.lower()) if metric.date_field else None
    if date_column is None:
        raise fail(f"its `date_field` ({metric.date_field or 'missing'}) is not a column of `{table.short_name}`'s contract.")
    if date_column.data_type.strip().upper() != "DATE":
        raise fail(
            f"its `date_field` `{date_column.name}` is {date_column.data_type}, not DATE (TIMESTAMP and DATETIME are "
            "not supported yet)."
        )
    if table.require_partition_filter and (
        not table.partition_field or table.partition_field.lower() != date_column.name.lower()
    ):
        raise fail(
            f"`{table.short_name}` requires a partition filter on `{table.partition_field or 'an undeclared column'}`, "
            f"which is not its `date_field` `{date_column.name}`; run_metric never scans a table unpruned."
        )
    try:
        tree, columns = parse_metric_aggregate(metric.sql_expression)
    except ValueError as exc:
        raise fail(f"its SQL is not a supported aggregate expression: {exc}.") from None
    if unknown := [column for column in columns if column not in contract]:
        raise fail(f"its SQL reads `{unknown[0]}`, which is not in `{table.short_name}`'s contract.")
    engine = PolicyEngine(config)
    for column in (date_column, *(contract[name] for name in columns)):
        if (denied := engine.gateway_denial(table, column)) is not None:
            raise fail(f"it reads `{column.name}`, which this gateway never serves ({denied.rule_id}).")
    alias = _metric_source_alias(table)
    tree = tree.copy()
    for column in tree.find_all(exp.Column):
        column.set("this", exp.to_identifier(contract[column.name.lower()].name, quoted=True))
        column.set("table", exp.to_identifier(alias, quoted=True))
    compiled = ExecutableMetric(
        metric=metric, table=table, date_field=date_column.name,
        columns=tuple(contract[column].name for column in columns), expression_sql=tree.sql(dialect="bigquery"),
        source_alias=alias,
    )
    # Layers 1-2 depend on neither the caller nor the dates (every date prints 10 characters), so they run here once:
    # a metric they would refuse fails the load, not a request.
    sample = compiled.sql(datetime.date(2000, 1, 1), datetime.date(2000, 1, 1))
    try:
        check_sql_text(sample, max_chars=config.limits.max_sql_chars)
        facts = analyze_sql_ast(sample, config.data_project, config.default_dataset)
    except QueryRejected as exc:
        raise fail(f"its compiled query fails the SQL guard: {exc}") from None
    if [physical_key(*key) for key in facts.direct_tables] != [physical_key(*compiled.table_key)]:
        raise fail("its compiled query does not read exactly its source table.")
    # Layer 2 must resolve every name to a column of that table through the alias: never the whole row, a correlated
    # or alias-shadowed name, or a column the expression and date_field do not account for.
    expected = {date_column.name.lower(), *columns}
    if set(facts.table_columns.get(facts.direct_tables[0], ())) != expected or (
        facts.star_tables or facts.conditional_refs or facts.using_sides
    ):
        raise fail("its compiled query does not read exactly its declared columns.")
    return compiled


def validate_executable_metrics(
    config: GatewayConfig,
) -> tuple[dict[str, ExecutableMetric], list[tuple[MetricSpec, str]]]:
    """Every executable metric of `config` checked (`executable_metric`), without stopping at the first that fails:
    (the valid ones by metric_id, `(metric, reason)` for each invalid one, in config order). A metric whose name or
    metric_id also names another metric is invalid, so `run_metric`'s exact lookup is never ambiguous."""
    metrics = config.metrics
    valid: dict[str, ExecutableMetric] = {}
    invalid: list[tuple[MetricSpec, str]] = []
    for index, metric in enumerate(metrics):
        if not metric.executable:
            continue
        own = {metric.name.lower(), metric.metric_id.lower()}
        if any(i != index and {m.name.lower(), m.metric_id.lower()} & own for i, m in enumerate(metrics)):
            invalid.append((metric, (
                f"Metric `{metric.name}` is marked executable, but its name or metric_id also names another metric; "
                "run_metric needs a unique exact name."
            )))
            continue
        try:
            valid[metric.metric_id] = executable_metric(metric, config)
        except ValueError as exc:
            invalid.append((metric, str(exc)))
    return valid, invalid


def check_executable_metrics(config: GatewayConfig) -> dict[str, ExecutableMetric]:
    """Every executable metric of `config` by metric_id, checked (`validate_executable_metrics`); ValueError naming the
    first that fails. Serving (`SemanticEngine`, so `GatewayRuntime` and `refdesk serve`) and `spec-check` call this
    whatever the config was loaded with: no server starts, and no spec passes, with a broken executable metric."""
    valid, invalid = validate_executable_metrics(config)
    if invalid:
        raise ValueError(invalid[0][1])
    return valid


def metric_dimension_problem(column: ColumnSpec) -> str | None:
    """Why `column`, declared `semantic_type: dimension`, is not one run_metric may filter or group by (None: it is).

    An eligible dimension is a STRING, INT64, BOOL or DATE column labelled `personal_data: none`, with no BigQuery
    policy tag, whose enum (if any) holds only values of that type. Any other dimension is left out, never a load
    failure; `refdesk inspect` reports it."""
    kind = canonical_type(column.data_type)
    if kind not in METRIC_DIMENSION_TYPES:
        return f"its type {column.data_type or '(none)'} is not STRING, INT64, BOOL or DATE"
    if column.personal_data.strip().lower() != "none":
        return f"it is labelled personal_data {column.personal_data.strip() or '(unlabelled)'}, not none"
    if column.expected_policy_tag:
        return "it carries a BigQuery policy tag"
    for value in column.enum_values:
        if metric_value_problem(kind, value) is not None:
            return f"its enum value {_shown(value)} is not a {kind} value"
    return None


def metric_dimensions(table: TableSpec) -> tuple[ColumnSpec, ...]:
    """The eligible dimensions of `table` (`metric_dimension_problem`), in contract order, before any caller policy."""
    return tuple(
        column for column in table.columns
        if column.semantic_type == "dimension" and metric_dimension_problem(column) is None
    )


def metric_value_problem(kind: str, value: Any) -> str | None:
    """What a filter value on a `kind` dimension must be, when `value` is not one (None: it is)."""
    if kind == "STRING":
        ok = isinstance(value, str) and len(value) <= MAX_METRIC_STRING_VALUE_CHARS and _is_unicode(value)
        return None if ok else f"valid Unicode text of at most {MAX_METRIC_STRING_VALUE_CHARS} characters"
    if kind == "INT64":
        return None if type(value) is int and -(2**63) <= value < 2**63 else "a whole number within INT64"
    if kind == "BOOL":
        return None if type(value) is bool else "true or false"
    if kind == "DATE":
        if isinstance(value, str) and _ISO_DATE.fullmatch(value):
            try:
                datetime.date.fromisoformat(value)
                return None
            except ValueError:
                pass
        return "a calendar date written YYYY-MM-DD"
    return "a value of a supported dimension type"  # unreachable: eligible dimensions have one of the four types


def _is_unicode(text: str) -> bool:
    """Whether `text` is valid Unicode: a lone UTF-16 surrogate (`"\\ud800"`) can be decoded from JSON but never
    encoded as UTF-8, so BigQuery could not receive it as a STRING parameter."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _shown(value: Any) -> str:
    """`value` as JSON, so the text `"1"`, the number `1` and `true` read differently in a message. Anything JSON
    cannot write (a Python `set` from a direct caller) is shown as its text."""
    return json.dumps(value, default=str)[:80]


def _listed(items: list[str]) -> str:
    """`items` joined for a refusal, at most MAX_LISTED_CHOICES of them, then how many more there are."""
    shown = ", ".join(items[:MAX_LISTED_CHOICES])
    more = len(items) - MAX_LISTED_CHOICES
    return f"{shown} and {more} more" if more > 0 else shown


class MetricRequestError(ValueError):
    """A refused run_metric request. `code` says which check refused it without quoting the caller's text, for
    telemetry: bad_shape, bad_date_grain, unknown_dimension, reserved_name, bad_value or too_large."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


def metric_request(
    compiled: ExecutableMetric,
    dimensions: tuple[ColumnSpec, ...] | list[ColumnSpec],
    filters: Any = None,
    group_by: Any = None,
    date_grain: Any = None,
) -> MetricRequest:
    """`filters`, `group_by` and `date_grain` of one run_metric call, checked; MetricRequestError (a ValueError) with
    the caller's answer.

    `dimensions` are the dimensions this caller may use (eligible, and readable by its groups): a name outside them
    is refused with one message that lists only those and never repeats the name, the same whether the column is
    missing, not a dimension, not eligible or denied to the caller. Each value must have the dimension's type exactly
    (`true` is never `1`) and be one of its enum values when it declares some."""
    allowed = {column.name.lower(): column for column in dimensions}

    def refuse(message: str, code: str) -> MetricRequestError:
        return MetricRequestError(message, code)

    if date_grain is not None and (not isinstance(date_grain, str) or date_grain not in METRIC_DATE_GRAINS):
        raise refuse("`date_grain` must be day, week (weeks start on Monday) or month.", "bad_date_grain")
    if filters is None:
        filters = []
    if not isinstance(filters, list) or len(filters) > MAX_METRIC_FILTERS:
        raise refuse(f"`filters` must be a list of at most {MAX_METRIC_FILTERS} filters.", "bad_shape")
    if group_by is None:
        group_by = []
    if not isinstance(group_by, list) or len(group_by) > MAX_METRIC_GROUP_BY or any(
        not isinstance(name, str) or not name for name in group_by
    ):
        raise refuse(f"`group_by` must be a list of at most {MAX_METRIC_GROUP_BY} dimension names.", "bad_shape")
    if len({name.lower() for name in group_by}) != len(group_by):
        raise refuse("`group_by` names a dimension more than once.", "bad_shape")
    for item in filters:
        keys = set(item) if isinstance(item, dict) else set()
        if keys not in ({"column", "value"}, {"column", "values"}) or not isinstance(item["column"], str):
            raise refuse(
                'Each filter must be {"column": "<dimension>", "value": <value>} or '
                '{"column": "<dimension>", "values": [<value>, ...]}, with no other keys.',
                "bad_shape",
            )
        if "values" in item and (
            not isinstance(item["values"], list) or not 1 <= len(item["values"]) <= MAX_METRIC_FILTER_VALUES
        ):
            raise refuse(f"A filter's `values` must be a list of 1 to {MAX_METRIC_FILTER_VALUES} values.", "bad_shape")
    if len({item["column"].lower() for item in filters}) != len(filters):
        raise refuse("`filters` names a dimension more than once; use `values` for several values.", "bad_shape")
    if any(name.lower() not in allowed for name in [item["column"] for item in filters] + group_by):
        usable = [f"`{column.name}`" for column in sorted(dimensions, key=lambda c: c.name.lower())]
        raise refuse(
            f"A name in `filters` or `group_by` is not a dimension you can filter or group `{compiled.metric.name}` by. "
            f"Its dimensions you can use: {_listed(usable) or 'none'}.",
            "unknown_dimension",
        )
    if date_grain is not None and METRIC_DATE_BUCKET_COLUMN in {name.lower() for name in group_by}:
        raise refuse(
            f"`{METRIC_DATE_BUCKET_COLUMN}` names the date bucket column, so it cannot also be a `group_by` dimension "
            "with `date_grain`.",
            "reserved_name",
        )
    if METRIC_VALUE_COLUMN in {name.lower() for name in group_by}:
        raise refuse(
            f"`{METRIC_VALUE_COLUMN}` names the result column, so it cannot be a `group_by` dimension.", "reserved_name",
        )

    checked: list[MetricFilter] = []
    for item in filters:
        column = allowed[item["column"].lower()]
        kind = canonical_type(column.data_type) or ""
        values = tuple(item["values"]) if "values" in item else (item["value"],)
        for value in values:
            if (expected := metric_value_problem(kind, value)) is not None:
                raise refuse(f"A filter value for `{column.name}` must be {expected} (got {_shown(value)}).", "bad_value")
            if column.enum_values and not any(
                type(value) is type(choice) and value == choice for choice in column.enum_values
            ):
                choices = _listed([_shown(choice) for choice in column.enum_values])
                raise refuse(
                    f"A filter value for `{column.name}` must be one of: {choices} (got {_shown(value)}).", "bad_value",
                )
        checked.append(MetricFilter(column.name, kind, values, "values" in item))
    return MetricRequest(
        filters=tuple(checked), group_by=tuple(allowed[name.lower()].name for name in group_by), date_grain=date_grain,
    )


def check_table_name(name: str) -> str:
    """Validate a `table`, `dataset.table` or `project.dataset.table` name (project may contain hyphens)."""
    cleaned = (name or "").strip().strip("`")
    parts = cleaned.split(".")
    if not (1 <= len(parts) <= 3):
        raise QueryRejected("Table names may contain only letters, digits, underscores, and optional project.dataset prefixes.", error_class="syntax_error")
    project_ok = len(parts) < 3 or bool(TABLE_NAME.match(parts[0]) or PROJECT_ID.match(parts[0]))
    names = parts[-2:]
    if not project_ok or not all(TABLE_NAME.match(p) for p in names):
        raise QueryRejected(
            "Table names may contain only letters, digits, underscores, and optional project.dataset prefixes "
            "(GCP project IDs may also contain hyphens).",
            error_class="syntax_error",
        )
    if any(p.upper().startswith(_METADATA_PREFIXES) for p in names):
        raise QueryRejected("Wildcard and metadata tables are not allowed.", error_class="wildcard_or_metadata")
    return cleaned


def _normalized_code(code: str) -> str:
    norm = re.sub(r"''", "?", code)
    norm = re.sub(r"\b\d+(?:\.\d+)?\b", "?", norm)
    return re.sub(r"\s+", " ", norm).strip().lower()


def sql_fingerprint(sql: str) -> str:
    """Normalize literals and whitespace so recurring analytical shapes cluster without exposing values."""
    try:
        code = code_view(sql or "")
    except QueryRejected:
        code = sql or ""  # a hash input only: the text itself is never returned
    return hashlib.sha256(_normalized_code(code).encode("utf-8")).hexdigest()[:16]


def sql_shape(sql: str) -> str:
    """The normalized text `sql_fingerprint` hashes, for local display only: string and bytes literals, numbers and
    comments removed, whitespace collapsed, lowercased. Hex and exponent numbers are also replaced.

    Fails closed: SQL the lexer cannot read, or that does not parse as one GoogleSQL query with a select list
    (plain words, `SELECT FROM`), raises ValueError instead of returning text. The parser's own message quotes the
    query, so it is never passed on.
    """
    try:
        code = code_view(sql or "")
    except QueryRejected as exc:
        raise ValueError(f"No SQL shape: the query cannot be tokenized ({exc}).") from None
    if not code.strip():
        raise ValueError("No SQL shape: the query is empty.")
    try:
        tree = sqlglot.parse_one(sql, read="bigquery")
    except Exception:  # sqlglot raises several error types on malformed SQL; each one means "no shape"
        tree = None
    if not isinstance(tree, exp.Query) or any(not select.expressions for select in tree.find_all(exp.Select)):
        raise ValueError("No SQL shape: the text does not parse as one GoogleSQL query.")
    code = re.sub(r"(?i)\b(?:0x[0-9a-f]+|\d+(?:\.\d*)?e[+-]?\d+)\b", "?", code)
    return _normalized_code(code)


def classify_error(message: str) -> str:
    """Deterministic classification of BigQuery / gateway errors for telemetry analytics."""
    m = (message or "").lower()
    if "not found: table" in m or "no table" in m:
        return "missing_table"
    if "unrecognized name" in m or "name " in m and "not found inside" in m:
        return "missing_column"
    if "cannot access field" in m or "struct<" in m:
        return "cte_shadowing"
    if "partition" in m and ("filter" in m or "elimination" in m):
        return "missing_partition_filter"
    if "bytes billed" in m or "would scan" in m or "exceeded" in m and "bytes" in m:
        return "bytes_cap"
    if "timeout" in m or "timed out" in m:
        return "timeout"
    if "syntax error" in m or "parse error" in m:
        return "syntax_error"
    if "policy" in m or "restricted" in m or "forbidden" in m or "not permitted" in m:
        return "policy_denied"
    return "other"


def label_value(text: str) -> str:
    """BigQuery job label value: lowercase letters, digits, '-' and '_', max 63 chars."""
    return re.sub(r"[^a-z0-9_-]", "_", (text or "unknown").lower())[:63] or "unknown"


def jsonable(value):
    """A BigQuery cell as JSON. NUMERIC and BIGNUMERIC (`Decimal`) become exact fixed-point strings, as BigQuery's own
    REST API returns them; a float would round past 15-17 significant digits."""
    if isinstance(value, (datetime.date, datetime.datetime, datetime.time)):
        return value.isoformat()
    if isinstance(value, decimal.Decimal):
        return format(value, "f") if value.is_finite() else str(value)
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {k: jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    return value
