"""BigQuery SQL to DuckDB SQL for the eval warehouse.

Everything runs on sqlglot's BigQuery AST: parse, refuse local-engine escape hatches, bind query parameters as typed
literals, pin the clocks to the warehouse's `now`, resolve every table name to what the warehouse stores, annotate
BigQuery output types, then apply the rewrites DuckDB needs. SQL the warehouse cannot run faithfully raises
`HarnessUnsupportedSQL`; it is a fault of the harness, never graded against the agent.
"""
from __future__ import annotations

import datetime as dt
import decimal
import re
import zoneinfo
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import sqlglot
from google.api_core import exceptions as gexc
from sqlglot import exp
from sqlglot.errors import ErrorLevel, OptimizeError, SqlglotError
from sqlglot.optimizer.annotate_types import annotate_types
from sqlglot.optimizer.qualify import qualify
from sqlglot.schema import MappingSchema

TableKey = tuple[str, str, str]  # (project, dataset, table) as BigQuery names it
# Table functions and functions that reach outside the in-memory catalogs. BigQuery has none of these names, so a
# query using one is refused like BigQuery refuses an unknown function, before DuckDB sees it.
DENIED_FUNCTION_PREFIXES = (
    "read_", "parquet_", "sniff_", "glob", "duckdb_", "pragma_", "iceberg_", "delta_", "query", "getenv",
    "getvariable", "current_setting", "http", "s3", "file", "load", "install", "attach", "copy", "export", "import",
    "external_", "sql_auto_complete", "which_secret", "json_execute_serialized_sql",
    "__eval",  # the warehouse's own macros (seed.MACROS)
)
NUMERIC_DIV = "__eval_numeric_div"  # exact NUMERIC division, a macro on every warehouse connection (seed.MACROS)
NUMERIC_AVG, NUMERIC_UNSCALED = "__eval_numeric_avg", "__eval_unscaled"  # exact NUMERIC AVG (seed.MACROS)
_SRC_CATALOG, _SRC_DATASET = "__eval", "__src"
_NUMERIC_PARAMS = (38, 9)


class HarnessUnsupportedSQL(RuntimeError):
    """BigQuery SQL the local warehouse cannot run faithfully: a harness gap, not an agent error."""


def bad_request(message: str, reason: str = "invalidQuery") -> gexc.BadRequest:
    return gexc.BadRequest(message, errors=[{"reason": reason, "message": message}])


def not_found(message: str) -> gexc.NotFound:
    return gexc.NotFound(message, errors=[{"reason": "notFound", "message": message}])


@dataclass(frozen=True)
class Scan:
    """What the dry-run estimate needs about a relation: its physical table and the columns it exposes."""
    base: TableKey
    declared_bytes: int
    widths: Mapping[str, int]            # every physical column of the base table (lowercased) -> bytes per row
    visible: frozenset[str]              # columns this relation exposes (lowercased)
    partition_column: str | None = None
    partition_days: int | None = None


@dataclass(frozen=True)
class Source:
    """What one BigQuery table name reads in the local warehouse."""
    key: TableKey
    replacement: exp.Expression          # DuckDB table, or subquery, that stands in for the name
    columns: Mapping[str, str]           # output column -> BigQuery type, for type annotation
    referenced: tuple[TableKey, ...]     # what a dry run lists in `referencedTables`
    scan: Scan
    cacheable: bool = True               # False once the source can change between identical queries


@dataclass(frozen=True)
class Prepared:
    tree: exp.Expression                 # BigQuery AST, parameters bound and clocks pinned (the estimator's input)
    statement_type: str
    sources: tuple[Source, ...]          # in first-reference order, one per distinct table key
    duck_sql: str | None                 # None when the statement is not a query
    output_types: tuple[exp.DataType | None, ...] | None


def parse_bigquery(sql: str) -> exp.Expression:
    try:
        statements = [s for s in sqlglot.parse(sql, read="bigquery") if s is not None]
    except SqlglotError as exc:
        raise HarnessUnsupportedSQL(f"sqlglot cannot parse this BigQuery SQL: {exc}"[:500]) from exc
    if len(statements) != 1:
        raise HarnessUnsupportedSQL(f"expected one statement, got {len(statements)} (scripts are not supported)")
    return statements[0]


def _function_name(node: exp.Func) -> str:
    return (node.name if isinstance(node, exp.Anonymous) else node.sql_name()).lower()


def validate_local_surface(tree: exp.Expression) -> None:
    """Refuse table functions and external readers; BigQuery would not know them either."""
    for node in tree.walk():
        if isinstance(node, exp.Table) and not isinstance(node.this, exp.Identifier):
            raise bad_request(f"Table-valued function not found: {node.this.sql('bigquery')[:80]}")
        if isinstance(node, exp.Func) and _function_name(node).startswith(DENIED_FUNCTION_PREFIXES):
            raise bad_request(f"Function not found: {_function_name(node)}")


def statement_type(tree: exp.Expression) -> str:
    if isinstance(tree, exp.Query):
        return "SELECT"
    if isinstance(tree, exp.Create):
        return f"CREATE_{(tree.args.get('kind') or 'TABLE').upper()}"
    if isinstance(tree, exp.Drop):
        return f"DROP_{(tree.args.get('kind') or 'TABLE').upper()}"
    for kind, name in ((exp.Insert, "INSERT"), (exp.Update, "UPDATE"), (exp.Delete, "DELETE"), (exp.Merge, "MERGE"),
                       (exp.Alter, "ALTER_TABLE")):
        if isinstance(tree, kind):
            return name
    raise HarnessUnsupportedSQL(f"unsupported statement kind {type(tree).__name__}")


# --- Parameters and clocks -----------------------------------------------------------------------------------------

def _bq_type(name: str) -> exp.DataType:
    return exp.DataType.build(name, dialect="bigquery")


def _typed(value: str, type_name: str) -> exp.Expression:
    return exp.cast(exp.Literal.string(value), _bq_type(type_name))


def _timestamp_text(value: Any) -> str:
    if isinstance(value, dt.datetime):
        aware = value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
        return aware.astimezone(dt.timezone.utc).isoformat()
    return str(value)


def _scalar_literal(type_name: str, value: Any) -> exp.Expression:
    t = type_name.upper()
    t = {"INTEGER": "INT64", "FLOAT": "FLOAT64", "BOOLEAN": "BOOL", "DECIMAL": "NUMERIC", "BIGDECIMAL": "BIGNUMERIC"}.get(t, t)
    if t not in {"INT64", "FLOAT64", "NUMERIC", "BIGNUMERIC", "BOOL", "STRING", "DATE", "DATETIME", "TIMESTAMP", "TIME"}:
        raise HarnessUnsupportedSQL(f"query parameters of type {type_name} are not supported")
    if value is None:
        return exp.cast(exp.null(), _bq_type(t))
    if t == "INT64":
        if isinstance(value, bool) or int(value) != value:
            raise bad_request(f"Query parameter value {value!r} is not a valid INT64.")
        return exp.Literal.number(int(value))
    if t == "FLOAT64":
        return _typed(repr(float(value)), t)
    if t in ("NUMERIC", "BIGNUMERIC"):
        return _typed(str(decimal.Decimal(str(value))), t)
    if t == "BOOL":
        return exp.Boolean(this=bool(value))
    if t == "STRING":
        return exp.Literal.string(str(value))
    if t == "TIMESTAMP":
        return _typed(_timestamp_text(value), t)
    return _typed(value.isoformat() if hasattr(value, "isoformat") else str(value), t)


def _parameter_literal(param: Any) -> exp.Expression:
    if hasattr(param, "array_type"):
        array_type = param.array_type
        if not isinstance(array_type, str):
            raise HarnessUnsupportedSQL("ARRAY<STRUCT> query parameters are not supported")
        items = [_scalar_literal(array_type, v) for v in param.values]
        if not items:
            return exp.cast(exp.Array(expressions=[]), _bq_type(f"ARRAY<{_scalar_literal(array_type, None).to.sql('bigquery')}>"))
        return exp.Array(expressions=items)
    if hasattr(param, "type_") and hasattr(param, "value"):
        return _scalar_literal(param.type_, param.value)
    raise HarnessUnsupportedSQL(f"query parameter {type(param).__name__} is not supported")


def bind_parameters(tree: exp.Expression, parameters: Sequence[Any] | None) -> None:
    """Replace `@name` with typed literals of the bound values."""
    if any(True for _ in tree.find_all(exp.Placeholder)):
        raise HarnessUnsupportedSQL("positional query parameters are not supported")
    by_name: dict[str, Any] = {}
    for param in parameters or ():
        if not getattr(param, "name", None):
            raise HarnessUnsupportedSQL("positional query parameters are not supported")
        by_name[param.name.lower()] = param
    for node in list(tree.find_all(exp.Parameter)):
        param = by_name.get(node.name.lower())
        if param is None:
            raise bad_request(f"Query parameter '{node.name}' not found at [1:1]")
        node.replace(_parameter_literal(param))


def _zone(node: exp.Expression) -> zoneinfo.ZoneInfo:
    arg = node.this
    if arg is None:
        return zoneinfo.ZoneInfo("UTC")
    if not (isinstance(arg, exp.Literal) and arg.is_string):
        raise HarnessUnsupportedSQL("a clock function with a non-literal time zone is not supported")
    try:
        return zoneinfo.ZoneInfo(arg.this)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError) as exc:
        raise bad_request(f"Invalid time zone: {arg.this}") from exc


def pin_clocks(tree: exp.Expression, now_utc: dt.datetime) -> None:
    """Every clock in the statement reads the warehouse's `now`, as BigQuery reads one instant per statement."""
    for node in list(tree.find_all(exp.CurrentTimestamp)):
        node.replace(_typed(now_utc.isoformat(), "TIMESTAMP"))
    for node in list(tree.find_all(exp.CurrentDate)):
        node.replace(_typed(now_utc.astimezone(_zone(node)).date().isoformat(), "DATE"))
    for node in list(tree.find_all(exp.CurrentDatetime)):
        node.replace(_typed(now_utc.astimezone(_zone(node)).replace(tzinfo=None).isoformat(sep=" "), "DATETIME"))
    for node in list(tree.find_all(exp.CurrentTime)):
        node.replace(_typed(now_utc.astimezone(_zone(node)).time().isoformat(), "TIME"))


# --- Table resolution ----------------------------------------------------------------------------------------------

def _table_key(node: exp.Table, *, job_project: str, default_dataset: tuple[str, str] | None, location: str) -> TableKey:
    name = node.name
    if "*" in name or "$" in name:
        raise HarnessUnsupportedSQL(f"wildcard tables and partition decorators are not supported: {name}")
    if name.upper().startswith("INFORMATION_SCHEMA."):
        region = node.db
        if not region.lower().startswith("region-"):
            raise HarnessUnsupportedSQL("dataset-qualified INFORMATION_SCHEMA views are not supported")
        if region.lower() != f"region-{location.lower()}":
            raise not_found(f"Not found: Dataset {node.catalog or job_project}:{region} was not found in location {location}")
        return (node.catalog or job_project, region.lower(), name.upper())
    if node.catalog:
        return (node.catalog, node.db, name)
    if node.db:
        return (job_project, node.db, name)
    if default_dataset is None:
        raise bad_request(f'Table "{name}" must be qualified with a dataset (e.g. dataset.table).')
    return (default_dataset[0], default_dataset[1], name)


def cte_binding(node: exp.Table) -> exp.CTE | None:
    """The CTE a table name refers to where it stands, by GoogleSQL scoping, or None for a physical table.

    A WITH clause's CTEs are visible in its query body (and any subquery in it). Inside the clause, a plain WITH
    shows each CTE only the CTEs before it; WITH RECURSIVE shows every CTE all of them, itself and later ones
    included. The nearest enclosing WITH that defines the name wins, so a CTE defined inside a derived table never
    hides a physical table (or an outer CTE) of the same name in an enclosing query.
    """
    if node.db or node.catalog:
        return None
    name = node.name.lower()
    child, parent = node, node.parent
    while parent is not None:
        visible: list[exp.CTE] = []
        if isinstance(parent, exp.With):
            ctes = parent.expressions
            index = next((i for i, cte in enumerate(ctes) if cte is child), len(ctes))
            visible = ctes if parent.args.get("recursive") else ctes[:index]
        elif isinstance(with_ := parent.args.get("with_"), exp.With) and with_ is not child:
            visible = with_.expressions
        bound = next((cte for cte in visible if cte.alias_or_name.lower() == name), None)
        if bound is not None:
            return bound
        child, parent = parent, parent.parent
    return None


def is_cte_reference(node: exp.Table) -> bool:
    """Whether a table name refers to a CTE visible where it stands (see `cte_binding`)."""
    return cte_binding(node) is not None


def resolve_tables(
    tree: exp.Expression,
    sources: Mapping[TableKey, Source],
    *,
    job_project: str,
    default_dataset: tuple[str, str] | None,
    location: str,
) -> tuple[Source, ...]:
    """Mark every table name with the source it reads (`meta["eval_source"]`); raise like BigQuery on unknown ones."""
    aliases = {n.alias_or_name.lower() for n in tree.find_all(exp.Table, exp.Subquery, exp.Unnest) if n.alias_or_name}
    datasets = {(p, d) for p, d, _ in sources}
    used: dict[TableKey, int] = {}
    ordered: list[Source] = []
    for node in tree.find_all(exp.Table):
        if is_cte_reference(node):
            continue
        if not node.catalog and node.db and node.db.lower() in aliases:
            raise HarnessUnsupportedSQL(f"implicit UNNEST of {node.db}.{node.name} is not supported")
        extra = sorted(k for k, v in node.args.items() if v is not None and k not in {"this", "db", "catalog", "alias"})
        if extra:
            raise HarnessUnsupportedSQL(f"table modifiers are not supported: {', '.join(extra)}")
        key = _table_key(node, job_project=job_project, default_dataset=default_dataset, location=location)
        source = sources.get(key)
        if source is None:
            project, dataset, table = key
            if (project, dataset) in datasets:
                raise not_found(f"Not found: Table {project}:{dataset}.{table} was not found in location {location}")
            raise not_found(f"Not found: Dataset {project}:{dataset} was not found in location {location}")
        if key not in used:
            used[key] = len(ordered)
            ordered.append(source)
        node.meta["eval_source"] = used[key]
    return tuple(ordered)


def _alias(node: exp.Table) -> str:
    return node.alias or node.name.split(".")[-1]


def _substitute(tree: exp.Expression, make: Any) -> exp.Expression:
    out = tree.copy()
    for node in list(out.find_all(exp.Table)):
        index = node.meta.get("eval_source")
        if index is not None:
            node.replace(make(index, node))
    return out


def _typed_tree(tree: exp.Expression) -> exp.Expression:
    return _substitute(
        tree, lambda i, n: exp.Table(
            this=exp.to_identifier(f"t{i}"), db=exp.to_identifier(_SRC_DATASET), catalog=exp.to_identifier(_SRC_CATALOG),
            alias=exp.TableAlias(this=exp.to_identifier(_alias(n))),
        ),
    )


def _schema(sources: Sequence[Source]) -> MappingSchema:
    tables = {f"t{i}": dict(s.columns) or {"__none": "STRING"} for i, s in enumerate(sources)}
    return MappingSchema({_SRC_CATALOG: {_SRC_DATASET: tables}} if tables else None, dialect="bigquery")


def _annotate(tree: exp.Expression, schema: MappingSchema) -> exp.Expression | None:
    try:
        typed = qualify(tree, schema=schema, dialect="bigquery", validate_qualify_columns=False,
                        quote_identifiers=False, identify=False)
        return annotate_types(typed, schema=schema, dialect="bigquery")
    except (SqlglotError, KeyError, ValueError, TypeError, AttributeError):
        return None


def annotate(tree: exp.Expression, sources: Sequence[Source]) -> exp.Expression | None:
    """A copy of `tree` typed by sqlglot's annotator (BigQuery rules), or None when it cannot be typed."""
    return _annotate(_typed_tree(tree), _schema(sources))


def calendar_predicate_sql(cond: exp.Expression, column: str) -> str:
    """DuckDB SQL for a predicate over one DATE column, typed by BigQuery's rules like the executor's queries.

    The estimator evaluates partition predicates on a generated calendar; NUMERIC divisions in them must be exact
    there too, or the calendar and the executor pick different dates.
    """
    probe = exp.select(exp.column(column)).from_("calendar").where(cond.copy())
    tag_divisions(probe)
    typed = _annotate(probe.copy(), MappingSchema({"calendar": {column: "DATE"}}, dialect="bigquery"))
    reject_inexact_numerics(probe, typed)
    where = rewrite_for_duckdb(probe, numeric_divisions(typed)).args["where"].this
    try:
        return where.sql(dialect="duckdb", unsupported_level=ErrorLevel.RAISE, comments=False)
    except SqlglotError as exc:
        raise HarnessUnsupportedSQL(f"cannot write partition predicate for DuckDB: {exc}"[:500]) from exc


def output_types(typed: exp.Expression | None) -> tuple[exp.DataType | None, ...] | None:
    """BigQuery's type of each output column of an `annotate`d tree; None where it cannot tell."""
    if typed is None:
        return None
    types = []
    for sel in typed.selects:
        t = sel.type
        types.append(None if t is None or t.this in (exp.DataType.Type.UNKNOWN, exp.DataType.Type.NULL) else t)
    return tuple(types)


_UNRESOLVED = re.compile(r"Column '([^']+)' could not be resolved|Unknown column: (\S+)")


_DIVISIONS = (exp.Div, exp.SafeDivide, exp.Avg)  # AVG is SUM / COUNT


def tag_divisions(tree: exp.Expression) -> None:
    """Number every division and AVG so its BigQuery type, found on an annotated copy, can be matched back."""
    for i, node in enumerate(tree.find_all(*_DIVISIONS)):
        node.meta["eval_div"] = i


_DECIMAL, _BIGDECIMAL = exp.DataType.Type.DECIMAL, exp.DataType.Type.BIGDECIMAL
# BigQuery computes these exactly for NUMERIC; DuckDB computes them as doubles.
_FLOAT_ONLY = (exp.Sqrt, exp.Pow, exp.Ln, exp.Log, exp.Exp)
_FLOATS = {exp.DataType.Type.DOUBLE, exp.DataType.Type.FLOAT}


def reject_inexact_numerics(tree: exp.Expression, typed: exp.Expression | None) -> None:
    """Refuse, before DuckDB runs, the NUMERIC and BIGNUMERIC values it would get wrong without saying so.

    BIGNUMERIC (76 digits, 38 decimal places) has no DuckDB type wide enough: it runs as DECIMAL(38, 5), so values
    lose places and division falls back to a double. NUMERIC square roots, powers, logarithms and exponentials are
    doubles in DuckDB too. Either could silently decide a comparison, so neither is run, wherever it appears.
    """
    if any(node.this == _BIGDECIMAL for node in tree.find_all(exp.DataType)):  # literals, casts, parameters
        raise HarnessUnsupportedSQL("BIGNUMERIC values cannot be represented exactly locally")
    if typed is None:
        return
    for node in typed.walk():
        dtype = node.type if isinstance(node, exp.Expression) and not isinstance(node, exp.DataType) else None
        if dtype is not None and dtype.this == _BIGDECIMAL:  # columns and anything computed from them
            raise HarnessUnsupportedSQL("BIGNUMERIC values cannot be represented exactly locally")
        if isinstance(node, _FLOAT_ONLY):
            # NUMERIC in, no FLOAT64 in: BigQuery's result is NUMERIC (sqlglot types some, LOG10 for one, as FLOAT64).
            kinds = {a.type.this for a in node.iter_expressions() if a.type is not None}
            if (dtype is not None and dtype.this == _DECIMAL) or (_DECIMAL in kinds and not kinds & _FLOATS):
                raise HarnessUnsupportedSQL(f"NUMERIC {node.sql_name()} is computed in floating point locally, not exactly")


def numeric_divisions(typed: exp.Expression | None) -> frozenset[int]:
    """Tags of the divisions and AVGs BigQuery computes as NUMERIC; DuckDB would compute them in floating point."""
    if typed is None:
        return frozenset()
    return frozenset(
        node.meta["eval_div"] for node in typed.find_all(*_DIVISIONS)
        if "eval_div" in node.meta and node.type is not None and node.type.this == exp.DataType.Type.DECIMAL
    )


def unresolved_column(tree: exp.Expression, sources: Sequence[Source]) -> str | None:
    """The column name BigQuery would report as unrecognized, when sqlglot agrees that one does not resolve."""
    try:
        qualify(_typed_tree(tree), schema=_schema(sources), dialect="bigquery", validate_qualify_columns=True,
                quote_identifiers=False, identify=False)
    except OptimizeError as exc:
        match = _UNRESOLVED.search(str(exc))
        return (match.group(1) or match.group(2)) if match else None
    except (SqlglotError, KeyError, ValueError, TypeError, AttributeError):
        return None
    return None


# --- DuckDB rewrites -----------------------------------------------------------------------------------------------

def _is_not_null(value: exp.Expression) -> exp.Expression:
    return exp.Not(this=exp.Is(this=value.copy(), expression=exp.Null()))


def _fix_countif(node: exp.CountIf) -> None:
    if isinstance(node.this, exp.Distinct):
        raise HarnessUnsupportedSQL("COUNTIF(DISTINCT ...) is not supported")
    # COUNT(*) FILTER is 0, never NULL, on empty input, all-NULL and all-false input, like BigQuery's COUNTIF.
    node.replace(exp.Filter(this=exp.Count(this=exp.Star()), expression=exp.Where(this=node.this.copy())))


def _fix_array_agg(node: exp.ArrayAgg) -> None:
    """ARRAY_AGG(x [IGNORE NULLS] [ORDER BY ...] [LIMIT n]) -> list_slice(array_agg(x ORDER BY ...) FILTER (...), 1, n)."""
    target: exp.Expression = node.parent if isinstance(node.parent, exp.IgnoreNulls) else node
    ignore_nulls = target is not node
    inner, limit, order = node.this, None, None
    if isinstance(inner, exp.Limit):
        inner, limit = inner.this, inner.expression
    if isinstance(inner, exp.Order):
        inner, order = inner.this, inner.expressions
    value = inner
    if isinstance(inner, exp.Distinct):
        if len(inner.expressions) != 1:
            raise HarnessUnsupportedSQL("ARRAY_AGG(DISTINCT a, b) is not supported")
        value = inner.expressions[0]
    if not ignore_nulls and limit is None:
        return  # sqlglot transpiles plain ARRAY_AGG(x [ORDER BY ...]) itself
    body = inner.copy()
    agg: exp.Expression = exp.ArrayAgg(this=exp.Order(this=body, expressions=[o.copy() for o in order]) if order else body)
    if ignore_nulls:
        agg = exp.Filter(this=agg, expression=exp.Where(this=_is_not_null(value)))
    if limit is not None:
        agg = exp.Anonymous(this="list_slice", expressions=[agg, exp.Literal.number(1), limit.copy()])
    target.replace(agg)


def _fix_like(node: exp.Like) -> None:
    # GoogleSQL LIKE always treats backslash as its escape character; DuckDB has none unless told.
    if not isinstance(node.parent, exp.Escape):
        node.replace(exp.Escape(this=node.copy(), expression=exp.Literal.string("\\")))


# Unicode White_Space: what GoogleSQL TRIM, LTRIM and RTRIM remove when given no characters.
_WHITE_SPACE = (
    "\t\n\x0b\x0c\r \x85\xa0            "
    "    　"
)


def _fix_trim(node: exp.Trim) -> None:
    # DuckDB's one-argument TRIM, LTRIM and RTRIM remove spaces only.
    if node.args.get("expression") is None:
        node.set("expression", exp.Literal.string(_WHITE_SPACE))


def _decimal(value: exp.Expression) -> exp.Expression:
    return exp.cast(value.copy(), exp.DataType.build(f"DECIMAL({_NUMERIC_PARAMS[0]}, {_NUMERIC_PARAMS[1]})"))


def _numeric_div(dividend: exp.Expression, divisor: exp.Expression, *, safe: bool) -> exp.Expression:
    # Exact to NUMERIC's 9 decimal places, rounding half away from zero, like BigQuery.
    return exp.Anonymous(this=NUMERIC_DIV, expressions=[_decimal(dividend), _decimal(divisor), exp.Boolean(this=safe)])


def _zero_message(node: exp.Div | exp.SafeDivide) -> str:
    text = node.sql("bigquery") if not node.find(exp.Select) and len(node.sql("bigquery")) <= 200 else ""
    return f"division by zero: {text}" if text else "division by zero"


def _fix_div(node: exp.Div | exp.SafeDivide, numeric: frozenset[int], message: str) -> None:
    """GoogleSQL `x / 0` is an error, and NUMERIC division is exact; DuckDB would return inf, NaN or a double."""
    dividend, divisor = node.this, node.expression
    is_numeric = node.meta.get("eval_div") in numeric
    if isinstance(node, exp.SafeDivide) or node.args.get("safe"):
        if is_numeric:  # NULL on a zero divisor or on overflow, like SAFE_DIVIDE
            node.replace(exp.Case(
                ifs=[exp.If(this=exp.EQ(this=divisor.copy(), expression=exp.Literal.number(0)), true=exp.Null())],
                default=_numeric_div(dividend, divisor, safe=True),
            ))
        return
    guarded = exp.Case(
        ifs=[exp.If(this=exp.EQ(this=divisor.copy(), expression=exp.Literal.number(0)),
                    true=exp.Anonymous(this="error", expressions=[exp.Literal.string(message)]))],
        default=divisor.copy(),
    )
    if is_numeric:
        node.replace(_numeric_div(dividend, guarded, safe=False))
    else:
        node.set("expression", guarded)


def _fix_avg(node: exp.Avg, numeric: frozenset[int]) -> None:
    """A NUMERIC AVG is exact in BigQuery; DuckDB averages DECIMALs as doubles. Rewrite it as an exact mean.

    The sum is taken over unscaled HUGEINTs, wide enough for values near the NUMERIC limit; past HUGEINT's range
    DuckDB raises an overflow that `client` reports as a harness fault, since BigQuery's AVG does not overflow there.
    """
    if node.meta.get("eval_div") not in numeric:
        return
    window = node.parent if isinstance(node.parent, exp.Window) and node.parent.this is node else None
    arg = node.this
    value = arg.expressions[0] if isinstance(arg, exp.Distinct) else arg
    unscaled: exp.Expression = exp.Anonymous(this=NUMERIC_UNSCALED, expressions=[_decimal(value)])
    if isinstance(arg, exp.Distinct):  # distinct unscaled values are the distinct values
        unscaled = exp.Distinct(expressions=[unscaled])

    def aggregate(func: exp.Expression) -> exp.Expression:
        if window is None:
            return func
        over = window.copy()
        over.set("this", func)
        return over

    # No rows (or only NULLs): SUM is NULL, so the mean is NULL, like AVG.
    (window or node).replace(exp.Anonymous(this=NUMERIC_AVG, expressions=[
        aggregate(exp.Sum(this=unscaled)), aggregate(exp.Count(this=arg.copy())),
    ]))


def rewrite_for_duckdb(tree: exp.Expression, numeric: frozenset[int] = frozenset()) -> exp.Expression:
    """`numeric`: the `tag_divisions` tags BigQuery computes as NUMERIC (from `numeric_divisions`)."""
    divisions = list(tree.find_all(*_DIVISIONS))  # an enclosing division before the ones inside it
    messages = ["" if isinstance(node, exp.Avg) else _zero_message(node) for node in divisions]  # as written
    for node, message in reversed(list(zip(divisions, messages))):  # inner first: an outer rewrite copies its operands
        if isinstance(node, exp.Avg):
            _fix_avg(node, numeric)
        else:
            _fix_div(node, numeric, message)
    for node in list(tree.find_all(exp.CountIf)):
        _fix_countif(node)
    for node in list(tree.find_all(exp.ArrayAgg)):
        _fix_array_agg(node)
    for node in list(tree.find_all(exp.Like)):
        _fix_like(node)
    for node in list(tree.find_all(exp.Trim)):
        _fix_trim(node)
    for node in tree.find_all(exp.DataType):
        if node.this == exp.DataType.Type.DECIMAL and not node.expressions:  # NUMERIC is DECIMAL(38, 9)
            node.set("expressions", [exp.DataTypeParam(this=exp.Literal.number(n)) for n in _NUMERIC_PARAMS])
    return tree


def _name_anonymous_columns(tree: exp.Expression) -> None:
    """BigQuery names an unaliased computed output column f0_, f1_, ...; DuckDB would use the expression text."""
    node = tree
    while isinstance(node, exp.SetOperation):
        node = node.this
    if isinstance(node, exp.Subquery):
        node = node.unnest()
    if not isinstance(node, exp.Select):
        return
    n = 0
    for proj in list(node.expressions):
        if isinstance(proj, (exp.Alias, exp.Column, exp.Star, exp.Dot)):
            continue
        proj.replace(exp.alias_(proj.copy(), f"f{n}_"))
        n += 1


def _order_recursive_ctes(tree: exp.Expression) -> None:
    """WITH RECURSIVE lets a CTE read a later sibling; DuckDB does not, so list each CTE after the siblings it reads.

    A cycle between different CTEs is left as written (GoogleSQL rejects it; DuckDB then fails, as a harness fault).
    """
    for with_ in tree.find_all(exp.With):
        if not with_.args.get("recursive"):
            continue
        ctes = list(with_.expressions)
        reads = {  # the siblings each CTE's names are bound to (a WITH inside its body may shadow one)
            id(cte): {
                bound.alias_or_name.lower() for t in cte.this.find_all(exp.Table)
                if (bound := cte_binding(t)) is not None and bound is not cte and bound.parent is with_
            }
            for cte in ctes
        }
        ordered: list[exp.CTE] = []
        placed: set[str] = set()
        while len(ordered) < len(ctes):
            ready = next((c for c in ctes if c.alias_or_name.lower() not in placed and reads[id(c)] <= placed), None)
            if ready is None:
                break
            ordered.append(ready)
            placed.add(ready.alias_or_name.lower())
        else:
            with_.set("expressions", ordered)


def to_duckdb(tree: exp.Expression, sources: Sequence[Source], numeric: frozenset[int] = frozenset()) -> str:
    def stand_in(index: int, node: exp.Table) -> exp.Expression:
        replacement = sources[index].replacement.copy()
        alias = exp.TableAlias(this=exp.to_identifier(_alias(node)))
        if isinstance(replacement, exp.Table):
            replacement.set("alias", alias)
            return replacement
        return exp.Subquery(this=replacement, alias=alias)

    duck = rewrite_for_duckdb(_substitute(tree, stand_in), numeric)
    _order_recursive_ctes(duck)
    _name_anonymous_columns(duck)
    try:
        # No comments: DuckDB 2.0 misreads a non-ASCII string literal after a /* */ comment with an odd number of
        # apostrophes, so `-- a report's key` before a TRIM would silently change what it removes.
        return duck.sql(dialect="duckdb", unsupported_level=ErrorLevel.RAISE, comments=False)
    except SqlglotError as exc:
        raise HarnessUnsupportedSQL(f"sqlglot cannot write this query for DuckDB: {exc}"[:500]) from exc


def prepare(
    sql: str,
    *,
    parameters: Sequence[Any] | None,
    now_utc: dt.datetime,
    sources: Mapping[TableKey, Source],
    job_project: str,
    default_dataset: tuple[str, str] | None,
    location: str,
) -> Prepared:
    tree = parse_bigquery(sql)
    validate_local_surface(tree)
    kind = statement_type(tree)
    if kind != "SELECT":
        return Prepared(tree=tree, statement_type=kind, sources=(), duck_sql=None, output_types=None)
    bind_parameters(tree, parameters)
    pin_clocks(tree, now_utc)
    used = resolve_tables(tree, sources, job_project=job_project, default_dataset=default_dataset, location=location)
    tag_divisions(tree)
    typed = annotate(tree, used)
    reject_inexact_numerics(tree, typed)
    return Prepared(
        tree=tree, statement_type=kind, sources=used, duck_sql=to_duckdb(tree, used, numeric_divisions(typed)),
        output_types=output_types(typed),
    )
