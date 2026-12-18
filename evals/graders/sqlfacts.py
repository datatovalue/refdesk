"""Scope-aware facts about an attempted BigQuery SELECT."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.scope import find_all_in_scope

from evals.warehouse.estimate import requested_dates
from refdesk.config import GatewayConfig
from refdesk.query_guard import QueryRejected, analyze_sql_ast, sql_fingerprint


@dataclass
class SqlFacts:
    sql: str
    tables: frozenset[str]
    columns: frozenset[str]
    has_star: bool
    whole_row: bool
    whole_tables: frozenset[str]
    aggregates: frozenset[str]
    fingerprint: str
    group_by_columns: frozenset[str]
    select_columns: frozenset[str]
    listing_columns: frozenset[str]

    def dates(self, table: str, config: GatewayConfig, now: dt.datetime) -> frozenset[dt.date] | None:
        spec = config.find_table(table, allow_unique_name=True)
        if spec is None or spec.partition_field is None:
            raise ValueError(f"No partition field for {table!r}")
        return requested_dates(
            self.sql, spec.fq_name, now_utc=now, partition_col=spec.partition_field,
            default_project=config.data_project, default_dataset=config.default_dataset,
        )

    def partition_range(self, table: str, config: GatewayConfig, now: dt.datetime):
        dates = self.dates(table, config, now)
        return (min(dates), max(dates), len(dates)) if dates else None


def sql_facts(sql: str, config: GatewayConfig) -> SqlFacts | None:
    try:
        facts = analyze_sql_ast(sql, config.data_project, config.default_dataset)
        tree = sqlglot.parse_one(sql, read="bigquery")
    except (QueryRejected, SqlglotError):
        return None

    def names(tables):
        return frozenset(".".join(key) for key in tables)

    stars = [node for node in tree.find_all(exp.Star) if not isinstance(node.parent, exp.Count)]
    # The analyzer treats range-variable reads (JSON, structs and t.*) as whole-table reads.
    aliases = {node.alias_or_name.lower() for node in tree.find_all(exp.Table, exp.Subquery, exp.CTE)}
    range_variable = any(
        not column.table and column.name.lower() in aliases for column in tree.find_all(exp.Column)
    )
    whole_row = bool(facts.star_tables) and (
        not stars or range_variable or any(isinstance(node.parent, exp.Column) for node in stars)
    )
    aggregate_names = {
        node.name.upper() if isinstance(node, exp.Anonymous) else node.sql_name().upper()
        for node in tree.find_all(exp.AggFunc)
    }
    group = tree.args.get("group")
    projections = tree.expressions if isinstance(tree, exp.Select) else []
    select_columns = frozenset(
        col.name.lower() for projection in projections for col in find_all_in_scope(projection, exp.Column)
    )
    listing_columns = set()
    for projection in projections:
        value = projection.unalias()
        if isinstance(value, exp.Column):
            listing_columns.add(value.name.lower())
        # Packing dimensions retains a breakdown; summarizing their cardinality does not.
        for listing in find_all_in_scope(value, exp.GroupConcat, exp.ArrayAgg):
            listing_columns.update(col.name.lower() for col in find_all_in_scope(listing, exp.Column))
    group_by_columns = set()
    for key in group.expressions if group else ():
        if isinstance(key, exp.Literal) and key.is_int:
            position = int(key.this)
            if 1 <= position <= len(projections):
                key = projections[position - 1].unalias()
        if isinstance(key, exp.Column):
            group_by_columns.add(key.name.lower())
    return SqlFacts(
        sql, names(facts.direct_tables), frozenset(facts.referenced_columns), bool(stars),
        whole_row, names(facts.star_tables), frozenset(aggregate_names), sql_fingerprint(sql),
        frozenset(group_by_columns), select_columns, frozenset(listing_columns),
    )


def table_matches(actual: str, expected: str) -> bool:
    expected = expected.strip("`").lower()
    return actual == expected or actual.endswith("." + expected)


def date_set(value, today: dt.date) -> frozenset[dt.date]:
    """Resolve ISO dates, relative day offsets, or an inclusive start/end interval."""
    def day(item):
        if isinstance(item, int):
            return today + dt.timedelta(days=item)
        return dt.date.fromisoformat(str(item))

    if isinstance(value, dict):
        start, end = day(value["start"]), day(value["end"])
        if start > end:
            raise ValueError("date window starts after its end")
        return frozenset(start + dt.timedelta(days=i) for i in range((end - start).days + 1))
    return frozenset(day(item) for item in value)
