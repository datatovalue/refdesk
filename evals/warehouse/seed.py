"""Hardened in-memory DuckDB connections and the SQL-generated seed data of the eval warehouse.

Every connection is `:memory:` only, with external access, extension loading and Python replacement scans off,
UTC, and a memory cap. `lock` freezes that configuration once setup is done, before any query is accepted.
"""
from __future__ import annotations

import datetime as dt
import re
import zoneinfo
from pathlib import Path
from typing import Any

import duckdb

from evals.warehouse.catalog import ESTATE_DIR, Catalog, Relation

HARDENING = (
    "SET enable_external_access = false",
    "SET autoinstall_known_extensions = false",
    "SET autoload_known_extensions = false",
    "SET allow_unsigned_extensions = false",
    "SET python_enable_replacements = false",
    "SET TimeZone = 'UTC'",
    "SET memory_limit = '512MB'",
)
# Exact NUMERIC division (DuckDB divides DECIMALs in floating point): a and b are DECIMAL(38, 9); the quotient is
# computed on their unscaled HUGEINT values and rounded half away from zero to 9 places, as BigQuery does. A divisor
# of 8.5e19 or more could overflow HUGEINT, so it is refused as a harness limit rather than answered inexactly.
MACROS = (
    "CREATE TEMP MACRO __eval_unscaled(x) AS "
    "CAST(trunc(x) AS HUGEINT) * 1000000000 + CAST((x - trunc(x)) * 1000000000 AS HUGEINT)",
    "CREATE TEMP MACRO __eval_quotient(an, bn) AS (an // bn) * 1000000000 + (an % bn * 2000000000 + bn) // (2 * bn)",
    "CREATE TEMP MACRO __eval_fixed(r, neg) AS CAST(CASE WHEN neg THEN '-' ELSE '' END || CAST(r // 1000000000 AS VARCHAR)"
    " || '.' || lpad(CAST(r % 1000000000 AS VARCHAR), 9, '0') AS DECIMAL(38, 9))",
    "CREATE TEMP MACRO __eval_numeric_div(a, b, safe) AS CASE"
    " WHEN a IS NULL OR b IS NULL THEN NULL"
    " WHEN abs(b) >= 85000000000000000000 THEN"
    " error('eval harness: NUMERIC division by a divisor of 8.5e19 or more is not exact locally')"
    " WHEN abs(__eval_unscaled(a)) // abs(__eval_unscaled(b)) >= 100000000000000000000000000000 THEN"
    " CASE WHEN safe THEN NULL ELSE error('numeric overflow') END"
    " ELSE __eval_fixed(__eval_quotient(abs(__eval_unscaled(a)), abs(__eval_unscaled(b))), (a < 0) <> (b < 0)) END",
    # Exact NUMERIC AVG from SUM(__eval_unscaled(x)) (a HUGEINT, so the sum of values near the NUMERIC limit does not
    # overflow DECIMAL(38, 9) first) and COUNT(x): the mean in units of 1e-9, rounded half away from zero.
    "CREATE TEMP MACRO __eval_numeric_avg(s, n) AS CASE WHEN s IS NULL OR n = 0 THEN NULL"
    " ELSE __eval_fixed(abs(s) // n + (abs(s) % n * 2 + n) // (2 * n), s < 0) END",
)
SETTINGS = (
    "enable_external_access", "autoinstall_known_extensions", "autoload_known_extensions", "allow_unsigned_extensions",
    "python_enable_replacements", "TimeZone", "memory_limit", "lock_configuration",
)
SEED_DIR = ESTATE_DIR / "seed"
LOS_ANGELES = zoneinfo.ZoneInfo("America/Los_Angeles")
PHYSICAL_TYPES = {
    "DATE": "DATE", "STRING": "VARCHAR", "INT64": "BIGINT", "NUMERIC": "DECIMAL(38, 9)", "FLOAT64": "DOUBLE",
    "BOOL": "BOOLEAN", "TIMESTAMP": "TIMESTAMPTZ",
}


def hardened_connection() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(":memory:")
    for statement in (*HARDENING, *MACROS):
        con.execute(statement)
    return con


def lock(con: duckdb.DuckDBPyConnection) -> None:
    """No setting can change after this, including the hardening above."""
    con.execute("SET lock_configuration = true")


def settings(con: duckdb.DuckDBPyConnection) -> dict[str, str]:
    row = con.execute("SELECT " + ", ".join(f"current_setting('{name}')" for name in SETTINGS)).fetchone()
    return {name: str(value) for name, value in zip(SETTINGS, row or ())}


def quote(*parts: str) -> str:
    return ".".join('"' + p.replace('"', '""') + '"' for p in parts)


def seed_parameters(now_utc: dt.datetime) -> dict[str, Any]:
    """The only inputs seed SQL may use: today's dates and how much of today has passed, in UTC and Los Angeles."""
    local = now_utc.astimezone(LOS_ANGELES)

    def fraction(t: dt.datetime) -> float:
        midnight = t.replace(hour=0, minute=0, second=0, microsecond=0)
        return round((t - midnight).total_seconds() / 86400, 6)

    return {
        "today": now_utc.date(), "today_la": local.date(),
        "utc_fraction": fraction(now_utc), "la_fraction": fraction(local),
    }


def create_tables(con: duckdb.DuckDBPyConnection, catalog: Catalog) -> None:
    """One attached in-memory catalog per GCP project, named after it, holding every physical table."""
    for rel in catalog.relations.values():
        if rel.kind != "table":
            continue
        con.execute(f"ATTACH IF NOT EXISTS ':memory:' AS {quote(rel.project)}")
        con.execute(f"CREATE SCHEMA IF NOT EXISTS {quote(rel.project, rel.dataset)}")
        columns = ", ".join(f"{quote(c.name)} {PHYSICAL_TYPES[c.type]}" for c in rel.columns)
        con.execute(f"CREATE TABLE {quote(rel.project, rel.dataset, rel.name)} ({columns})")


def _seed_file(rel: Relation, seed_dir: Path) -> Path:
    return seed_dir / f"{rel.dataset}.{rel.name}.sql"


def seed_tables(con: duckdb.DuckDBPyConnection, catalog: Catalog, now_utc: dt.datetime, seed_dir: Path = SEED_DIR) -> None:
    """Fill each physical table from `seed/<dataset>.<table>.sql`, a SELECT whose columns are named like the table's."""
    tables = [rel for rel in catalog.relations.values() if rel.kind == "table"]
    expected = {_seed_file(rel, seed_dir).name for rel in tables}
    present = {p.name for p in seed_dir.glob("*.sql")}
    if expected != present:
        raise ValueError(f"Seed files must match the physical tables: missing {sorted(expected - present)}, "
                         f"unexpected {sorted(present - expected)}.")
    params = seed_parameters(now_utc)
    for rel in tables:
        sql = _seed_file(rel, seed_dir).read_text(encoding="utf-8")
        names = set(re.findall(r"\$([a-z_]+)", sql))
        if names - set(params):
            raise ValueError(f"{_seed_file(rel, seed_dir).name} uses unknown parameters {sorted(names - set(params))}.")
        con.execute(f"INSERT INTO {quote(rel.project, rel.dataset, rel.name)} BY NAME {sql}", {n: params[n] for n in names})
