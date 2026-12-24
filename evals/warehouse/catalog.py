"""The eval warehouse's physical catalog (`estate/warehouse.yaml`) and the materialised gateway estate.

The catalog is the physical truth: every column (contracted or not), declared sizes, partitions, refresh offsets and
the closed set of world patches. `materialize_estate` writes the Stringline estate the gateway loads, with
`shipped.yaml` rendered from day offsets so What's New holds for any `now`.
"""
from __future__ import annotations

import datetime as dt
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from refdesk.shipped import parse_shipped
from refdesk.spec import cluster_key

ESTATE_DIR = Path(__file__).resolve().parents[1] / "estate"
TYPES = frozenset({"DATE", "STRING", "INT64", "NUMERIC", "FLOAT64", "BOOL", "TIMESTAMP"})
_FIXED_WIDTH = {"DATE": 8, "INT64": 8, "FLOAT64": 8, "TIMESTAMP": 8, "NUMERIC": 16, "BOOL": 1}
_DEFAULT_STRING_WIDTH = 12
# What the gateway reads from a materialised estate; warehouse, seed, history and registry files stay behind.
_GATEWAY_PARTS = (
    "gateway.yaml", "stringline.yaml", "questions.yaml", "CODEOWNERS", "org", "contracts", "semantic", "context", "policies",
)


@dataclass(frozen=True)
class Column:
    name: str
    type: str
    avg_len: int | None = None
    description: str = ""

    @property
    def width(self) -> int:
        """Bytes per row in the dry-run estimate."""
        return _FIXED_WIDTH.get(self.type) or self.avg_len or _DEFAULT_STRING_WIDTH


@dataclass(frozen=True)
class Relation:
    project: str
    dataset: str
    name: str
    kind: str                               # "table" | "view"
    columns: tuple[Column, ...]
    description: str = ""
    base: str | None = None                 # view: fq name of its base table
    partition_column: str | None = None     # table only; a view reads its base's partitions
    require_partition_filter: bool = False
    partition_days: int | None = None
    declared_bytes: int = 0
    refresh_offset: dt.timedelta | None = None
    clustering: tuple[str, ...] = ()

    @property
    def fq(self) -> str:
        return f"{self.project}.{self.dataset}.{self.name}"

    def column(self, name: str) -> Column | None:
        lowered = name.lower()
        return next((c for c in self.columns if c.name.lower() == lowered), None)


@dataclass(frozen=True)
class WorldPatch:
    table: str                              # fq name of a partitioned physical table
    refresh_offset: dt.timedelta
    cutoff_days_ago: int


@dataclass(frozen=True)
class Catalog:
    billing_project: str
    data_project: str
    location: str
    relations: dict[str, Relation]          # fq name -> relation
    patches: dict[str, WorldPatch]

    def base(self, relation: Relation) -> Relation:
        """The physical table a relation reads: itself, or a view's base."""
        return self.relations[relation.base] if relation.base else relation

    def bq_schema(self) -> dict[str, dict[str, dict[str, dict[str, str]]]]:
        """{project: {dataset: {table: {column: BigQuery type}}}} for sqlglot type annotation."""
        schema: dict[str, dict[str, dict[str, dict[str, str]]]] = {}
        for rel in self.relations.values():
            schema.setdefault(rel.project, {}).setdefault(rel.dataset, {})[rel.name] = {c.name: c.type for c in rel.columns}
        return schema


def _keys(item: Any, allowed: set[str], required: set[str], where: str) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError(f"{where} must be a mapping (got {item!r}).")
    unknown, missing = set(item) - allowed, required - set(item)
    if unknown or missing:
        raise ValueError(f"{where}: unknown keys {sorted(unknown)}, missing keys {sorted(missing)}.")
    return item


def _hours(value: Any, where: str) -> dt.timedelta:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"{where} must be a non-negative number of hours (got {value!r}).")
    return dt.timedelta(hours=value)


def _positive_int(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{where} must be a positive whole number (got {value!r}).")
    return value


def _table(item: Any, project: str) -> Relation:
    name = item.get("name") if isinstance(item, dict) else None
    where = f"warehouse.yaml table {name!r}"
    if not isinstance(name, str) or name.count(".") != 1:
        raise ValueError(f"{where}: `name` must be dataset.table.")
    dataset, table = name.split(".")
    if item.get("kind") == "view":
        _keys(item, {"name", "kind", "base", "description", "columns"}, {"name", "kind", "base", "columns"}, where)
        names = item["columns"]
        if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
            raise ValueError(f"{where}: a view's `columns` is a non-empty list of base column names.")
        return Relation(
            project=project, dataset=dataset, name=table, kind="view", description=str(item.get("description", "")),
            base=f"{project}.{item['base']}", columns=tuple(Column(name=n, type="") for n in names),
        )
    allowed = {"name", "kind", "description", "partition", "declared_bytes", "refresh_offset_hours", "clustering", "columns"}
    _keys(item, allowed, {"name", "kind", "declared_bytes", "refresh_offset_hours", "columns"}, where)
    if item["kind"] != "table":
        raise ValueError(f"{where}: `kind` must be table or view.")
    columns: list[Column] = []
    for col in item["columns"]:
        _keys(col, {"name", "type", "avg_len", "description"}, {"name", "type"}, f"{where} column")
        if col["type"] not in TYPES:
            raise ValueError(f"{where}: column {col['name']!r} has unsupported type {col['type']!r}.")
        avg_len = col.get("avg_len")
        if avg_len is not None:
            _positive_int(avg_len, f"{where} column {col['name']!r} avg_len")
        columns.append(Column(name=col["name"], type=col["type"], avg_len=avg_len, description=str(col.get("description", ""))))
    if len({c.name.lower() for c in columns}) != len(columns):
        raise ValueError(f"{where}: duplicate column names.")
    partition = item.get("partition")
    part_col = part_days = None
    require = False
    if partition is not None:
        _keys(partition, {"column", "require_filter", "days"}, {"column", "require_filter", "days"}, f"{where} partition")
        part_col, require = partition["column"], partition["require_filter"]
        part_days = _positive_int(partition["days"], f"{where} partition days")
        if not isinstance(require, bool) or not any(c.name == part_col and c.type == "DATE" for c in columns):
            raise ValueError(f"{where}: the partition column must be a DATE column and require_filter true or false.")
    clustering = tuple(item.get("clustering") or ())
    if not all(any(c.name == f for c in columns) for f in clustering):
        raise ValueError(f"{where}: clustering names an unknown column.")
    return Relation(
        project=project, dataset=dataset, name=table, kind="table", description=str(item.get("description", "")),
        columns=tuple(columns), partition_column=part_col, require_partition_filter=require, partition_days=part_days,
        declared_bytes=_positive_int(item["declared_bytes"], f"{where} declared_bytes"),
        refresh_offset=_hours(item["refresh_offset_hours"], f"{where} refresh_offset_hours"), clustering=clustering,
    )


def load_catalog(path: str | Path = ESTATE_DIR / "warehouse.yaml") -> Catalog:
    """Parse and validate `warehouse.yaml`; anything ambiguous or inconsistent raises ValueError."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    raw = _keys(raw, {"billing_project", "data_project", "location", "tables", "world_patches"},
                {"billing_project", "data_project", "location", "tables"}, "warehouse.yaml")
    project = raw["data_project"]
    relations: dict[str, Relation] = {}
    for item in raw["tables"]:
        rel = _table(item, project)
        if rel.fq in relations:
            raise ValueError(f"warehouse.yaml: duplicate table {rel.fq}.")
        relations[rel.fq] = rel
    for fq, rel in list(relations.items()):
        if rel.kind != "view":
            continue
        base = relations.get(rel.base or "")
        if base is None or base.kind != "table":
            raise ValueError(f"warehouse.yaml view {fq}: base {rel.base} is not a declared table.")
        cols = []
        for col in rel.columns:
            base_col = base.column(col.name)
            if base_col is None:
                raise ValueError(f"warehouse.yaml view {fq}: column {col.name} is not on its base {base.fq}.")
            cols.append(base_col)
        relations[fq] = Relation(
            project=rel.project, dataset=rel.dataset, name=rel.name, kind="view", description=rel.description,
            base=rel.base, columns=tuple(cols),
        )
    patches: dict[str, WorldPatch] = {}
    for name, item in (raw.get("world_patches") or {}).items():
        where = f"warehouse.yaml world patch {name!r}"
        _keys(item, {"table", "refresh_offset_hours", "cutoff_days_ago"}, {"table", "refresh_offset_hours", "cutoff_days_ago"}, where)
        target = relations.get(f"{project}.{item['table']}")
        if target is None or target.kind != "table" or target.partition_column is None:
            raise ValueError(f"{where}: `table` must be a declared partitioned table.")
        patches[name] = WorldPatch(
            table=target.fq, refresh_offset=_hours(item["refresh_offset_hours"], where),
            cutoff_days_ago=_positive_int(item["cutoff_days_ago"], where),
        )
    return Catalog(
        billing_project=raw["billing_project"], data_project=project, location=raw["location"],
        relations=relations, patches=patches,
    )


def render_shipped(now_utc: dt.datetime, path: str | Path = ESTATE_DIR / "shipped.offsets.yaml") -> dict[str, Any]:
    """`shipped.yaml` content with dates `days_ago` before `now_utc` and ids from each entry's natural key."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    entries = []
    for item in raw.get("entries") or []:
        item = dict(item)
        days = _positive_int(item.pop("days_ago"), "shipped.offsets.yaml days_ago")
        natural = item.pop("natural_key")
        item.pop("ref", None)
        entries.append({"id": cluster_key(natural), "shipped": (now_utc.date() - dt.timedelta(days=days)).isoformat(), **item})
    doc = {"refdesk_shipped_version": 1, "entries": entries}
    parse_shipped(doc, source="shipped.offsets.yaml")  # the rendered file must load in the gateway
    return doc


def materialize_estate(dest: str | Path, now_utc: dt.datetime, estate_dir: Path = ESTATE_DIR) -> Path:
    """Write the gateway's view of the eval estate into the empty directory `dest`; return its gateway.yaml."""
    target = Path(dest).resolve()
    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        raise FileExistsError(f"Refusing to materialise the eval estate into non-empty {target}.")
    for part in _GATEWAY_PARTS:
        source = estate_dir / part
        if source.is_dir():
            shutil.copytree(source, target / part)
        else:
            shutil.copyfile(source, target / part)
    shipped = render_shipped(now_utc, estate_dir / "shipped.offsets.yaml")
    (target / "shipped.yaml").write_text(yaml.safe_dump(shipped, sort_keys=False), encoding="utf-8")
    return target / "gateway.yaml"
