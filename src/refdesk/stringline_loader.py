"""First-class Stringline v0.1 estate loader.

Reads a Stringline repository directly — no custom export format required:
  - stringline.yaml          (org handle)
  - CODEOWNERS               (path -> team/user owner fallback)
  - contracts/**/*.odcs.yaml (ODCS v3.2 dataset contracts, columns, personalData, instructions, SLA)
  - semantic/**/*.ossie.yaml (Apache Ossie metrics, canonical SQL expressions, synonyms, source identifiers)
  - context/**/*.md          (OKF business concepts: frontmatter + '# Rules for agents' + '# Not to be confused with')
  - policies/*.cedar         (Cedar permit/forbid policies for Dataset & Column access)
"""
from __future__ import annotations

import datetime
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from refdesk.config import ColumnSpec, ConceptSpec, MetricSpec, PolicyRule, TableSpec, personal_data_label, yaml_text


@dataclass(frozen=True)
class StringlineEstate:
    org: str
    tables: list[TableSpec]
    metrics: list[MetricSpec]
    concepts: list[ConceptSpec]
    policies: list[PolicyRule]
    codeowners: dict[str, str]


def _extract_custom_prop(props: list[dict[str, Any]] | None, key: str) -> str:
    """The text of custom property `key`; "" when it is missing or null (never the text `None`)."""
    for item in props or []:
        if isinstance(item, dict) and item.get("property") == key:
            return yaml_text(item.get("value"))
    return ""


def _personal_data(props: list[dict[str, Any]] | None, where: str) -> str:
    """The column's `personalData` custom property (`config.personal_data_label`): missing, null or blank is ""
    (unlabelled, never served), never a defaulted `none`. The property given twice with different labels fails the
    load: neither the first nor the last is taken as the reviewed one."""
    labels = {
        personal_data_label(item.get("value"), where)
        for item in props or []
        if isinstance(item, dict) and item.get("property") == "personalData"
    }
    if len(labels) > 1:
        raise ValueError(f"{where} is given more than once with different labels: {sorted(labels)}.")
    return labels.pop() if labels else ""


def _partition_filter_required(props: list[dict[str, Any]] | None, rel_path: str) -> bool:
    """The `requirePartitionFilter` custom property: ODCS custom values are usually strings, so "true"/"false" (any
    case) and YAML Booleans both work and a missing property is False. Anything else fails the load, since a typo
    read as False would silently drop the partition requirement."""
    for item in props or []:
        if isinstance(item, dict) and item.get("property") == "requirePartitionFilter":
            return _strict_bool(item.get("value"), f"{rel_path}: customProperties `requirePartitionFilter`")
    return False


def _strict_bool(value: Any, where: str) -> bool:
    """A YAML Boolean, or "true"/"false" in any case (custom values are often strings); anything else fails the load,
    since a typo read as False or True would silently change what the gateway does."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    raise ValueError(f"{where} must be true or false (got {value!r}).")


def _parse_codeowners(path: Path) -> dict[str, str]:
    owners: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2 and not parts[0].startswith("#"):
                owners[parts[0]] = " ".join(parts[1:])
    return owners


def _parse_frontmatter_md(path: Path, rel_path: str, org: str) -> ConceptSpec:
    text = path.read_text(encoding="utf-8")
    meta: dict[str, Any] = {}
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            meta = yaml.safe_load(parts[1]) or {}
            body = parts[2].strip()

    # Concept ID from path: context/<namespace>/<name>.md -> concept:<namespace>/<name>
    rel = Path(rel_path)
    ns = rel.parts[1] if len(rel.parts) >= 3 else "default"
    owner_key = f"x-{org}-owner" if org else "owner"
    raw_tags = meta.get("tags")
    tags = (
        tuple(str(v).strip() for v in raw_tags if isinstance(v, (str, int, float)) and str(v).strip())
        if isinstance(raw_tags, list)
        else (raw_tags.strip(),) if isinstance(raw_tags, str) and raw_tags.strip() else ()
    )
    return ConceptSpec(
        concept_id=f"concept:{ns}/{rel.stem}",
        title=str(meta.get("title", rel.stem)),
        description=str(meta.get("description", "")),
        owner=str(meta.get(owner_key) or meta.get("owner") or ""),
        body_markdown=body,
        agent_rules=_extract_section_bullets(body, "Rules for agents"),
        not_to_be_confused_with=_extract_section_bullets(body, "Not to be confused with"),
        context_file=rel_path,
        tags=tags,
    )


def _extract_section_bullets(markdown: str, heading: str) -> tuple[str, ...]:
    match = re.search(rf"(?im)^#+\s+{re.escape(heading)}\s*$", markdown)
    if not match:
        return ()
    rest = markdown[match.end():]
    next_heading = re.search(r"(?m)^#+\s+", rest)
    section = rest[: next_heading.start()] if next_heading else rest
    bullets = []
    for line in section.splitlines():
        s = line.strip()
        if s.startswith(("- ", "* ")):
            bullets.append(s[2:].strip())
    return tuple(bullets)


def _odcs_enum(value: Any, where: str) -> tuple[Any, ...]:
    """The `value` of each entry of an ODCS 3.2.0 property `enum` (a non-empty list of objects with a `value`), or
    ValueError. The values are kept as written; a dimension with one a filter can never match (a decimal, null) is
    left out of run_metric (`query_guard.metric_dimension_problem`), not a load failure."""
    if value is None:
        return ()
    if not isinstance(value, list) or not value or any(not isinstance(item, dict) or "value" not in item for item in value):
        raise ValueError(f"{where} must be a non-empty list of objects with a `value` (got {value!r:.120}).")
    # An unquoted YAML date or timestamp is its ISO text, which a DATE dimension's filter compares with.
    values = tuple(
        item["value"].isoformat() if isinstance(item["value"], datetime.date) else item["value"] for item in value
    )
    if any(isinstance(item, (list, dict)) for item in values):
        raise ValueError(f"{where}: each `value` must be a single value, not a list or mapping.")
    return values


def _parse_odcs_contract(
    path: Path,
    rel_path: str,
    default_project: str,
    default_dataset: str,
    dataset_map: dict[str, str],
    ossie_source_map: dict[str, tuple[str, str, str]],
) -> list[TableSpec]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    dataset_id = str(doc.get("id") or f"dataset:{doc.get('domain', 'default')}/{doc.get('name', path.stem)}")
    domain = str(doc.get("domain", ""))
    props = doc.get("customProperties")
    owner = _extract_custom_prop(props, "owner")
    desc_obj = doc.get("description") or {}
    purpose = yaml_text(desc_obj.get("purpose")) if isinstance(desc_obj, dict) else str(desc_obj)
    ctx_obj = doc.get("context") or {}
    instructions = yaml_text(ctx_obj.get("instructions")) if isinstance(ctx_obj, dict) else ""
    freshness = ", ".join(
        f"{sla.get('value')}{sla.get('unit', '')} on {sla.get('element', '')}".strip()
        for sla in doc.get("slaProperties") or []
        if sla.get("property") == "freshness"
    )

    # BigQuery coordinates: an Ossie source identifier wins, then customProperties, then dataset_map.
    bq_project = _extract_custom_prop(props, "bigqueryProject") or default_project
    bq_dataset = _extract_custom_prop(props, "bigqueryDataset") or dataset_map.get(domain, default_dataset)
    partition_field = _extract_custom_prop(props, "partitionField") or None
    req_partition = _partition_filter_required(props, rel_path)

    out: list[TableSpec] = []
    for schema_obj in doc.get("schema") or []:
        table_name = str(schema_obj.get("physicalName") or schema_obj.get("name") or doc.get("name"))
        phys_type = str(schema_obj.get("physicalType") or "table").lower()
        proj, ds, tbl = ossie_source_map.get(dataset_id, (bq_project, bq_dataset, table_name))

        cols: list[ColumnSpec] = []
        for prop in schema_obj.get("properties") or []:
            pdata = _personal_data(
                prop.get("customProperties"), f"{rel_path}: column `{prop['name']}` customProperties `personalData`"
            )
            where = f"{rel_path}: column `{prop['name']}`"
            # ODCS 3.2.0 `semanticType`: null or omitted is `column`; ColumnSpec refuses anything but its three values.
            semantic = prop.get("semanticType")
            cols.append(
                ColumnSpec(
                    name=str(prop["name"]),
                    # A missing type stays empty (unknown), never a guessed STRING the strict flat profile would serve.
                    data_type=str(prop.get("physicalType") or prop.get("logicalType") or ""),
                    description=str(prop.get("description", "")),
                    personal_data=pdata,
                    classification=str(prop.get("classification", "")),
                    semantic_type=semantic,
                    # Read on dimensions only, the one place Refdesk uses it, so no other column's enum changes a load.
                    enum_values=(
                        _odcs_enum(prop.get("enum"), f"{where} `enum`")
                        if isinstance(semantic, str) and semantic.strip().lower() == "dimension" else ()
                    ),
                )
            )
        out.append(
            TableSpec(
                dataset_id=dataset_id,
                project=proj,
                dataset=ds,
                table=tbl,
                physical_type=phys_type,
                description=purpose,
                instructions=instructions,
                owner=owner,
                freshness=freshness,
                partition_field=partition_field,
                require_partition_filter=req_partition,
                contract_file=rel_path,
                columns=tuple(cols),
            )
        )
    return out


def _parse_ossie_semantic(path: Path, rel_path: str) -> tuple[list[MetricSpec], dict[str, tuple[str, str, str]]]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    model_name = str(doc.get("name", path.stem))
    source_map: dict[str, tuple[str, str, str]] = {}
    dataset_fq_names: list[str] = []

    for ds in doc.get("datasets") or []:
        ds_name = str(ds.get("name", ""))
        ds_id = f"dataset:{model_name}/{ds_name}"
        src = ds.get("source") or {}
        ident = src.get("identifier")
        if isinstance(ident, list) and len(ident) == 3:
            triplet = (str(ident[0]), str(ident[1]), str(ident[2]))
            source_map[ds_id] = triplet
            dataset_fq_names.append(".".join(triplet))

    metrics: list[MetricSpec] = []
    for m in doc.get("metrics") or []:
        m_name = str(m["name"])
        expr = m.get("expression") or {}
        sql_expr = str(expr.get("sql", "")) if isinstance(expr, dict) else str(expr)
        ai_ctx = m.get("ai_context") or {}
        synonyms = tuple(str(s) for s in (ai_ctx.get("synonyms") or []))
        caveats = str(ai_ctx.get("instructions") or ai_ctx.get("caveats") or "")
        concept_id = ""
        owner = ""
        explicit_tables: list[str] = []
        executable = False
        date_field = ""
        for ext in m.get("nonportable_extensions") or []:
            data = ext.get("data") or {}
            if data.get("concept"):
                concept_id = str(data["concept"])
            if data.get("owner"):
                owner = str(data["owner"])
            if data.get("source_tables"):
                explicit_tables.extend(str(t) for t in data["source_tables"])
            # Opt-in to run_metric; GatewayConfig validates the pair against the source table's contract.
            if "executable" in data:
                executable = _strict_bool(data["executable"], f"{rel_path}: metric `{m_name}` `executable`")
            if "date_field" in data:
                if not isinstance(data["date_field"], str):
                    raise ValueError(f"{rel_path}: metric `{m_name}` `date_field` must be a column name.")
                date_field = data["date_field"]

        metrics.append(
            MetricSpec(
                metric_id=f"metric:{model_name}/{m_name}",
                name=m_name,
                display_name=str(m.get("display_name", m_name)),
                description=str(m.get("description", "")),
                sql_expression=sql_expr,
                datatype=str(m.get("datatype", "Decimal")),
                source_tables=tuple(explicit_tables or dataset_fq_names),
                synonyms=synonyms,
                concept_id=concept_id,
                owner=owner,
                caveats=caveats,
                semantic_file=rel_path,
                executable=executable,
                date_field=date_field,
            )
        )
    return metrics, source_map


class PolicyParseError(ValueError):
    """A Cedar policy falls outside the subset refdesk enforces faithfully, or a policy set is unusable."""


# Cedar subset accepted by `parse_cedar_policies`; anything else raises PolicyParseError:
#
#   policy    := [@id("<id>")] effect "(" principal "," action "," resource ")" clause* ";"
#   effect    := permit | forbid
#   principal := principal | principal in <Ns>::Group::"<group>"
#   action    := action == <Ns>::Action::"query"
#   resource  := resource | resource == <Ns>::Dataset::"<dataset>" | resource is <Ns>::Column
#   clause    := forbid only, each at most once:
#                when { resource.personalData != "none" }     (only, and required, with `resource is <Ns>::Column`)
#              | unless { principal in <Ns>::Group::"<g>" (|| principal in <Ns>::Group::"<g>")* }
#
# This is exactly what PolicyRule/PolicyEngine execute. A condition refdesk would drop (e.g. `when`
# on a permit) changes who gets access, so it is rejected rather than ignored.

_CEDAR_ID_RE = re.compile(r"[A-Za-z0-9_.:@-]+(?:/[A-Za-z0-9_.:@-]+)*")
_CEDAR_ID_MAX = 256
_CEDAR_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CEDAR_PUNCT2 = ("::", "==", "!=", "||")
_CEDAR_PUNCT1 = "@(){},;."
_CEDAR_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "0": "\0", "'": "'", '"': '"'}
_CEDAR_UNICODE_ESCAPE_RE = re.compile(r"\{([0-9A-Fa-f]{1,6})\}")
_ERR_TOKEN_MAX = 60


@dataclass(frozen=True)
class _Token:
    kind: str  # "ident" | "string" | "punct" | "eof"
    value: str
    line: int
    col: int

    def describe(self) -> str:
        if self.kind == "eof":
            return "end of input"
        text = f'"{self.value}"' if self.kind == "string" else self.value
        if len(text) > _ERR_TOKEN_MAX:
            text = text[: _ERR_TOKEN_MAX - 3] + "..."
        return f"`{text}`" if self.kind != "string" and text.isprintable() else repr(text)


class _LexError(Exception):
    def __init__(self, message: str, token: _Token):
        super().__init__(message)
        self.message = message
        self.token = token


def _cedar_tokens(text: str) -> Iterator[_Token]:
    """String-aware Cedar tokenizer: `//` starts a comment only outside double-quoted strings."""
    i, n = (1 if text.startswith("﻿") else 0), len(text)
    line, line_start = 1, 0
    while i < n:
        ch = text[i]
        if ch == "\n":
            line, line_start, i = line + 1, i + 1, i + 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        col = i - line_start + 1
        if text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == '"':
            buf: list[str] = []
            j = i + 1
            while True:
                if j >= n or text[j] == "\n":
                    raise _LexError("unterminated string literal", _Token("string", text[i + 1 : j], line, col))
                c = text[j]
                if c == '"':
                    break
                if c != "\\":
                    buf.append(c)
                    j += 1
                    continue
                esc = text[j + 1] if j + 1 < n else ""
                if esc in _CEDAR_ESCAPES:
                    buf.append(_CEDAR_ESCAPES[esc])
                    j += 2
                    continue
                uni = _CEDAR_UNICODE_ESCAPE_RE.match(text, j + 2) if esc == "u" else None
                if uni and int(uni.group(1), 16) <= 0x10FFFF:
                    buf.append(chr(int(uni.group(1), 16)))
                    j = uni.end()
                    continue
                raise _LexError("invalid escape sequence", _Token("punct", text[j : j + 2], line, j - line_start + 1))
            yield _Token("string", "".join(buf), line, col)
            i = j + 1
            continue
        ident = _CEDAR_IDENT_RE.match(text, i)
        if ident:
            yield _Token("ident", ident.group(0), line, col)
            i = ident.end()
            continue
        if text[i : i + 2] in _CEDAR_PUNCT2:
            yield _Token("punct", text[i : i + 2], line, col)
            i += 2
            continue
        if ch in _CEDAR_PUNCT1:
            yield _Token("punct", ch, line, col)
            i += 1
            continue
        raise _LexError("unexpected character", _Token("punct", ch, line, col))
    yield _Token("eof", "", line, i - line_start + 1)


class _CedarParser:
    """Recursive-descent parser for the Cedar subset above. Fails closed on anything else."""

    def __init__(self, text: str, source_name: str):
        self.source_name = source_name
        self.statement = 1
        self.namespace = ""
        self._tokens = _cedar_tokens(text)
        self.cur = self._next()

    def _next(self) -> _Token:
        try:
            return next(self._tokens)
        except _LexError as exc:
            raise self._error(exc.message, exc.token) from None

    def _error(self, message: str, token: _Token) -> PolicyParseError:
        return PolicyParseError(
            f"{self.source_name}: statement {self.statement}: {message}; "
            f"got {token.describe()} at line {token.line}, column {token.col}."
        )

    def _advance(self) -> _Token:
        tok = self.cur
        if tok.kind != "eof":
            self.cur = self._next()
        return tok

    def _at(self, kind: str, value: str | None = None) -> bool:
        return self.cur.kind == kind and (value is None or self.cur.value == value)

    def _expect(self, kind: str, value: str | None, what: str) -> _Token:
        if not self._at(kind, value):
            raise self._error(f"expected {what}", self.cur)
        return self._advance()

    def _punct(self, value: str) -> _Token:
        return self._expect("punct", value, f"`{value}`")

    def _keyword(self, word: str) -> _Token:
        return self._expect("ident", word, f"`{word}`")

    def _id_literal(self, what: str) -> str:
        tok = self._expect("string", None, f"{what} string literal")
        if len(tok.value) > _CEDAR_ID_MAX or not _CEDAR_ID_RE.fullmatch(tok.value):
            raise self._error(
                f"unsupported {what} (allowed: letters, digits, `_ . : @ -` and single `/` separators, "
                f"at most {_CEDAR_ID_MAX} characters)",
                tok,
            )
        return tok.value

    def _entity_type(self, expected: str) -> None:
        ns = self._expect("ident", None, "namespace identifier")
        if not self.namespace:
            self.namespace = ns.value
        elif ns.value != self.namespace:
            raise self._error(f"mixed namespaces (this file already uses `{self.namespace}`)", ns)
        self._punct("::")
        type_tok = self._expect("ident", None, f"entity type `{expected}`")
        if type_tok.value != expected:
            raise self._error(f"unsupported entity type; expected `{ns.value}::{expected}`", type_tok)

    def _entity_ref(self, expected: str) -> str:
        self._entity_type(expected)
        self._punct("::")
        return self._id_literal(f"{expected} id")

    def _principal(self) -> tuple[str, ...]:
        self._keyword("principal")
        if self._at("ident", "in"):
            self._advance()
            return (self._entity_ref("Group"),)
        if not self._at("punct", ","):
            raise self._error('unsupported principal; only `principal` or `principal in <Ns>::Group::"..."`', self.cur)
        return ()

    def _action(self) -> None:
        self._keyword("action")
        self._punct("==")
        self._entity_type("Action")
        self._punct("::")
        tok = self._expect("string", None, "action id string literal")
        if tok.value != "query":
            raise self._error('unsupported action; only `<Ns>::Action::"query"` is enforced by refdesk', tok)

    def _resource(self) -> tuple[str, str | None]:
        self._keyword("resource")
        if self._at("punct", "=="):
            self._advance()
            return "dataset", self._entity_ref("Dataset")
        if self._at("ident", "is"):
            self._advance()
            self._entity_type("Column")
            return "column", None
        if not self._at("punct", ")"):
            raise self._error(
                'unsupported resource; only `resource`, `resource == <Ns>::Dataset::"..."` or `resource is <Ns>::Column`',
                self.cur,
            )
        return "dataset", None

    def _when_personal_data(self) -> None:
        unsupported = 'unsupported `when` condition; only `resource.personalData != "none"`'
        self._punct("{")
        self._keyword("resource")
        self._punct(".")
        attr = self._expect("ident", None, "attribute `personalData`")
        if attr.value != "personalData":
            raise self._error(unsupported, attr)
        self._punct("!=")
        lit = self._expect("string", None, '`"none"`')
        if lit.value != "none":
            raise self._error(unsupported, lit)
        self._punct("}")

    def _unless_groups(self) -> tuple[str, ...]:
        self._punct("{")
        groups: list[str] = []
        while True:
            self._keyword("principal")
            self._keyword("in")
            groups.append(self._entity_ref("Group"))
            if not self._at("punct", "||"):
                break
            self._advance()
        self._punct("}")
        return tuple(groups)

    def _statement(self, seen_ids: set[str]) -> PolicyRule:
        rule_id = ""
        while self._at("punct", "@"):
            at = self._advance()
            name = self._expect("ident", None, "annotation name")
            if name.value != "id":
                raise self._error('unsupported annotation; only `@id("...")` is allowed', name)
            if rule_id:
                raise self._error("duplicate `@id` annotation", at)
            self._punct("(")
            rule_id = self._id_literal("policy id")
            self._punct(")")

        effect_tok = self.cur
        if not (self._at("ident", "permit") or self._at("ident", "forbid")):
            raise self._error("expected `permit` or `forbid`", effect_tok)
        effect = self._advance().value

        self._punct("(")
        principal_groups = self._principal()
        self._punct(",")
        self._action()
        self._punct(",")
        resource_kind, resource_id = self._resource()
        self._punct(")")

        personal_data_ne_none = False
        unless_groups: tuple[str, ...] = ()
        seen_clauses: set[str] = set()
        while self._at("ident", "when") or self._at("ident", "unless"):
            clause = self._advance()
            if effect == "permit":
                raise self._error("`when`/`unless` on `permit` is not supported (refdesk cannot enforce it)", clause)
            if clause.value in seen_clauses:
                raise self._error(f"duplicate `{clause.value}` clause", clause)
            seen_clauses.add(clause.value)
            if clause.value == "when":
                if resource_kind != "column":
                    raise self._error('`when { resource.personalData != "none" }` requires `resource is <Ns>::Column`', clause)
                self._when_personal_data()
                personal_data_ne_none = True
            else:
                unless_groups = self._unless_groups()

        # Check `;` without consuming it: consuming lexes the next token, whose errors belong to the next statement.
        if not self._at("punct", ";"):
            raise self._error("expected `;`", self.cur)
        end = self.cur
        if resource_kind == "column" and effect == "permit":
            raise self._error("`permit` on `resource is <Ns>::Column` is not supported; permit per Dataset", effect_tok)
        if resource_kind == "column" and not personal_data_ne_none:
            raise self._error('`forbid` on `resource is <Ns>::Column` requires `when { resource.personalData != "none" }`', end)

        rule_id = rule_id or f"{self.source_name}#{self.statement}"
        if rule_id in seen_ids:
            raise self._error(f"duplicate policy id `{rule_id}`", effect_tok)
        seen_ids.add(rule_id)
        rule = PolicyRule(
            rule_id=rule_id,
            effect=effect,
            resource_kind=resource_kind,
            resource_id=resource_id,
            principal_groups=principal_groups,
            unless_groups=unless_groups,
            personal_data_ne_none=personal_data_ne_none,
        )
        self.statement += 1
        self._advance()  # past `;`
        return rule

    def parse(self) -> list[PolicyRule]:
        rules: list[PolicyRule] = []
        seen_ids: set[str] = set()
        while not self._at("eof"):
            rules.append(self._statement(seen_ids))
        return rules


def parse_cedar_policies(text: str, source_name: str = "policy.cedar") -> list[PolicyRule]:
    """Parse Stringline Cedar policies into executable PolicyRule objects, failing closed.

    Anything outside the grammar above raises PolicyParseError naming `source_name`, the statement
    index and the offending token.
    """
    return _CedarParser(text, source_name).parse()


def load_stringline_estate(
    estate_dir: Path,
    default_project: str,
    default_dataset: str,
    dataset_map: dict[str, str] | None = None,
) -> StringlineEstate:
    """Load a full Stringline estate directory into normalized gateway models.

    Fails closed: a missing estate directory raises FileNotFoundError and a non-directory raises
    ValueError, instead of loading an empty catalog and policy set.
    """
    estate_dir = Path(estate_dir).resolve()
    if not estate_dir.exists():
        raise FileNotFoundError(f"Stringline estate directory not found: {estate_dir}")
    if not estate_dir.is_dir():
        raise ValueError(f"Stringline estate path is not a directory: {estate_dir}")

    sl_yaml = estate_dir / "stringline.yaml"
    sl_meta = yaml.safe_load(sl_yaml.read_text(encoding="utf-8")) if sl_yaml.exists() else {}
    org = str((sl_meta or {}).get("org", ""))

    codeowners = _parse_codeowners(estate_dir / "CODEOWNERS")

    # Semantic models first: their Ossie source identifiers give contracts their BigQuery coordinates.
    metrics: list[MetricSpec] = []
    ossie_source_map: dict[str, tuple[str, str, str]] = {}
    for p, rel in _estate_files(estate_dir, "semantic", "*.ossie.yaml"):
        m_list, s_map = _parse_ossie_semantic(p, rel)
        metrics.extend(m_list)
        ossie_source_map.update(s_map)

    tables: list[TableSpec] = []
    for p, rel in _estate_files(estate_dir, "contracts", "*.odcs.yaml"):
        tables.extend(_parse_odcs_contract(p, rel, default_project, default_dataset, dataset_map or {}, ossie_source_map))

    concepts = [_parse_frontmatter_md(p, rel, org) for p, rel in _estate_files(estate_dir, "context", "*.md")]

    policies: list[PolicyRule] = []
    for p, rel in _estate_files(estate_dir, "policies", "*.cedar"):
        policies.extend(parse_cedar_policies(p.read_text(encoding="utf-8"), source_name=rel))

    return StringlineEstate(
        org=org,
        tables=tables,
        metrics=metrics,
        concepts=concepts,
        policies=policies,
        codeowners=codeowners,
    )


def _estate_files(estate_dir: Path, subdir: str, pattern: str) -> list[tuple[Path, str]]:
    """Sorted `(path, estate-relative path)` pairs matching `pattern` under `estate_dir/subdir`, if it exists."""
    root = estate_dir / subdir
    return [(p, str(p.relative_to(estate_dir))) for p in sorted(root.rglob(pattern))] if root.exists() else []
