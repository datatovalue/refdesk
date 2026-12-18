"""Semantic Layer Engine — ensures every AI query uses the exact same definitions & calculations.

Feeds Claude / MCP clients through four reinforcing channels from one source of truth
(Stringline Ossie + OKF + ODCS, or standalone YAML):
  1. MCP server.instructions (auto-injected on connect; generic, never lists metrics)
  2. Dedicated read-only semantic tools (`list_metrics`, `get_metric`, `get_concept`)
  3. MCP Resources (`metric://...`, `concept://...`, `guide://agent-skill`)
  4. Generated Claude `SKILL.md` export (`refdesk export-skill`, or a `<slug>/SKILL.md` zip)

When caller groups are passed, metrics, tables and concepts are filtered by the PolicyEngine so a
caller never learns about a metric whose source tables (or referenced restricted columns) it
cannot query.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
import zipfile
from collections.abc import Iterator
from pathlib import Path

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.scope import Scope, traverse_scope, walk_in_scope

from refdesk.config import ConceptSpec, GatewayConfig, MetricSpec, TableSpec
from refdesk.policy import PolicyEngine
from refdesk.query_guard import _using_sides

ActorGroups = tuple[str, ...] | list[str]

# Words that carry no metric identity on their own ("ctr rate" must not match every *_rate metric).
_STOPWORDS = frozenset(
    {
        "rate", "share", "count", "total", "daily", "metric", "metrics",
        "how", "much", "many", "what", "whats", "is", "are", "the", "a", "an",
        "of", "by", "for", "in", "on", "to", "and", "per", "our", "my", "we", "me",
    }
)
_EXACT_KEY_SCORE = 2_000_000      # exact metric_id / name
_EXACT_ALIAS_SCORE = 1_000_000    # exact display_name / synonym
_MAX_OTHER_MATCHES = 10
_SKILL_NAME_MAX = 64
_SKILL_DESCRIPTION_MAX = 1024
_SKILL_RESERVED_WORDS = ("claude", "anthropic")
_SKILL_FALLBACK_NAME = "refdesk-warehouse"


def _parse_metric_expr(sql: str) -> exp.Expr | None:
    """Parse one GoogleSQL metric expression; return None if empty or unparseable."""
    if not (sql or "").strip():
        return None
    try:
        return sqlglot.parse_one(sql, read="bigquery")
    except (SqlglotError, RecursionError):
        return None


def _unnest_bindings(select: exp.Select) -> set[str]:
    """Lowercased local aliases introduced by UNNEST(...) [AS x] [WITH OFFSET AS y] in a SELECT."""
    names: set[str] = set()
    from_ = select.args.get("from_")
    items = ([from_.this] if from_ else []) + [j.this for j in select.args.get("joins") or []]
    for item in items:
        if isinstance(item, exp.Unnest):
            if item.alias:
                names.add(item.alias.lower())
            alias_node = item.args.get("alias")
            if isinstance(alias_node, exp.TableAlias):
                for col in alias_node.columns:
                    if col.name:
                        names.add(col.name.lower())
            offset = item.args.get("offset")
            if isinstance(offset, exp.Expr) and offset.name:
                names.add(offset.name.lower())
    return names


def _scope_chain(scope: Scope | None) -> Iterator[Scope]:
    """`scope`, then each enclosing scope outward."""
    while scope is not None:
        yield scope
        scope = scope.parent


def _source_table_node(spec: TableSpec) -> exp.Table:
    return exp.Table(
        this=exp.to_identifier(spec.table, quoted=True),
        db=exp.to_identifier(spec.dataset, quoted=True),
        catalog=exp.to_identifier(spec.project, quoted=True),
    )


def _tokenize(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", (text or "").lower()))


def _normalize(text: str) -> str:
    return " ".join((text or "").lower().split())


def _skill_slug(server_name: str) -> str:
    """Claude skill `name`: lowercase `[a-z0-9-]`, <= 64 chars, without reserved words."""
    slug = re.sub(r"[^a-z0-9]+", "-", (server_name or "").lower())
    previous = None
    while previous != slug:  # repeat so removals cannot re-form a reserved word
        previous = slug
        for word in _SKILL_RESERVED_WORDS:
            slug = slug.replace(word, "")
    slug = re.sub(r"-{2,}", "-", slug).strip("-")[:_SKILL_NAME_MAX].rstrip("-")
    return slug or _SKILL_FALLBACK_NAME


def _single_line(text: str, limit: int) -> str:
    """Printable single-line text without `<`/`>` (no XML tags in skill frontmatter), truncated to `limit`."""
    text = "".join(ch for ch in " ".join((text or "").split()) if ch.isprintable() and ch not in "<>")
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


class SemanticEngine:
    def __init__(self, config: GatewayConfig, policy_engine: PolicyEngine):
        self.config = config
        self.policy_engine = policy_engine
        self._concepts_by_id = {c.concept_id.lower(): c for c in config.concepts}

    # -- visibility -----------------------------------------------------
    def _resolve_table(self, name: str) -> TableSpec | None:
        spec = self.config.find_table(name)
        if spec is not None:
            return spec
        parts = (name or "").strip().strip("`").split(".")
        if not all(parts):
            return None
        if len(parts) == 3:
            proj, ds, tbl = parts
        elif len(parts) == 2:
            proj, (ds, tbl) = self.config.data_project, parts
        else:
            return None
        return TableSpec(dataset_id=f"{ds}.{tbl}", project=proj, dataset=ds, table=tbl)

    def _resolve_exp_table(self, tbl: exp.Table) -> TableSpec | None:
        parts = [s for p in tbl.parts for s in p.name.split(".")]
        if not parts or not all(parts):
            return None
        if len(parts) == 1:
            return self.config.find_table(parts[0]) or TableSpec(
                dataset_id=f"{self.config.default_dataset}.{parts[0]}",
                project=self.config.data_project,
                dataset=self.config.default_dataset,
                table=parts[0],
            )
        return self._resolve_table(".".join(parts)) if len(parts) <= 3 else None

    def _restricted_names(self, groups: tuple[str, ...], spec: TableSpec) -> set[str]:
        return {c.name.lower() for c, _ in self.policy_engine.restricted_columns(groups, spec)}

    def _column_allowed_on_spec(self, groups: tuple[str, ...], spec: TableSpec, col_name: str) -> bool:
        col = col_name.lower()
        return col not in self._restricted_names(groups, spec) and (not spec.columns or col in spec.column_map())

    def is_metric_visible(self, metric: MetricSpec, actor_groups: ActorGroups) -> bool:
        """A metric is visible only if `run_query` would accept its reads for these groups.

        - Every declared source table and any table read inside a nested subquery must be permitted.
        - Local lexical bindings (CTEs, derived subqueries, UNNEST aliases) are resolved before
          checking warehouse column contracts and restrictions.
        - Qualified references (`table.col`) are verified against that specific source's contract
          and restrictions.
        - A metric without source tables is visible only if its SQL is a pure constant/scalar
          expression with no column, relation, subquery, wildcard, or aggregate reads.
        """
        groups = tuple(actor_groups)
        expr = _parse_metric_expr(metric.sql_expression)
        if expr is None:
            return False  # an expression we cannot parse could read anything

        if not metric.source_tables:
            if not self.policy_engine.visible_tables(groups):
                return False
            # Source-less metrics may only be data-independent constants (including constant
            # scalar subqueries like `(SELECT 1)`): no warehouse tables, wildcards, aggregates,
            # or unresolvable column references.
            if any(True for _ in expr.find_all(exp.Table, exp.Star, exp.AggFunc)):
                return False
            wrapper = exp.select(expr.copy())
            try:
                scopes = traverse_scope(wrapper)
            except (SqlglotError, RecursionError, ValueError):
                return False
            local_by_scope: dict[int, set[str]] = {}
            for sc in scopes:
                loc: set[str] = set()
                if isinstance(sc.expression, exp.Select):
                    loc |= _unnest_bindings(sc.expression)
                try:
                    selected = sc.selected_sources
                except (SqlglotError, ValueError):
                    return False
                for alias, (_node, src) in selected.items():
                    if isinstance(src, exp.Table):
                        return False
                    loc.add(alias.lower())
                    if isinstance(src, Scope) and isinstance(src.expression, exp.Select):
                        loc.update(n.lower() for n in src.expression.named_selects if n and "*" not in n)
                local_by_scope[id(sc)] = loc
            for sc in scopes:
                for node in walk_in_scope(sc.expression):
                    if isinstance(node, exp.Column):
                        parts = tuple(p.name.lower() for p in node.parts if p.name)
                        if parts and not any(parts[0] in local_by_scope.get(id(s), set()) for s in _scope_chain(sc)):
                            return False
            return True

        specs: list[TableSpec] = []
        for name in metric.source_tables:
            spec = self._resolve_table(name)
            if spec is None or not self.policy_engine.can_access_table(groups, spec).allowed:
                return False
            specs.append(spec)

        # Wrap the metric expression in a synthetic SELECT over its declared source tables so
        # sqlglot's scope analyzer resolves nested subqueries, CTEs, UNNEST bindings, and qualifiers.
        wrapper = exp.select(expr.copy()).from_(_source_table_node(specs[0]))
        for extra in specs[1:]:
            wrapper = wrapper.join(_source_table_node(extra), join_type="CROSS")

        try:
            scopes = traverse_scope(wrapper)
        except (SqlglotError, RecursionError, ValueError):
            return False

        # Collect per-scope real tables and non-real lexical bindings (ONLY sources actually selected
        # in that scope's FROM/JOIN clauses — never unused CTEs!).
        scope_reals: dict[int, list[tuple[frozenset[str], TableSpec]]] = {}
        scope_real_by_node: dict[int, TableSpec] = {}
        scope_locals: dict[int, set[str]] = {}
        scope_local_by_node: dict[int, set[str]] = {}
        accounted_tables: set[int] = set()

        for sc in scopes:
            reals_here: list[tuple[frozenset[str], TableSpec]] = []
            locals_here: set[str] = set()
            cte_names = {k.lower() for k in sc.cte_sources}
            if isinstance(sc.expression, exp.Select):
                locals_here |= _unnest_bindings(sc.expression)
                # Account for CTE table references (their bodies are checked as separate Scopes).
                for node in walk_in_scope(sc.expression):
                    if (
                        isinstance(node, exp.Table)
                        and not node.db
                        and not node.catalog
                        and node.name.lower() in cte_names
                    ):
                        accounted_tables.add(id(node))
            try:
                selected = sc.selected_sources
            except (SqlglotError, ValueError):
                return False
            for alias, (node, src) in selected.items():
                if isinstance(src, exp.Table):
                    accounted_tables.add(id(src))
                    tspec = self._resolve_exp_table(src)
                    if tspec is None or not self.policy_engine.can_access_table(groups, tspec).allowed:
                        return False
                    names = frozenset({alias.lower(), src.name.lower(), tspec.table.lower()})
                    reals_here.append((names, tspec))
                    scope_real_by_node[id(node)] = tspec
                    scope_real_by_node[id(src)] = tspec
                else:
                    locals_here.add(alias.lower())
                    cols_out: set[str] = set()
                    if isinstance(src, Scope) and isinstance(src.expression, exp.Select):
                        cols_out = {n.lower() for n in src.expression.named_selects if n and "*" not in n}
                        locals_here.update(cols_out)
                    scope_local_by_node[id(node)] = cols_out
                    if isinstance(node.parent, exp.Subquery):
                        scope_local_by_node[id(node.parent)] = cols_out
            scope_reals[id(sc)] = reals_here
            scope_locals[id(sc)] = locals_here

        # Fail closed if any exp.Table node inside the metric expression was not scoped.
        if any(id(t) not in accounted_tables for t in wrapper.find_all(exp.Table)):
            return False

        def find_qualified_source(sc: Scope, qualifier: str) -> tuple[str, list[TableSpec]]:
            for cur in _scope_chain(sc):
                matched = [spec for names, spec in scope_reals.get(id(cur), []) if qualifier in names]
                if matched:
                    return ("real", matched)
                if qualifier in scope_locals.get(id(cur), set()):
                    return ("local", [])
            return ("unknown", [])

        def visible_reals(sc: Scope) -> list[TableSpec]:
            return [spec for cur in _scope_chain(sc) for _, spec in scope_reals.get(id(cur), [])]

        def resolve_unqualified(sc: Scope, col_name: str) -> bool:
            """Resolve `col_name` scope-by-scope so outer locals can never mask inner real restrictions."""
            saw_real = False
            all_real_contracted = True
            for cur in _scope_chain(sc):
                reals_here = [spec for _, spec in scope_reals.get(id(cur), [])]
                if reals_here:
                    saw_real = True
                    # Check restrictions on this scope's real tables BEFORE any outer scope.
                    if any(col_name in self._restricted_names(groups, s) for s in reals_here):
                        return False
                    if any(not s.columns for s in reals_here):
                        all_real_contracted = False
                    if any(col_name in s.column_map() for s in reals_here):
                        return True
                if col_name in scope_locals.get(id(cur), set()):
                    return True
            return saw_real and not all_real_contracted

        for sc in scopes:
            # Check JOIN ... USING (key) identifiers strictly against the real tables on each side of THAT join.
            if isinstance(sc.expression, exp.Select):
                for key, sides in _using_sides(sc.expression).items():
                    for side_nodes in sides:
                        side_reals = [scope_real_by_node[id(n)] for n in side_nodes if id(n) in scope_real_by_node]
                        if not side_reals:
                            continue
                        derived_supplies = any(
                            key in scope_local_by_node.get(id(n), set())
                            or (isinstance(n, exp.Subquery) and key in scope_local_by_node.get(id(n.this), set()))
                            for n in side_nodes
                            if id(n) not in scope_real_by_node
                        )
                        declaring = [s for s in side_reals if key in s.column_map()]
                        supplied = bool(declaring) or derived_supplies
                        charged = [
                            s for s in side_reals if not supplied or s in declaring or not s.columns
                        ]
                        for s in charged:
                            if not self._column_allowed_on_spec(groups, s, key):
                                return False

            for node in walk_in_scope(sc.expression):
                if isinstance(node, exp.Star):
                    if isinstance(node.parent, exp.Count):
                        continue
                    # Projection `*` on a scope reading a real table with restricted or contracted columns.
                    reals = [spec for _, spec in scope_reals.get(id(sc), [])]
                    if any(self.policy_engine.restricted_columns(groups, s) or s.columns for s in reals):
                        return False
                elif isinstance(node, exp.Column):
                    parts = tuple(p.name.lower() for p in node.parts if p.name)
                    if not parts:
                        continue
                    if len(parts) >= 2:
                        qual, field = parts[0], parts[1]
                        kind, matched_specs = find_qualified_source(sc, qual)
                        if kind == "local":
                            continue
                        if kind == "real":
                            if not all(self._column_allowed_on_spec(groups, s, field) for s in matched_specs):
                                return False
                            continue
                        # `qual` is neither a local binding nor a known table name: it is either a
                        # struct column (`struct_col.field`) or a conventional shorthand alias
                        # (`e.page_path`) in a reusable metric fragment. Reject if either part hits
                        # a restricted column, and require at least one of the two to be contracted.
                        candidates = visible_reals(sc)
                        if not candidates:
                            return False
                        if any({qual, field} & self._restricted_names(groups, s) for s in candidates):
                            return False
                        if all(s.columns for s in candidates) and not any(
                            qual in s.column_map() or field in s.column_map() for s in candidates
                        ):
                            return False
                        continue
                    col_name = parts[0]

                    # Whole-row reference to a real table alias/name in scope chain (checked before outer locals).
                    kind_wr, wr_specs = find_qualified_source(sc, col_name)
                    if kind_wr == "real":
                        if any(self.policy_engine.restricted_columns(groups, s) or s.columns for s in wr_specs):
                            return False
                        continue

                    if not resolve_unqualified(sc, col_name):
                        return False

        return True

    def _candidates(self, actor_groups: ActorGroups | None) -> list[MetricSpec]:
        if actor_groups is None:
            return list(self.config.metrics)
        groups = tuple(actor_groups)
        return [m for m in self.config.metrics if self.is_metric_visible(m, groups)]

    # -- lookup ---------------------------------------------------------
    def list_metrics(self, actor_groups: ActorGroups | None = None) -> list[dict]:
        return [
            {
                "metric_id": m.metric_id,
                "name": m.name,
                "display_name": m.display_name,
                "description": m.description,
                "synonyms": list(m.synonyms),
                "source_tables": list(m.source_tables),
                "owner": m.owner,
            }
            for m in self._candidates(actor_groups)
        ]

    def _ranked(self, query: str, actor_groups: ActorGroups | None) -> list[tuple[int, MetricSpec]]:
        q = _normalize(query)
        if not q:
            return []
        candidates = self._candidates(actor_groups)

        # 1. Exact metric_id / name, then exact display_name / synonym: these win outright.
        exact_key = [m for m in candidates if q in (m.metric_id.lower(), m.name.lower())]
        if exact_key:
            return [(_EXACT_KEY_SCORE, m) for m in sorted(exact_key, key=lambda m: m.name)]
        exact_alias = [
            m for m in candidates if q == _normalize(m.display_name) or q in {_normalize(s) for s in m.synonyms}
        ]
        if exact_alias:
            return [(_EXACT_ALIAS_SCORE, m) for m in sorted(exact_alias, key=lambda m: m.name)]

        # 2. Meaningful-token overlap; at least one token must hit name/display_name/synonyms.
        q_tokens = _tokenize(q) - _STOPWORDS
        scored: list[tuple[int, MetricSpec]] = []
        for m in candidates:
            high = q_tokens & _tokenize(" ".join([m.name, m.display_name, *m.synonyms]))
            if not high:
                continue
            low = q_tokens & _tokenize(m.description)
            scored.append((3 * len(high) + len(low), m))
        scored.sort(key=lambda x: (-x[0], x[1].name))
        return scored

    def search_metrics(self, query: str, actor_groups: ActorGroups | None = None) -> list[MetricSpec]:
        """Ranked matches; an empty/whitespace query matches nothing."""
        return [m for _, m in self._ranked(query, actor_groups)]

    def get_metric_detail(self, query: str, actor_groups: ActorGroups | None = None) -> dict | None:
        ranked = self._ranked(query, actor_groups)
        if not ranked:
            return None
        top_score, m = ranked[0]
        tied = [x for score, x in ranked[1:] if score == top_score]
        others = tied if tied else [x for _, x in ranked[1:4]]
        concept = self._concepts_by_id.get(m.concept_id.lower()) if m.concept_id else None
        detail = {
            "metric_id": m.metric_id,
            "name": m.name,
            "display_name": m.display_name,
            "description": m.description,
            "canonical_sql": m.sql_expression,
            "datatype": m.datatype,
            "source_tables": list(m.source_tables),
            "synonyms": list(m.synonyms),
            "caveats": m.caveats,
            "owner": m.owner,
            "concept": (
                {
                    "concept_id": concept.concept_id,
                    "title": concept.title,
                    "agent_rules": list(concept.agent_rules),
                    "not_to_be_confused_with": list(concept.not_to_be_confused_with),
                }
                if concept
                else None
            ),
            "ambiguous": bool(tied),
            "other_matches": [x.metric_id for x in others[:_MAX_OTHER_MATCHES]],
        }
        if tied:
            detail["clarification"] = (
                "Several canonical metrics match this query equally well (see `other_matches`). "
                "Ask the user which one they mean before computing anything; do not guess."
            )
        return detail

    def is_hidden_metric(self, query: str, actor_groups: ActorGroups) -> bool:
        """True if `query` matches some metric globally that `actor_groups` may not see.

        Intended for callers that already got no visible match from `get_metric_detail(query, groups)`,
        so they can log `policy_denied` and answer with a denial that does not reveal the metric.
        """
        groups = tuple(actor_groups)
        return any(not self.is_metric_visible(m, groups) for m in self.search_metrics(query))

    def get_concept(self, query: str, actor_groups: ActorGroups | None = None) -> ConceptSpec | None:
        """Exact concept_id, then substring of concept_id or title. With `actor_groups`, only the concepts
        those groups may see (`_concepts_for` their visible metrics) are searched."""
        q = (query or "").strip().lower()
        if not q:
            return None
        pool = list(self.config.concepts) if actor_groups is None else self._concepts_for(self._candidates(actor_groups))
        for c in pool:
            if q == c.concept_id.lower():
                return c
        for c in pool:
            if q in c.concept_id.lower() or q in c.title.lower():
                return c
        return None

    def is_hidden_concept(self, query: str, actor_groups: ActorGroups) -> bool:
        """True if `query` matches a concept globally but none that `actor_groups` may see.

        Lets callers log `policy_denied` and answer with a denial that does not reveal the concept.
        """
        return self.get_concept(query, actor_groups) is None and self.get_concept(query) is not None

    # -- agent channels -------------------------------------------------
    def build_server_instructions(self, visible_tools: frozenset[str] | None = None) -> str:
        """Build MCP server.instructions for the tools a caller may see (`visible_tools`; None: every tool this
        configuration registers).

        A pure function of the configuration and that set, so it is the same for every caller with the same
        selectors, whatever their groups. Apart from the operator's `instructions_extra`, appended verbatim, it names no
        metric, table or dataset, and each workflow step appears only when every tool it names (or, for dashboards,
        the query results it is about) is visible.
        """
        def can(*tools: str) -> bool:
            return visible_tools is None or all(tool in visible_tools for tool in tools)

        offer_feedback = self.config.feedback.enabled and can("report_feedback")  # disabled feedback registers no tool
        steps = [
            (
                can("get_metric", "list_metrics"),
                "Before computing any KPI, call `get_metric(query)` and use its `canonical_sql` exactly. Use "
                "`list_metrics()` only to find a metric's name. Never invent an ad-hoc formula when a canonical "
                "metric exists. If `get_metric` reports `ambiguous: true`, ask the user which metric they mean.",
            ),
            (
                can("list_tables", "describe_table"),
                "Call `list_tables` and `describe_table` before writing SQL; obey every table's `instructions`, "
                "timezone, partition filter, and aggregation rules.",
            ),
            (
                can("run_query"),
                "Call `run_query` with one BigQuery Standard SQL SELECT. Always filter on partition/date columns. "
                "Compute totals and rates in SQL, never from returned rows; row-level SELECTs of permitted columns "
                "are allowed within the row cap.",
            ),
            (
                True,
                "If a requested table, column, or metric does NOT exist — or you get stuck on an ambiguous "
                "calculation or discrepancy — state clearly what is missing"
                + (
                    " and offer to call `report_feedback(...)` so the user can approve logging a structured gap ticket "
                    "for the data team (NEVER put PII or raw result rows in feedback)."
                    if offer_feedback else "."
                ),
            ),
            (
                can("run_query"),
                "Dashboards: run one aggregated query per panel, display data_as_of_utc as 'Updated ...', warn when "
                "stale or truncated, and set refresh intervals no shorter than freshness_sla. For year-over-year "
                "comparisons under a partition span limit, read each period in its own CTE.",
            ),
        ]
        lines = [f"Governed read-only BigQuery gateway for {self.config.server_name}.", "MANDATORY WORKFLOW:"]
        lines += [f"{number}. {text}" for number, text in enumerate((text for shown, text in steps if shown), 1)]
        if self.config.instructions_extra.strip():
            lines.append("")
            lines.append(self.config.instructions_extra.strip())
        return "\n".join(lines)

    def _concepts_for(self, metrics: list[MetricSpec]) -> list[ConceptSpec]:
        """Concepts linked to a visible metric, plus concepts no metric links to."""
        linked_any = {m.concept_id.lower() for m in self.config.metrics if m.concept_id}
        linked_visible = {m.concept_id.lower() for m in metrics if m.concept_id}
        return [
            c for c in self.config.concepts
            if c.concept_id.lower() in linked_visible or c.concept_id.lower() not in linked_any
        ]

    def export_claude_skill(self, actor_groups: ActorGroups | None = None) -> str:
        """Compile a ready-to-install Claude SKILL.md from the catalog.

        With `actor_groups`, only metrics, tables and concepts those groups may use are included;
        without, everything inside `allowed_datasets` is.
        """
        if actor_groups is None:
            allowed = {(p.lower(), d.lower()) for p, d in self.config.allowed_datasets}
            metrics = list(self.config.metrics)
            tables = [t for t in self.config.tables if (t.project.lower(), t.dataset.lower()) in allowed]
            concepts = list(self.config.concepts)
            datasets = [d for _, d in self.config.allowed_datasets]
        else:
            groups = tuple(actor_groups)
            metrics = self._candidates(groups)
            tables = self.policy_engine.visible_tables(groups)
            concepts = self._concepts_for(metrics)
            datasets = list(dict.fromkeys(t.dataset for t in tables))

        server_name = " ".join(self.config.server_name.split())
        synonyms = ", ".join(sorted({s for m in metrics for s in m.synonyms})[:15])
        description = _single_line(
            f"Governed BigQuery analytics through `{server_name}`. "
            f"Use whenever the user asks for metrics or data from {', '.join(datasets) or 'the approved datasets'}"
            + (f" (including {synonyms})" if synonyms else "")
            + ".",
            _SKILL_DESCRIPTION_MAX,
        )

        out = [
            "---",
            f"name: {json.dumps(_skill_slug(self.config.server_name))}",
            f"description: {json.dumps(description, ensure_ascii=False)}",
            "---",
            "",
            f"# {server_name} — Agent Skill",
            "",
            "> Auto-generated by `refdesk` from the canonical semantic layer & data contracts. Do not hand-edit.",
            "",
            "## Workflow",
            "1. **Check canonical metrics first:** Call `get_metric(query)` before calculating any KPI. Use its exact `canonical_sql`.",
            "2. **Inspect approved tables:** Call `list_tables` and `describe_table(table)` before querying.",
            "3. **Run bounded SQL:** Call `run_query(sql, question_category=...)` with explicit columns (avoid `SELECT *`) and date/partition filters.",
            "4. **Report gaps & friction:** When data or a metric definition is missing, or a calculation is ambiguous, explain the gap"
            + (" and offer to run `report_feedback(...)`." if self.config.feedback.enabled else " to the user."),
            "",
            "## Canonical Metrics",
            "",
            "| Metric | Display Name | Synonyms | Source Tables | Canonical SQL |",
            "|---|---|---|---|---|",
        ]
        for m in metrics:
            sql_one_line = " ".join(m.sql_expression.split()).replace("|", "\\|")
            out.append(
                f"| `{m.metric_id}` | {m.display_name} | {', '.join(m.synonyms)} | {', '.join(m.source_tables)} | `{sql_one_line}` |"
            )

        out.extend(["", "## Approved Tables", "", "| Table | Type | Partition | Instructions |", "|---|---|---|---|"])
        for t in tables:
            part = f"`{t.partition_field}`" + (" (required)" if t.require_partition_filter else "") if t.partition_field else "—"
            instr = (t.instructions or t.description).replace("\n", " ").replace("|", "\\|")
            out.append(f"| `{t.short_name}` | {t.physical_type} | {part} | {instr} |")

        if concepts:
            out.extend(["", "## Business Concepts & Agent Rules", ""])
            for c in concepts:
                out.append(f"### {c.title} (`{c.concept_id}`)")
                if c.description:
                    out.append(c.description)
                for rule in c.agent_rules:
                    out.append(f"- {rule}")
                if c.not_to_be_confused_with:
                    out.append("- **Not to be confused with:** " + "; ".join(c.not_to_be_confused_with))
                out.append("")

        return "\n".join(out).rstrip() + "\n"

    def export_claude_skill_zip(self, out_path: str | Path, actor_groups: ActorGroups | None = None) -> Path:
        """Write an uploadable skill zip with `<slug>/SKILL.md` at the archive root; returns its path.

        Written to a temp file in the target directory and moved into place, so a failure never
        leaves a partial zip behind.
        """
        target = Path(out_path).resolve()
        content = self.export_claude_skill(actor_groups).encode("utf-8")
        entry = zipfile.ZipInfo(f"{_skill_slug(self.config.server_name)}/SKILL.md", date_time=(1980, 1, 1, 0, 0, 0))
        entry.compress_type = zipfile.ZIP_DEFLATED
        entry.external_attr = 0o644 << 16
        fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w") as zf:
                zf.writestr(entry, content)
            os.replace(tmp, target)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise
        return target
