"""Fail-closed Dataset and Column Access Policy Engine.

Evaluates Cedar-equivalent forbid-overrides-permit semantics over:
  - Stringline Cedar policies (`policies/*.cedar`)
  - Standalone YAML group ACLs (`gateway.yaml: policies`)

Security invariant:
  - If any `forbid` rule matches (and is not exempted by `unless_groups`), access is DENIED.
  - For datasets: in Stringline mode, or whenever any dataset rule is configured (even forbid-only),
    at least one `permit` rule MUST match (default-deny).
    Only in standalone mode with zero dataset rules is a table inside `allowed_datasets` permitted
    without a permit, and then only if it is declared in `tables` or `default_allow_dataset` is set.
  - For columns: permitted if the parent dataset is permitted AND no column `forbid` rule matches AND the gateway
    serves the column at all (`gateway_denial`: an explicit `personalData` label, no `expected_policy_tag`, and under
    `bigquery.strict_flat_schema` a flat scalar declared type), whatever the caller's groups. An `unless` group
    exception lifts only a `forbid`, never a `gateway_denial`: an unlabelled column is served to no one.
"""
from __future__ import annotations

from dataclasses import dataclass

from refdesk.config import (
    ColumnSpec,
    GatewayConfig,
    PolicyRule,
    TableSpec,
    dataset_key,
    is_flat_scalar_type,
    physical_key,
)
from refdesk.telemetry import tool_visible


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule_id: str
    reason: str


class PolicyEngine:
    def __init__(self, config: GatewayConfig):
        self.config = config
        self.dataset_rules = [r for r in config.policies if r.resource_kind == "dataset"]
        self.column_rules = [r for r in config.policies if r.resource_kind == "column"]
        self.allowed_datasets = {dataset_key(p, d) for p, d in config.allowed_datasets}
        self.declared_tables = {t.physical_key for t in config.tables}

    def _principal_matches(self, rule: PolicyRule, groups: set[str]) -> bool:
        if not rule.principal_groups:
            return True
        return bool(groups.intersection(rule.principal_groups))

    def _table_matches(self, rule: PolicyRule, table: TableSpec) -> bool:
        """Whether `rule` names `table`. A Stringline ID (`dataset:...`) matches its declaration's `dataset_id`, case
        aside. A warehouse name (`project.dataset.table`, `dataset.table` or a `dataset_id` alias) keeps its dataset
        and table spelling: BigQuery names are case-sensitive, so a `permit` on `curated.orders` never grants
        `curated.Orders`. A `forbid` still holds for any spelling (fail closed): a dataset with case-insensitive names
        reads both as one table. A 3-part `dataset_id` alias compares like a physical name, its project ID in any
        letter case, so a project map that rewrites both the alias and the rule keeps their match."""
        if rule.resource_id is None:
            return True
        target = rule.resource_id
        alias_parts = table.dataset_id.split(".") if ":" not in table.dataset_id else []
        alias = physical_key(*alias_parts) if len(alias_parts) == 3 else table.dataset_id
        names = {alias, table.physical_key, table.short_name}
        if ":" in target or rule.effect == "forbid":
            return target.lower() in {name.lower() for name in names}
        parts = target.split(".")
        return (physical_key(*parts) if len(parts) == 3 else target) in names

    def can_access_table(self, actor_groups: tuple[str, ...] | list[str], table: TableSpec) -> PolicyDecision:
        groups = set(actor_groups)

        # Hard boundary: table's dataset MUST be in allowed_datasets regardless of policies.
        if dataset_key(table.project, table.dataset) not in self.allowed_datasets:
            return PolicyDecision(
                allowed=False,
                rule_id="gateway.allowed_datasets",
                reason=f"Dataset `{table.project}.{table.dataset}` is outside the gateway's allowed_datasets boundary.",
            )

        # Evaluate explicit forbids first (forbid overrides permit).
        for rule in self.dataset_rules:
            if rule.effect == "forbid" and self._principal_matches(rule, groups) and self._table_matches(rule, table):
                if not groups.intersection(rule.unless_groups):
                    # The reason reaches the caller: the rule and the contract ID stay in `rule_id` and telemetry.
                    return PolicyDecision(
                        allowed=False,
                        rule_id=rule.rule_id,
                        reason=f"Access to `{table.short_name}` is forbidden by policy.",
                    )

        for rule in self.dataset_rules:
            if rule.effect == "permit" and self._principal_matches(rule, groups) and self._table_matches(rule, table):
                return PolicyDecision(allowed=True, rule_id=rule.rule_id, reason=f"Permitted by `{rule.rule_id}`.")

        # Simple standalone mode only: no estate and no dataset rules at all.
        if not self.config.stringline_root and not self.dataset_rules:
            if self.config.default_allow_dataset or table.physical_key in self.declared_tables:
                return PolicyDecision(allowed=True, rule_id="gateway.default_allow_dataset", reason="Allowed by dataset allowlist.")

        return self.default_denial(actor_groups, table)

    def deciding_groups(self, table: TableSpec) -> set[str]:
        """Every group a dataset rule naming `table` mentions, as a principal or an `unless` group: the only groups
        `can_access_table` looks at for this table, so a caller's other groups never change its answer."""
        found: set[str] = set()
        for rule in self.dataset_rules:
            if self._table_matches(rule, table):
                found.update(rule.principal_groups, rule.unless_groups)
        return found

    def default_denial(self, actor_groups: tuple[str, ...] | list[str], table: TableSpec) -> PolicyDecision:
        """The denial of a table no rule permits these groups to query (`policy.default_deny`)."""
        groups = set(actor_groups)
        reason = f"Groups {sorted(groups) or ['<none>']} are not permitted to query `{table.short_name}`."
        # Only where `report_feedback` is registered (feedback enabled) and this caller's selectors show it.
        if self.config.feedback.enabled and tool_visible("report_feedback"):
            reason += (
                " If the user needs access, you may optionally offer `report_feedback(kind='access_request', ...)` "
                "after confirming with them."
            )
        return PolicyDecision(allowed=False, rule_id="policy.default_deny", reason=reason)

    def can_access_column(
        self,
        actor_groups: tuple[str, ...] | list[str],
        table: TableSpec,
        column: ColumnSpec,
    ) -> PolicyDecision:
        ds_decision = self.can_access_table(actor_groups, table)
        if not ds_decision.allowed:
            return ds_decision
        if (denied := self.gateway_denial(table, column)) is not None:
            return denied

        groups = set(actor_groups)
        for rule in self.column_rules:
            if (
                rule.effect != "forbid"
                or not self._principal_matches(rule, groups)
                or groups.intersection(rule.unless_groups)
                or not self._table_matches(rule, table)
            ):
                continue
            personal = rule.personal_data_ne_none and column.personal_data.strip().lower() != "none"
            if personal or column.name.lower() in {c.lower() for c in rule.column_names}:
                return PolicyDecision(
                    allowed=False,
                    rule_id=rule.rule_id,
                    reason=(
                        f"Column `{table.table}.{column.name}` (personalData={column.personal_data}) "
                        f"is restricted by policy `{rule.rule_id}` for groups {sorted(groups)}."
                    ),
                )

        return PolicyDecision(allowed=True, rule_id=ds_decision.rule_id, reason="Column permitted.")

    def unconditional_denial(self, table: TableSpec, column: ColumnSpec | None = None) -> PolicyDecision | None:
        """The denial of `table` (or of its `column`) that holds for every caller, whatever its groups; None when some
        groups might read it. Only the rules that name no principal can say so: the `allowed_datasets` boundary, a
        `forbid` with no principal groups and no `unless_groups`, and for a column `gateway_denial`. An unscoped export
        (no groups) uses it to leave out what no caller can read."""
        if dataset_key(table.project, table.dataset) not in self.allowed_datasets:
            return self.can_access_table((), table)
        everyone = [r for r in self.config.policies if r.effect == "forbid" and not r.principal_groups and not r.unless_groups]
        for rule in everyone:
            if rule.resource_kind == "dataset" and self._table_matches(rule, table):
                return PolicyDecision(False, rule.rule_id, f"Access to `{table.short_name}` is forbidden by policy.")
        if column is None:
            return None
        if (denied := self.gateway_denial(table, column)) is not None:
            return denied
        for rule in everyone:
            if rule.resource_kind != "column" or not self._table_matches(rule, table):
                continue
            personal = rule.personal_data_ne_none and column.personal_data.strip().lower() != "none"
            if personal or column.name.lower() in {c.lower() for c in rule.column_names}:
                return PolicyDecision(False, rule.rule_id, f"Column `{table.table}.{column.name}` is restricted by policy.")
        return None

    def gateway_denial(self, table: TableSpec, column: ColumnSpec) -> PolicyDecision | None:
        """The denial of a column no caller may read through this gateway, whatever its groups; None otherwise.

        - A column without a `personalData` label (omitted, null, empty or blank): nobody reviewed whether it holds
          personal data, so it is never served, in either profile, and no `unless` group exception can serve it.
        - A column with `expected_policy_tag`: the warehouse denies it to the deployment reader, so it is never offered.
        - With `bigquery.strict_flat_schema`, a column whose declared type is not a flat scalar (STRUCT/RECORD, ARRAY,
          JSON, RANGE, or a missing or unrecognised type): nested payloads stay behind curated flat views.
        """
        if not column.personal_data.strip():
            return PolicyDecision(
                allowed=False,
                rule_id="policy.unlabelled_personal_data",
                reason=(
                    f"Column `{table.table}.{column.name}` has no `personalData` label and is not served by "
                    "this gateway. Label non-personal columns `personalData: none` explicitly in the contract."
                ),
            )
        if column.expected_policy_tag:
            return PolicyDecision(
                allowed=False,
                rule_id="bigquery.policy_tag",
                reason=f"Column `{table.table}.{column.name}` is protected by a BigQuery policy tag and is not served by "
                       "this gateway.",
            )
        if self.config.strict_flat_schema and not is_flat_scalar_type(column.data_type):
            return PolicyDecision(
                allowed=False,
                rule_id="bigquery.strict_flat_schema",
                reason=f"Column `{table.table}.{column.name}` is not a flat scalar column; this server serves only flat "
                       "scalar columns. Use the curated flat columns of the table instead.",
            )
        return None

    def restricted_columns(
        self,
        actor_groups: tuple[str, ...] | list[str],
        table: TableSpec,
    ) -> list[tuple[ColumnSpec, PolicyDecision]]:
        blocked: list[tuple[ColumnSpec, PolicyDecision]] = []
        for col in table.columns:
            decision = self.can_access_column(actor_groups, table, col)
            if not decision.allowed:
                blocked.append((col, decision))
        return blocked

    def visible_tables(self, actor_groups: tuple[str, ...] | list[str]) -> list[TableSpec]:
        """The effective declarations (`GatewayConfig.physical_tables`) the caller may query: a contract a
        `gateway.yaml` overlay of the same table supersedes is never listed, so it never prints a second row."""
        return [t for t in self.config.physical_tables().values() if self.can_access_table(actor_groups, t).allowed]
