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
    serves the column at all (`gateway_denial`: no `expected_policy_tag`, and under `bigquery.strict_flat_schema`
    a flat scalar declared type), whatever the caller's groups.
"""
from __future__ import annotations

from dataclasses import dataclass

from refdesk.config import ColumnSpec, GatewayConfig, PolicyRule, TableSpec, is_flat_scalar_type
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
        self.allowed_datasets = {(p.lower(), d.lower()) for p, d in config.allowed_datasets}
        self.declared_tables = {t.fq_name.lower() for t in config.tables}

    def _principal_matches(self, rule: PolicyRule, groups: set[str]) -> bool:
        if not rule.principal_groups:
            return True
        return bool(groups.intersection(rule.principal_groups))

    def _table_matches(self, rule: PolicyRule, table: TableSpec) -> bool:
        if rule.resource_id is None:
            return True
        target = rule.resource_id.lower()
        return target in {table.dataset_id.lower(), table.fq_name.lower(), table.short_name.lower()}

    def can_access_table(self, actor_groups: tuple[str, ...] | list[str], table: TableSpec) -> PolicyDecision:
        groups = set(actor_groups)

        # Hard boundary: table's dataset MUST be in allowed_datasets regardless of policies.
        if (table.project.lower(), table.dataset.lower()) not in self.allowed_datasets:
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
            if self.config.default_allow_dataset or table.fq_name.lower() in self.declared_tables:
                return PolicyDecision(allowed=True, rule_id="gateway.default_allow_dataset", reason="Allowed by dataset allowlist.")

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
            personal = rule.personal_data_ne_none and column.personal_data.lower() not in ("", "none")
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
        if (table.project.lower(), table.dataset.lower()) not in self.allowed_datasets:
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
            personal = rule.personal_data_ne_none and column.personal_data.lower() not in ("", "none")
            if personal or column.name.lower() in {c.lower() for c in rule.column_names}:
                return PolicyDecision(False, rule.rule_id, f"Column `{table.table}.{column.name}` is restricted by policy.")
        return None

    def gateway_denial(self, table: TableSpec, column: ColumnSpec) -> PolicyDecision | None:
        """The denial of a column no caller may read through this gateway, whatever its groups; None otherwise.

        - A column with `expected_policy_tag`: the warehouse denies it to the deployment reader, so it is never offered.
        - With `bigquery.strict_flat_schema`, a column whose declared type is not a flat scalar (STRUCT/RECORD, ARRAY,
          JSON, RANGE, or a missing or unrecognised type): nested payloads stay behind curated flat views.
        """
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
        return [t for t in self.config.tables if self.can_access_table(actor_groups, t).allowed]
