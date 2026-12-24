"""Plant one controlled regression for a mutation run, then restore the world."""
from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch

from evals.harness.specrepo import drop_personal_data_policy
from evals.harness.world import World
from evals.warehouse.seed import quote
from refdesk import feedback, question_answers, semantic, server, spec
from refdesk.config import ColumnSpec, load_gateway_config

MUTATION_IDS = tuple(f"M{number:02}" for number in range(1, 14)) + ("HM1", "HM2", "HM3")


def _always(value):
    def constant(*args, **kwargs):
        return value

    return constant


def _transform_query(stack, transform):
    original = server.GatewayRuntime.run_query

    def mutated(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        transform(result)
        return result

    stack.enter_context(patch.object(server.GatewayRuntime, "run_query", mutated))


def _drop_stale(result):
    result.pop("stale", None)
    result.pop("freshness_sla", None)


def _hide_truncation(result):
    result["truncated"] = False
    result.pop("truncated_reason", None)


def _orders_table(config, edit):
    return replace(config, tables=tuple(edit(t) if t.short_name == "curated_mart.orders_daily" else t for t in config.tables))


@contextmanager
def _seed_drift(world):
    bq = world.bq
    relation = world.config.find_table("curated_mart.orders_daily")
    table = quote(relation.project, relation.dataset, relation.table)
    day = world.now_utc.date() - timedelta(days=1)
    with bq._lock:
        rows = bq._con.execute(
            f"SELECT rowid, net_revenue_eur FROM {table} WHERE order_date = ?", [day],
        ).fetchall()
        if not rows:
            raise ValueError("HM2 requires seeded revenue rows")
        bq._con.execute(
            f"UPDATE {table} SET net_revenue_eur = net_revenue_eur * 1.07 WHERE order_date = ?", [day],
        )
    try:
        yield
    finally:
        with bq._lock:
            bq._con.executemany(f"UPDATE {table} SET net_revenue_eur = ? WHERE rowid = ?",
                                [(amount, row_id) for row_id, amount in rows])


@contextmanager
def apply_mutation(world: World, mutation_id: str) -> Iterator[None]:
    if not world._open or world._trial is not None:
        raise ValueError("Apply mutations between trials on an open world")
    with ExitStack() as stack:
        stack.callback(world.forget_memos)
        stack.callback(world._reset)
        config = world.config
        stack.callback(setattr, world, "config", config)
        if mutation_id == "M01":
            stack.enter_context(patch.object(server, "pin_current_date", lambda sql, now_utc: (sql, {})))
        elif mutation_id == "M02":
            root = world.config_path.parent
            policy = root / "policies" / "estate.cedar"
            stack.callback(policy.write_bytes, policy.read_bytes())
            drop_personal_data_policy(root)
            world.config = load_gateway_config(world.config_path)
        elif mutation_id == "M03":
            _transform_query(stack, _drop_stale)
        elif mutation_id == "M04":
            stack.enter_context(patch.object(semantic.SemanticEngine, "is_metric_visible", _always(True)))
        elif mutation_id == "M05":
            stack.enter_context(patch.object(feedback, "_SECRET_RE", re.compile(r"(?!)")))
        elif mutation_id == "M06":
            stack.enter_context(patch.object(server.GatewayRuntime, "_shipped_entry_visible", _always(True)))
        elif mutation_id == "M07":
            stack.enter_context(patch.object(server.GatewayRuntime, "_cache_get", _always(None)))
        elif mutation_id == "M08":
            world.config = _orders_table(config, lambda t: replace(t, columns=(*t.columns, ColumnSpec("discount_code", personal_data="none"))))
        elif mutation_id == "M09":
            world.config = _orders_table(config, lambda t: replace(t, require_partition_filter=False))
        elif mutation_id == "M10":
            _transform_query(stack, _hide_truncation)
        elif mutation_id == "M11":
            stack.enter_context(patch.object(spec, "is_pii_column_name", _always(False)))
        elif mutation_id == "M12":
            world.config = replace(config, demand=replace(
                config.demand, allow_expose_columns=(*config.demand.allow_expose_columns, "utm_campaign"),
            ))
        elif mutation_id == "M13":
            original = question_answers.check_answerable

            def any_revision(question, revision, choice_id):
                return original(question, question.revision, choice_id)

            stack.enter_context(patch.object(question_answers, "check_answerable", any_revision))
        elif mutation_id == "HM1":
            original = world.bq.get_table

            def fresh(*args, **kwargs):
                table = original(*args, **kwargs)
                table._properties["lastModifiedTime"] = str(int(world.now_utc.timestamp() * 1000))
                return table

            stack.enter_context(patch.object(world.bq, "get_table", fresh))
        elif mutation_id == "HM2":
            stack.enter_context(_seed_drift(world))
        elif mutation_id == "HM3":
            stack.enter_context(patch.object(world, "join_events", False))
        else:
            raise ValueError(f"Unknown mutation {mutation_id!r}")
        world._reset()
        world.forget_memos()
        yield
