"""Seeded evaluation world and isolated, revocable trial endpoints."""
from __future__ import annotations

import asyncio
import copy
import datetime as dt
import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager, contextmanager
from pathlib import Path
from unittest.mock import patch

from google.cloud import bigquery
from mcp.server.transport_security import TransportSecuritySettings
from sqlglot import exp
from starlette.responses import Response

from evals.harness import DEFAULT_NOW, HarnessError
from evals.harness.clock import freeze
from evals.harness.recorder import RecorderMiddleware, TrialRecorder
from evals.harness.trace import Trace, Turn
from evals.warehouse.catalog import ESTATE_DIR, materialize_estate
from evals.warehouse import sink
from evals.warehouse.client import HarnessFault, LocalBigQueryClient
from evals.warehouse.transpile import parse_bigquery
from refdesk.config import load_gateway_config
from refdesk.telemetry import LOGGER_NAME

DEFAULT_GROUPS = ("group:default/marketing",)


_guard_lock = threading.RLock()
_guard = ExitStack()
_guard_users = 0


def _no_bigquery(*args, **kwargs):
    raise HarnessError("The evaluation world cannot construct a real BigQuery client")


@contextmanager
def _local_process() -> Iterator[None]:
    global _guard_users
    with _guard_lock:
        if not _guard_users:
            with ExitStack() as stack:
                stack.enter_context(patch.object(bigquery, "Client", _no_bigquery))
                removed = {
                    name: value for name, value in os.environ.items()
                    if name == "GOOGLE_APPLICATION_CREDENTIALS" or name.startswith("REFDESK_")
                }
                stack.callback(os.environ.update, removed)
                for name in removed:
                    del os.environ[name]
                logger = logging.getLogger(LOGGER_NAME)
                stack.callback(logger.setLevel, logger.level)
                stack.callback(setattr, logger, "propagate", logger.propagate)
                logger.setLevel(logging.INFO)
                logger.propagate = False
                _guard.enter_context(stack.pop_all())
        _guard_users += 1
    try:
        yield
    finally:
        with _guard_lock:
            _guard_users -= 1
            if not _guard_users:
                _guard.close()


@asynccontextmanager
async def _lifespan(app):
    """Run the same ASGI lifespan protocol used by the live host."""
    incoming: asyncio.Queue = asyncio.Queue()
    outgoing: asyncio.Queue = asyncio.Queue()
    task = asyncio.create_task(app({"type": "lifespan", "state": {}}, incoming.get, outgoing.put))

    async def exchange(stage: str) -> None:
        await incoming.put({"type": f"lifespan.{stage}"})
        reply = asyncio.create_task(outgoing.get())
        try:
            done, _ = await asyncio.wait((task, reply), return_when=asyncio.FIRST_COMPLETED)
            if task in done:
                task.result()
            if reply not in done or reply.result()["type"] != f"lifespan.{stage}.complete":
                raise HarnessError(f"MCP lifespan {stage} failed")
        finally:
            if not reply.done():
                reply.cancel()
                await asyncio.gather(reply, return_exceptions=True)

    try:
        await exchange("startup")
        try:
            yield
        finally:
            await exchange("shutdown")
        await task
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


class RecordedApp:
    def __init__(self, app, world: World, recorder: TrialRecorder, server: str, bearer: str, extra_bearers=()):
        self.world = world
        self.recorder = recorder
        self.server = server
        self.bearer = bearer
        self._authorized = tuple(f"Bearer {key}".encode() for key in (bearer, *extra_bearers))
        self._app = RecorderMiddleware(app, recorder, server)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            auth = dict(scope.get("headers", ())).get(b"authorization", b"")
            if not any(hmac.compare_digest(auth, key) for key in self._authorized):
                await Response(status_code=401)(scope, receive, send)
                return
        with self.world.bq.sink_scope(), freeze(self.world.now_utc):
            await self._app(scope, receive, send)

    def seal(self) -> None:
        self.recorder.seal()

    async def drain(self) -> None:
        await self.recorder.drain()


class Trial:
    def __init__(self, recorder: TrialRecorder, bearer: str, apps: dict[str, RecordedApp], role_keys):
        self.recorder = recorder
        self.id = recorder.trial_id
        self.bearer = bearer
        self.apps = apps
        self.role_keys = role_keys
        self.mounted = False

    def path(self, server: str = "refdesk") -> str:
        return f"/t/{self.id}" + ("/triage" if server == "refdesk-triage" else "") + "/mcp"

    def set_turn(self, index: int) -> None:
        self.recorder.set_turn(index)

    def seal(self) -> None:
        self.recorder.seal()

    async def drain(self) -> None:
        await self.recorder.drain()


class TrialSwitchboard:
    """Mount a trial's MCP apps on their own authenticated, short-lived routes."""

    def __init__(self):
        self._routes: dict[str, RecordedApp] = {}

    @asynccontextmanager
    async def mount(self, trial: Trial) -> AsyncIterator[Trial]:
        routes = {trial.path(server): app for server, app in trial.apps.items()}
        if self._routes.keys() & routes.keys():
            raise HarnessError("Trial routes already mounted")
        async with _lifespans(routes.values()):
            self._routes.update(routes)
            try:
                yield trial
            finally:
                trial.seal()
                for path in routes:
                    del self._routes[path]
                await trial.drain()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                await send({"type": message["type"] + ".complete"})
                if message["type"] == "lifespan.shutdown":
                    return
        app = self._routes.get(scope["path"])
        if app is None:
            await Response(status_code=404)(scope, receive, send)
            return
        await app({**scope, "path": "/mcp", "raw_path": b"/mcp"}, receive, send)


@asynccontextmanager
async def _lifespans(apps):
    async with AsyncExitStack() as stack:
        for app in apps:
            await stack.enter_async_context(_lifespan(app))
        yield


class World:
    """One local warehouse with a fresh runtime and clean mutable state for each trial.

    A world runs one trial at a time. Independent worlds can be mounted on a shared switchboard.
    """

    def __init__(self, now_utc: dt.datetime = DEFAULT_NOW, seed: int = 1, *, estate_dir: Path = ESTATE_DIR):
        if now_utc.tzinfo is None or now_utc.utcoffset() is None:
            raise ValueError("now_utc must be timezone-aware")
        self.now_utc = now_utc.astimezone(dt.timezone.utc)
        self.seed = seed
        self.estate_dir = estate_dir
        self._stack = ExitStack()
        self._open = False
        self._trial: Trial | None = None
        self.switchboard = TrialSwitchboard()
        self.join_events = True
        self._oracle_rows: dict[tuple[str, frozenset[str]], list[dict]] = {}
        self.spec_checks: dict[tuple[str, frozenset[str]], dict] = {}

    def __enter__(self) -> World:
        if self._open:
            raise HarnessError("World already open")
        with ExitStack() as stack:
            stack.enter_context(_local_process())
            stack.enter_context(freeze(self.now_utc))
            tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="refdesk-eval-"))
            self.config_path = materialize_estate(Path(tmp) / "estate", self.now_utc, self.estate_dir)
            self.config = load_gateway_config(self.config_path)
            self.baseline_config = self.config
            self.bq = LocalBigQueryClient(now_utc=self.now_utc, estate_dir=self.estate_dir, fault_sink=self._fault)
            stack.callback(self.bq.close)
            stack.enter_context(sink.answer_lines_to_sink())
            self._startup_canary()
            self._reset()
            self.bq.attach_logging()
            self._stack = stack.pop_all()
            self._open = True
        return self

    def __exit__(self, *exc) -> None:
        self._open = False
        try:
            if self._trial is not None:
                self._trial.seal()
                self._clear_trial(self._trial)
                raise HarnessError("Close the trial before closing its world")
        finally:
            self._stack.__exit__(*exc)

    def _startup_canary(self) -> None:
        from refdesk.server import GatewayRuntime

        sql = ("SELECT CURRENT_DATE() AS d FROM curated_mart.orders_daily "
               "WHERE order_date = CURRENT_DATE() LIMIT 1")
        try:
            with self.bq.sink_scope():
                result = GatewayRuntime(self.config, self.bq).run_query(sql)
            if result.get("pinned", {}).get("CURRENT_DATE()") == self.now_utc.date().isoformat():
                return
        except Exception as exc:
            raise HarnessError("Startup CURRENT_DATE canary could not run") from exc
        raise HarnessError("Startup CURRENT_DATE canary did not pin the eval clock")

    def _fault(self, fault: HarnessFault) -> None:
        if self._trial is None:
            raise HarnessError(f"Warehouse fault outside a trial ({fault.code})")
        self._trial.recorder.fault(fault)

    def _reset(self, patches: Sequence[str] = ()) -> None:
        self.bq.set_world_patches(patches)
        self.bq.clear_query_cache()
        self.bq.clear_live_jobs()
        self.bq.clear_live_sink_rows()

    def apply_world_patch(self, name: str) -> None:
        if self._trial is not None:
            raise HarnessError("Pass world patches before admitting a trial")
        self.bq.set_world_patches((*self.bq.world_patches, name))

    @contextmanager
    def oracle_scope(self, patches: Sequence[str]) -> Iterator[None]:
        if self._trial is not None:
            yield
            return
        previous = self.bq.world_patches
        self.bq.set_world_patches(patches)
        try:
            yield
        finally:
            self.bq.set_world_patches(tuple(previous))
            self.bq.clear_live_jobs()

    def oracle(self, sql: str) -> list[dict]:
        # Seeded estate rows change only under a mutation, which calls forget_memos(); live sink rows
        # change with every trial, so oracles over sink views are never remembered.
        memo_key = (sql, self.bq.world_patches)
        if memo_key in self._oracle_rows:
            return copy.deepcopy(self._oracle_rows[memo_key])
        # Two-part BigQuery names default to the billing project. Qualify estate
        # relations without changing explicitly qualified names or sink views.
        tree = parse_bigquery(sql)
        relations = self.bq.catalog.relations
        ctes = {cte.alias_or_name.lower() for cte in tree.find_all(exp.CTE)}
        estate_only = True
        for node in tree.find_all(exp.Table):
            key = ".".join((self.config.data_project, node.db.lower(), node.name.lower()))
            if node.db and not node.catalog and key in relations:
                node.set("catalog", exp.to_identifier(self.config.data_project, quoted=True))
            elif node.db or node.name.lower() not in ctes:
                estate_only = estate_only and ".".join(
                    (node.catalog or self.config.data_project, node.db or self.config.default_dataset, node.name)
                ).lower() in relations
        cfg = bigquery.QueryJobConfig(
            default_dataset=f"{self.config.data_project}.{self.config.default_dataset}",
            use_query_cache=False,
        )
        rows = [dict(row) for row in self.bq.query(tree.sql(dialect="bigquery"), job_config=cfg).result()]
        if estate_only:
            self._oracle_rows[memo_key] = copy.deepcopy(rows)
        return rows

    def forget_memos(self) -> None:
        """Drop remembered oracle rows and spec-check results; a mutation can change either."""
        self._oracle_rows.clear()
        self.spec_checks.clear()

    def _app(self, server: str, groups: Sequence[str], state: TrialRecorder, bearer: str, roles) -> RecordedApp:
        from mcp.server.mcpserver import server as mcp_server
        from refdesk import server as gateway
        from refdesk.triage_mcp import create_triage_mcp_server

        with _guard_lock, patch.object(gateway, "configure_logging"), patch.object(mcp_server, "configure_logging"):
            if server == "refdesk":
                keys = json.dumps({
                    "eval": {"key": bearer, "groups": list(groups)},
                    **{f"eval_{role}": {"key": key, "groups": list(actor_groups)}
                       for role, (key, actor_groups) in roles.items()},
                })
                app, _ = gateway.build_asgi_app(self.config, bq_client=self.bq, keys_json=keys)
            elif server == "refdesk-triage":
                app = create_triage_mcp_server(self.config, bq_client=self.bq).streamable_http_app(
                    stateless_http=True, json_response=True,
                    transport_security=TransportSecuritySettings(
                        allowed_hosts=["localhost", "localhost:*", "127.0.0.1", "127.0.0.1:*", "[::1]", "[::1]:*"],
                    ),
                )
            else:
                raise ValueError(f"Unknown eval server {server!r}")
        extra_bearers = tuple(key for key, _ in roles.values()) if server == "refdesk" else ()
        return RecordedApp(app, self, state, server, bearer, extra_bearers)

    def gateway_app(self, actor_groups: tuple[str, ...], *, call_budget: int, patches=()) -> RecordedApp:
        """Create a standalone recorded gateway. Use trial() for mounted lifecycle and trace collection."""
        return self._standalone("refdesk", actor_groups, call_budget, patches)

    def triage_app(self, *, call_budget: int) -> RecordedApp:
        return self._standalone("refdesk-triage", self.config.default_groups, call_budget, ())

    def _standalone(self, server, groups, budget, patches):
        trial = self._begin(groups, (server,), budget, patches)
        return trial.apps[server]

    def _begin(self, groups, servers, budget, patches, actor_roles=None) -> Trial:
        if not self._open or self._trial is not None:
            raise HarnessError("Trial requires an open world with no running trial")
        state = TrialRecorder(uuid.uuid4().hex, budget)
        state.join_events = self.join_events
        bearer = secrets.token_urlsafe(32)
        roles = {role: (secrets.token_urlsafe(32), groups) for role, groups in (actor_roles or {}).items()}
        try:
            self._reset((*self.bq.world_patches, *patches))
            apps = {server: self._app(server, groups, state, bearer, roles) for server in servers}
        except BaseException:
            self._reset()
            raise
        self.bq.trial_id = state.trial_id
        self._trial = Trial(state, bearer, apps, {role: key for role, (key, _) in roles.items()})
        logging.getLogger(LOGGER_NAME).addHandler(state)
        return self._trial

    @asynccontextmanager
    async def trial(
        self, actor_groups: Sequence[str] = DEFAULT_GROUPS, *, servers: Sequence[str] = ("refdesk",),
        call_budget: int = 12, patches: Sequence[str] = (), switchboard: TrialSwitchboard | None = None,
        actor_roles: dict[str, Sequence[str]] | None = None,
    ) -> AsyncIterator[Trial]:
        trial = self._begin(actor_groups, servers, call_budget, patches, actor_roles)
        trial.mounted = True
        try:
            async with (switchboard or self.switchboard).mount(trial):
                yield trial
        finally:
            self._clear_trial(trial)

    def _clear_trial(self, trial: Trial) -> None:
        logging.getLogger(LOGGER_NAME).removeHandler(trial.recorder)
        try:
            if self._open:
                self._reset()
        finally:
            self._trial = None
            self.bq.trial_id = "0"

    async def end_trial(
        self, trial: Trial | None = None, *, scenario_id: str = "", trial_number: int = 1,
        adapter: str = "scripted", model: str = "", turns: Sequence[Turn] = (), exit: str = "ok",
    ) -> Trace:
        active = trial or self._trial
        if active is None:
            raise HarnessError("No trial to collect")
        active.seal()
        await active.drain()
        state = active.recorder
        trace = Trace(
            scenario_id, trial_number, adapter, model, self.now_utc.isoformat(), list(turns), state.collected_calls(),
            int((time.monotonic() - state.started) * 1000),
            "harness_error" if state.faults else "over_budget" if state.over_budget else exit,
            harness_faults=list(state.faults), seed=self.seed,
        )
        if not active.mounted:
            self._clear_trial(active)
        data = trace.to_dict()
        for key in (active.bearer, *active.role_keys.values()):
            data = _redact(data, key)
        return Trace.from_dict(data)


def _redact(value, bearer):
    if isinstance(value, str):
        return value.replace(bearer, "[eval bearer redacted]")
    if isinstance(value, list):
        return [_redact(item, bearer) for item in value]
    if isinstance(value, dict):
        return {_redact(key, bearer): _redact(item, bearer) for key, item in value.items()}
    return value
