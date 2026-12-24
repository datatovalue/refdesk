"""Serve the real Refdesk gateway over HTTP on loopback, against the local planted warehouse.

`python -m evals serve [--groups GROUP ...] [--port 8765] [--now-utc ISO]` materialises the eval estate into a temporary
directory, seeds the warehouse at `now` (default: the wall clock at start) and runs `refdesk.server.build_asgi_app`
with the local client. The gateway's clock is frozen at the same `now`, so CURRENT_DATE pins, partition spans and
`stale` agree with the seeded data for the whole session. A real `google.cloud.bigquery.Client` cannot be
constructed while it runs.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import secrets
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

from google.cloud import bigquery

DEFAULT_GROUPS = ("group:default/marketing",)


def _parse_now(text: str) -> dt.datetime:
    value = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError("--now-utc needs a time zone, e.g. 2026-12-15T05:30:00Z")
    return value.astimezone(dt.timezone.utc)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m evals serve", description=__doc__.splitlines()[0])
    parser.add_argument("--groups", nargs="+", default=list(DEFAULT_GROUPS),
                        help="caller groups, e.g. group:default/finance (default: %(default)s)")
    parser.add_argument("--port", type=int, default=8765, help="loopback port (default: %(default)s)")
    parser.add_argument("--now-utc", type=_parse_now, default=None, help="warehouse clock (default: now)")
    return parser


def _no_real_bigquery(*_: object, **__: object) -> bigquery.Client:
    raise RuntimeError("python -m evals serve never talks to BigQuery; the local warehouse client is the only one.")


def _frozen_datetime(now: dt.datetime) -> type[dt.datetime]:
    """A `datetime` class whose `now()` is always `now`, for `refdesk.server`'s module global."""
    class Frozen(dt.datetime):
        @classmethod
        def now(cls, tz: dt.tzinfo | None = None) -> dt.datetime:  # type: ignore[override]
            return now.astimezone(tz) if tz else now.replace(tzinfo=None)

    return Frozen


def _in_sink_scope(app: Any, client: Any) -> Any:
    """The ASGI app, logging into `client`'s sink tables on every invocation (requests and lifespan).

    The scope is bound per invocation, not once around the gateway: whoever delivers a request (another open
    gateway's context included), its telemetry belongs to this gateway's warehouse alone.
    """
    async def scoped(scope: dict[str, Any], receive: Any, send: Any) -> None:
        with client.sink_scope():
            await app(scope, receive, send)

    return scoped


@contextlib.contextmanager
def eval_gateway(groups: list[str], now_utc: dt.datetime | None = None) -> Iterator[tuple[object, str, object]]:
    """(ASGI app, bearer key, LocalBigQueryClient) for the eval estate; real BigQuery clients are refused meanwhile."""
    import refdesk.server
    from evals.warehouse import sink
    from evals.warehouse.catalog import materialize_estate
    from evals.warehouse.client import LocalBigQueryClient
    from refdesk.config import load_gateway_config
    from refdesk.server import build_asgi_app

    now = now_utc or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    key = secrets.token_urlsafe(24)
    with (
        tempfile.TemporaryDirectory(prefix="refdesk-eval-") as tmp,
        mock.patch.object(bigquery, "Client", _no_real_bigquery),
        mock.patch.object(refdesk.server, "datetime", _frozen_datetime(now)),
        sink.answer_lines_to_sink(),
    ):
        config = load_gateway_config(materialize_estate(Path(tmp) / "estate", now))
        client = LocalBigQueryClient(now_utc=now)
        try:
            app, _runtime = build_asgi_app(config, bq_client=client, keys_json=json.dumps({"eval": {"key": key, "groups": groups}}))
            client.attach_logging()  # after build_asgi_app, which reconfigures logging
            yield _in_sink_scope(app, client), key, client
        finally:
            client.close()


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if not 0 < args.port < 65536:
        print("--port must be between 1 and 65535", file=sys.stderr)
        return 2
    import uvicorn

    with eval_gateway(args.groups, args.now_utc) as (app, key, client):
        print(f"Refdesk eval gateway: http://127.0.0.1:{args.port}/mcp (warehouse now {client.now_utc.isoformat()})",
              file=sys.stderr)
        print(f"Groups: {', '.join(args.groups)}. Header: Authorization: Bearer {key}", file=sys.stderr)
        uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
    return 0
