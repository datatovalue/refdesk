"""Freeze Refdesk's module-local clocks within each evaluation context."""
from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import patch

# None identifies modules importing the class directly. The others alias the datetime module.
CLOCK_MODULES = {
    "refdesk.server": None,
    "refdesk.evidence": None,
    "refdesk.feedback": "datetime",
    "refdesk.query_guard": "datetime",
    "refdesk.shipped": "dt",
    "refdesk.question_answers": "dt",
    "refdesk.question_draft": "dt",
    "refdesk.verify_isolation": None,
}
_now: ContextVar[dt.datetime | None] = ContextVar("eval_clock", default=None)
_lock = threading.RLock()
_patches = ExitStack()
_users = 0


class _AnyDateTime(type):
    """Keeps `isinstance(value, datetime)` true for the real datetimes BigQuery rows carry once the name is patched."""

    def __instancecheck__(cls, instance: object) -> bool:
        return isinstance(instance, dt.datetime)


class FrozenDateTime(dt.datetime, metaclass=_AnyDateTime):
    @classmethod
    def now(cls, tz: dt.tzinfo | None = None) -> dt.datetime:
        now = _now.get()
        if now is None:
            return super().now(tz)
        return now.astimezone(tz) if tz is not None else now.replace(tzinfo=None)


@contextmanager
def freeze(now_utc: dt.datetime) -> Iterator[None]:
    global _users
    if now_utc.tzinfo is None or now_utc.utcoffset() is None:
        raise ValueError("eval clock must be timezone-aware")
    with _lock:
        if not _users:
            with ExitStack() as stack:
                for name, alias in CLOCK_MODULES.items():
                    module = import_module(name)
                    replacement = FrozenDateTime if alias is None else SimpleNamespace(
                        **{**vars(dt), "datetime": FrozenDateTime},
                    )
                    stack.enter_context(patch.object(module, alias or "datetime", replacement))
                _patches.enter_context(stack.pop_all())
        _users += 1
    token = _now.set(now_utc.astimezone(dt.timezone.utc))
    try:
        yield
    finally:
        _now.reset(token)
        with _lock:
            _users -= 1
            if not _users:
                _patches.close()
