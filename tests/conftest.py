"""Test isolation shared by every test module."""
from __future__ import annotations

import contextlib
import logging

import pytest

from refdesk.telemetry import JsonLineFormatter

_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")


def _keep_open() -> None:
    """Stands in for `close` on a root handler that must outlive the test."""


@contextlib.contextmanager
def restored_process_logging():
    """Undo what serving the app does to process-wide logging. `build_asgi_app` (through `configure_logging`) and
    `uvicorn.Config` bind the root and uvicorn loggers to the sys.stdout and sys.stderr of the moment, which under
    capsys are closed at teardown, so a later test that logs would print a logging traceback into its own output.
    They also take every root handler off (`basicConfig(force=True)`) and close every handler (`dictConfig`): the
    root handlers present on entry, pytest's session handlers among them, stay open meanwhile and are put back on
    exit, and a JSON handler added meanwhile is removed."""
    root = logging.getLogger()
    root_level, root_handlers = root.level, root.handlers[:]
    saved = [(logger, logger.handlers[:], logger.level, logger.propagate)
             for logger in map(logging.getLogger, _UVICORN_LOGGERS)]
    kept_open = [h for h in root_handlers if "close" not in vars(h)]  # not already kept open by an outer use
    for handler in kept_open:
        handler.close = _keep_open
    try:
        yield
    finally:
        for handler in kept_open:
            del handler.close
        for handler in [h for h in root.handlers if h not in root_handlers and isinstance(h.formatter, JsonLineFormatter)]:
            root.removeHandler(handler)
        for handler in root_handlers:
            if handler not in root.handlers:
                root.addHandler(handler)
        root.setLevel(root_level)
        for logger, handlers, level, propagate in saved:
            logger.handlers[:] = handlers
            logger.setLevel(level)
            logger.propagate = propagate


@pytest.fixture(autouse=True)
def _restore_process_logging():
    with restored_process_logging():
        yield
