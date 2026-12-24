"""Test isolation shared by every test module."""
from __future__ import annotations

import logging

import pytest

from refdesk.telemetry import JsonLineFormatter

_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")


@pytest.fixture(autouse=True)
def _restore_process_logging():
    """Undo what serving the app does to process-wide logging. `build_asgi_app` (through `configure_logging`) and
    `uvicorn.Config` bind the root and uvicorn loggers to the sys.stdout and sys.stderr of the moment, which under
    capsys are closed at teardown: any later test that logs would print a logging traceback into its own output."""
    root = logging.getLogger()
    root_level = root.level
    saved = [(logger, logger.handlers[:], logger.level, logger.propagate)
             for logger in map(logging.getLogger, _UVICORN_LOGGERS)]
    yield
    # Only the handler configure_logging() adds: pytest's own capture handlers on the root logger stay its business.
    for handler in [h for h in root.handlers if isinstance(h.formatter, JsonLineFormatter)]:
        root.removeHandler(handler)
    root.setLevel(root_level)
    for logger, handlers, level, propagate in saved:
        logger.handlers[:] = handlers
        logger.setLevel(level)
        logger.propagate = propagate
