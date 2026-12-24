"""tests/conftest.py `restored_process_logging`, the body of the autouse fixture: a test that reconfigures logging
leaves the root logger as it found it, with its handlers still open. Each test drives the context manager itself
around a root handler it adds, so every test runs on its own."""
from __future__ import annotations

import logging
import logging.config

import pytest
from conftest import restored_process_logging
from uvicorn.config import LOGGING_CONFIG

from refdesk import telemetry


@pytest.fixture
def root_file_handler(tmp_path):
    """A root `FileHandler` in `w` mode, present before the reconfiguring code runs, as pytest's `--log-file` is."""
    root = logging.getLogger()
    handler = logging.FileHandler(tmp_path / "root.log", mode="w")
    root.addHandler(handler)
    yield handler
    root.removeHandler(handler)
    handler.close()


def test_configure_logging_in_a_test_gives_back_the_root_handlers_and_drops_its_own(root_file_handler):
    root = logging.getLogger()
    before, level = root.handlers[:], root.level
    with restored_process_logging():
        telemetry.configure_logging()
        added = [h for h in root.handlers if h not in before]
        assert root_file_handler not in root.handlers
        assert [type(h.formatter) for h in added] == [telemetry.JsonLineFormatter]
    assert set(root.handlers) == set(before)  # back on the root, perhaps in another order
    assert not any(h in root.handlers for h in added) and root.level == level


@pytest.mark.parametrize("reconfigure", [
    telemetry.configure_logging,                          # basicConfig(force=True) closes the handlers it removes
    lambda: logging.config.dictConfig(LOGGING_CONFIG),    # uvicorn.Config: dictConfig closes every handler
], ids=["configure_logging", "uvicorn_dictConfig"])
def test_a_root_file_handler_still_writes_after_a_test_reconfigures_logging(root_file_handler, reconfigure):
    with restored_process_logging():
        reconfigure()
    logging.getLogger("conftest_logging_check").warning("written after teardown")
    root_file_handler.flush()
    assert "written after teardown" in open(root_file_handler.baseFilename, encoding="utf-8").read()
