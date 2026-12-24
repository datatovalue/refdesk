"""tests/conftest.py `_restore_process_logging`: a test that runs configure_logging() leaves the root logger as it
found it. The two tests run in file order and share one module-scoped handler, present before either starts."""
from __future__ import annotations

import logging

import pytest

from refdesk import telemetry


@pytest.fixture(scope="module")
def module_state():
    root = logging.getLogger()
    state = {"handler": logging.NullHandler(), "added": []}
    root.addHandler(state["handler"])
    yield state
    root.removeHandler(state["handler"])


def test_configure_logging_replaces_the_root_handlers_inside_a_test(module_state):
    root = logging.getLogger()
    before = root.handlers[:]
    telemetry.configure_logging()
    module_state["added"] = [h for h in root.handlers if h not in before]
    assert module_state["handler"] not in root.handlers
    assert [type(h.formatter) for h in module_state["added"]] == [telemetry.JsonLineFormatter]


def test_the_next_test_gets_the_earlier_handlers_back_and_not_the_json_one(module_state):
    root = logging.getLogger()
    assert module_state["handler"] in root.handlers
    assert module_state["added"] and not any(h in root.handlers for h in module_state["added"])
