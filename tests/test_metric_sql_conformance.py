"""Stringline's metric SQL conformance cases against `query_guard.parse_metric_aggregate`, the one check every
executable metric passes before it is compiled.

The cases are Stringline's `conformance/metric-sql.json`, copied unchanged from the commit `src/refdesk/_metric_sql.py`
names. Update the file, its SHA-256 below and the vendored module together, from one pinned Stringline release.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from refdesk import query_guard

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "conformance" / "metric-sql.json"
FIXTURE_SHA256 = "2ee118d86db639a9497314bcf1e32686aa38468df760142994b2417b485cc959"
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def test_the_cases_are_the_pinned_stringline_file():
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == FIXTURE_SHA256
    assert len(CASES) == 183
    assert sum(case["accepted"] for case in CASES) == 75


@pytest.mark.parametrize("case", CASES, ids=[f"{n:03d}:{case['sql'][:40]!r}" for n, case in enumerate(CASES)])
def test_refdesk_reads_each_case_as_stringline_defines_it(case):
    if case["accepted"]:
        _, columns = query_guard.parse_metric_aggregate(case["sql"])
        assert sorted(columns) == case["columns"]
        return
    with pytest.raises(ValueError) as refused:
        query_guard.parse_metric_aggregate(case["sql"])
    # Refdesk runs Stringline's own validator first, so its message names what Stringline's does.
    assert case.get("refused", "") in str(refused.value)
