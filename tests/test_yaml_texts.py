"""`synonyms` and `tags` read alike in every loader (`yaml_texts`): gateway.yaml metrics and concepts, Stringline Ossie
`ai_context.synonyms` and OKF frontmatter `tags`. One text is one entry, text is stripped and blanks dropped, null is
none, and a YAML Boolean, number, date, mapping, null item or nested list fails the load naming the field, rather
than becoming the text `True` or one entry per letter."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

from refdesk.config import load_gateway_config

ROOT = Path(__file__).resolve().parent.parent
STANDALONE = ROOT / "examples" / "standalone" / "gateway.yaml"
ACME_DIR = ROOT / "examples" / "acme-commerce"

# Each value as written in YAML, and what it reads as: a tuple, or None for a refused load.
TEXTS = [
    ("turnover", ("turnover",)),
    ('"turnover"', ("turnover",)),
    ("'  turnover  '", ("turnover",)),
    ('"   "', ()),
    ("null", ()),
    ("[]", ()),
    ('[turnover, "  ", " net sales "]', ("turnover", "net sales")),
    ('["2025", "true"]', ("2025", "true")),
    ("true", None),
    ("123", None),
    ("1.5", None),
    ("2026-12-17", None),
    ("{a: b}", None),
    ("[turnover, [nested]]", None),
    ("[turnover, true]", None),
    ("[turnover, 123]", None),
    ("[turnover, null]", None),
    ("[turnover, {a: b}]", None),
]


def _check(path: Path, read, expected, field: str) -> None:
    if expected is None:
        with pytest.raises(ValueError, match=re.escape(field)):
            load_gateway_config(path)
    else:
        assert read(load_gateway_config(path)) == expected


@pytest.mark.parametrize("raw,expected", TEXTS)
def test_gateway_yaml_synonyms(tmp_path, raw, expected):
    text = STANDALONE.read_text(encoding="utf-8")
    old = 'synonyms: ["cvr", "conversion rate", "order cvr"]'
    assert text.count(old) == 1
    path = tmp_path / "gateway.yaml"
    path.write_text(text.replace(old, f"synonyms: {raw}"), encoding="utf-8")
    _check(path, lambda cfg: cfg.metrics[0].synonyms, expected, "`metrics[1].synonyms`")


@pytest.mark.parametrize("raw,expected", TEXTS)
def test_gateway_yaml_concept_tags(tmp_path, raw, expected):
    text = STANDALONE.read_text(encoding="utf-8")
    assert "\nconcepts:" not in text
    path = tmp_path / "gateway.yaml"
    path.write_text(
        text + f'\nconcepts:\n  - id: "concept:acme/returns"\n    title: "Returned goods"\n    tags: {raw}\n', encoding="utf-8",
    )
    _check(path, lambda cfg: cfg.concepts[0].tags, expected, "`concepts[1].tags`")


def _acme_copy(tmp_path: Path) -> Path:
    shutil.copytree(ACME_DIR, tmp_path / "estate")
    return tmp_path / "estate"


@pytest.mark.parametrize("raw,expected", TEXTS)
def test_stringline_ossie_synonyms(tmp_path, raw, expected):
    estate = _acme_copy(tmp_path)
    ossie = estate / "semantic" / "commerce.ossie.yaml"
    text = ossie.read_text(encoding="utf-8")
    old = "synonyms: [revenue, net sales]"
    assert text.count(old) == 1
    ossie.write_text(text.replace(old, f"synonyms: {raw}"), encoding="utf-8")

    def read(cfg):
        return next(m for m in cfg.metrics if m.name == "net_revenue").synonyms

    _check(estate / "gateway.yaml", read, expected, "metric `net_revenue` `ai_context.synonyms`")


@pytest.mark.parametrize("raw,expected", TEXTS)
def test_stringline_okf_tags(tmp_path, raw, expected):
    estate = _acme_copy(tmp_path)
    page = estate / "context" / "commerce" / "net_revenue.md"
    text = page.read_text(encoding="utf-8")
    old = "tags: [commerce, revenue]"
    assert text.count(old) == 1
    page.write_text(text.replace(old, f"tags: {raw}"), encoding="utf-8")

    def read(cfg):
        return next(c for c in cfg.concepts if c.concept_id == "concept:commerce/net_revenue").tags

    _check(estate / "gateway.yaml", read, expected, "context/commerce/net_revenue.md: `tags`")


def test_a_single_ossie_synonym_finds_its_metric(tmp_path):
    """0.5.0 split `synonyms: turnover` into eight one-letter synonyms: `turnover` found nothing and `t` found the metric."""
    from refdesk.policy import PolicyEngine
    from refdesk.semantic import SemanticEngine

    estate = _acme_copy(tmp_path)
    ossie = estate / "semantic" / "commerce.ossie.yaml"
    ossie.write_text(
        ossie.read_text(encoding="utf-8").replace("synonyms: [revenue, net sales]", "synonyms: turnover"), encoding="utf-8",
    )
    cfg = load_gateway_config(estate / "gateway.yaml")
    sem = SemanticEngine(cfg, PolicyEngine(cfg))
    assert sem.get_metric_detail("turnover")["name"] == "net_revenue"
    assert sem.get_metric_detail("t") is None
