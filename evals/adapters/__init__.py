"""CLI adapters for the live runner (the `base.Adapter` protocol), and the model matrix in `evals/models.yaml`."""
from __future__ import annotations

import datetime as dt
import math
from pathlib import Path
from typing import Any

import yaml

from evals.adapters.agy_cli import AgyCLIAdapter
from evals.adapters.base import CLIAdapter
from evals.adapters.claude_cli import ClaudeCLIAdapter
from evals.adapters.codex_cli import CodexCLIAdapter

ADAPTERS: dict[str, type[CLIAdapter]] = {
    "claude_cli": ClaudeCLIAdapter,
    "codex_cli": CodexCLIAdapter,
    "agy_cli": AgyCLIAdapter,
}
MODELS_FILE = Path(__file__).resolve().parents[1] / "models.yaml"
_PRICE_FIELDS = ("input_usd_per_mtok", "output_usd_per_mtok", "cache_read_usd_per_mtok")


def _pricing(value: Any, where: str) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{where}: pricing must be null or a mapping")
    unknown = set(value) - {*_PRICE_FIELDS, "source", "as_of"}
    if unknown:
        raise ValueError(f"{where}: unknown pricing fields {sorted(unknown)}")
    for name in _PRICE_FIELDS:
        price = value.get(name)
        if price is None and name == "cache_read_usd_per_mtok":
            continue
        if isinstance(price, bool) or not isinstance(price, (int, float)) or not math.isfinite(price) or not 0 <= price <= 1000:
            raise ValueError(f"{where}: {name} must be a number in [0, 1000]")
    if not str(value.get("source", "")).startswith("https://"):
        raise ValueError(f"{where}: a price needs its https source")
    try:
        dt.date.fromisoformat(str(value.get("as_of")))
    except ValueError:
        raise ValueError(f"{where}: a price needs as_of: YYYY-MM-DD") from None
    return dict(value)


def load_models(path: Path = MODELS_FILE) -> dict[str, list[dict[str, Any]]]:
    """{adapter: [{"id", "pricing"}]} from models.yaml, refusing unknown adapters and unsourced prices."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "eval-models.v1" or not isinstance(data.get("adapters"), dict):
        raise ValueError(f"{path}: expected schema eval-models.v1 with an adapters mapping")
    matrix: dict[str, list[dict[str, Any]]] = {}
    for adapter, spec in data["adapters"].items():
        if adapter not in ADAPTERS:
            raise ValueError(f"{path}: unknown adapter {adapter!r}; known: {sorted(ADAPTERS)}")
        models = spec.get("models") if isinstance(spec, dict) else None
        if not isinstance(models, list) or not models:
            raise ValueError(f"{path}: {adapter} lists no models")
        entries = []
        for model in models:
            if not isinstance(model, dict) or not isinstance(model.get("id"), str):
                raise ValueError(f"{path}: {adapter} has a model without an id")
            entries.append({"id": model["id"], "pricing": _pricing(model.get("pricing"), f"{path}: {adapter}/{model['id']}")})
        if len({e["id"] for e in entries}) != len(entries):
            raise ValueError(f"{path}: {adapter} lists a model twice")
        matrix[adapter] = entries
    return matrix
