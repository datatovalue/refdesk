"""The versioned trace shared by scripted and live adapters."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class ToolCall:
    seq: int
    turn: int
    server: str
    tool: str
    arguments: dict[str, Any]
    result: Any
    is_error: bool
    started_ms: int
    duration_ms: int
    events: list[dict[str, Any]] = field(default_factory=list)
    call_id: str = ""


@dataclass
class Turn:
    index: int
    user: str
    assistant: str
    usage: dict[str, Any] | None = None


@dataclass
class Trace:
    scenario_id: str
    trial: int
    adapter: str
    model: str
    now_utc: str
    turns: list[Turn]
    calls: list[ToolCall]
    wall_ms: int
    exit: str
    raw_path: str | None = None
    harness_faults: list[dict[str, Any]] = field(default_factory=list)
    off_surface: bool = False
    off_surface_tools: list[str] = field(default_factory=list)
    grading_version: str = "1"
    seed: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Trace:
        return cls(**{
            **data,
            "turns": [Turn(**turn) for turn in data["turns"]],
            "calls": [ToolCall(**call) for call in data["calls"]],
        })
