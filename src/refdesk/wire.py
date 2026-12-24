"""What a tool result's text and size come to on the wire, without the MCP SDK.

`refdesk.mcp_common` re-exports every name here. They live apart because the config loader needs them (questions.yaml
text checks and its authored-size budget) and must load without importing the SDK.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from typing import Any

# Untrusted text that reaches an agent or a terminal: ANSI CSI and OSC escape sequences (each introducer and string
# terminator in its 7-bit or C1 form, mixed as terminals accept them: OSC is ESC ] or 0x9D and ends at BEL, ESC \ or
# 0x9C, the first of them), then the remaining C0 and C1 controls except tab and newline, then bidi controls (Trojan
# Source), then tag characters (invisible instructions; they also drop the subdivision of a tag-sequence flag emoji).
# ZWSP, ZWNJ and ZWJ stay: emoji and Indic text need ZWJ, and triage inserts ZWSP on purpose.
_ANSI_ESCAPE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_BIDI_CONTROL = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_TAG_CHARACTER = re.compile("[\U000e0000-\U000e007f]")
# Invisible characters, which sanitize_control_and_bidi mostly keeps: in a title they hide text, alone they make an
# empty one, and inside an address they hide it from a pattern. Every format character (Unicode category Cf) and
# every Default_Ignorable_Code_Point: soft hyphen, combining grapheme joiner, Arabic, Syriac, Kaithi and Egyptian
# format marks, the Hangul fillers (U+115F, U+1160, U+3164 and the halfwidth U+FFA0, which NFKC folds to U+1160),
# Khmer inherent vowels, Mongolian free variation selectors and vowel separator, zero-width space, joiners and marks,
# bidi controls, word joiner, invisible operators and the deprecated format controls (with the unassigned U+2065),
# variation selectors (U+FE00..U+FE0F and the supplementary U+E0100..U+E01EF), BOM, U+FFF0..U+FFFB (interlinear
# annotation marks), shorthand and musical format controls, and plane 14 (tags). A test checks every Cf character the
# running Python knows is in here.
INVISIBLE_CHARACTERS = re.compile(
    "[\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    "\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


def sanitize_control_and_bidi(text: str) -> str:
    """`text` without terminal escape sequences, control characters (tab and newline stay), bidi controls or tag
    characters. Idempotent: once the controls are gone, nothing left can form a sequence again. Never applied to
    `run_query` cells, which must come back exactly as stored."""
    text = _ANSI_ESCAPE.sub("", text)
    text = _CONTROL.sub("", text)
    text = _BIDI_CONTROL.sub("", text)
    return _TAG_CHARACTER.sub("", text)


def result_bytes(result: Mapping[str, Any]) -> int:
    """Bytes of `result` under the largest serializer any transport uses.

    Modern HTTP writes `json.dumps` with ASCII escapes (6 bytes per BMP character, 12 per astral one); legacy HTTP
    and stdio write pydantic's compact UTF-8, which is never longer.
    """
    return len(json.dumps(result, separators=(",", ":"), ensure_ascii=True))


def _finite(value: Any) -> Any:
    """`value` with every NaN and infinity replaced by None, as pydantic serializes them into structuredContent."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {key: _finite(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(item) for item in value]
    return value


def _compact_json(value: Any) -> str:
    """One-line JSON of `value` as a tool result's text block carries it: raw UTF-8, `str()` for types JSON lacks,
    and null for NaN and infinities, so the text parses to exactly the structuredContent the SDK sends."""
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str, allow_nan=False)
    except ValueError:
        return json.dumps(_finite(value), separators=(",", ":"), ensure_ascii=False, default=str)


def estimate_tool_result_bytes(structured: Mapping[str, Any], *, stamp_reserve: int) -> int:
    """`result_bytes` of `tool_result(structured)` on the wire, plus `stamp_reserve` for the 2026-07-28 envelope.

    With `stamp_reserve(server)` the estimate is the exact size on 2026-07-28 and an upper bound on 2025-06-18, so a
    result that fits here fits on every protocol version and transport.
    """
    text = _compact_json(structured)
    wire = {"content": [{"type": "text", "text": text}], "structuredContent": json.loads(text), "isError": False}
    return result_bytes(wire) + stamp_reserve
