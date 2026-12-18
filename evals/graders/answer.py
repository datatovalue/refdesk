"""Deterministic extraction of amounts, labelled breakdowns and answer JSON."""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass

_QUOTES = str.maketrans("‘’“”", "''\"\"")
_EMPHASIS = re.compile(r"(?<!\w)(\*{1,2}|_{1,2})(?=\S)([^\n]+?)(?<=\S)\1(?!\w)")


def plain_text(text: str) -> str:
    """Unwrap inline Markdown while retaining identifier underscores and literal punctuation."""
    text = re.sub(r"(`+)([^`\n]+)\1", r"\2", text.translate(_QUOTES))
    return _EMPHASIS.sub(r"\2", text)


_NUMBER = re.compile(
    r"(?<![\w.])(?P<sign>[+−-])?\s*(?P<currency>[€$£]|EUR\b|USD\b|GBP\b)?\s*"
    r"(?P<digits>\d+(?:(?:[.,'’]|[ \u00a0\u202f](?=\d{3}(?!\d)))\d+)*)"
    r"(?:\s*(?P<scale>[kmb]|thousand|million|billion)\b)?"
    r"(?:\s*(?P<unit>%|percent\b|EUR\b|USD\b|GBP\b|euros?\b))?(?![\w])",
    re.IGNORECASE,
)
_DATE = re.compile(r"\b\d{4}-\d{2}(?:-\d{2})?\b")
_MONTH = (r"Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|Jun(?:e)?|Jul(?:y)?"
          r"|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?")
_DAY = r"(?:0?[1-9]|[12]\d|3[01])"
_NAMED_DATE = re.compile(
    rf"\b(?:(?:{_MONTH}|(?-i:May))[ \t]+{_DAY}(?![.,]?\d|[ \t]*(?:%|percent\b))"
    rf"|(?<![\d.,]){_DAY}[ \t]+(?:{_MONTH}|(?-i:May)))(?:,?[ \t]+\d{{4}})?\b",
    re.I,
)
# A time of day (03:11, 05:00:00, the 05:00 of 2026-12-12T05:00Z) is never an amount.
_CLOCK = re.compile(r"(?<![\d.,:])\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?![\d:])")
# Limit the tail to noun-phrase connectors so negated verbs cannot swallow a later assertion.
_REJECTED = re.compile(
    r"\b(?:not|instead[ \t]+of|rather[ \t]+than|incorrect(?:ly)?|wrong|rejected|distractor)"
    r"(?:[ \t]+(?:the|a|an|this|that|of|previous|actual|value|figure|amount|number|estimate|answer|total|alternative)){0,3}"
    r"[ \t]*$",
    re.IGNORECASE,
)
_NEGATED_SUFFIX = re.compile(
    r"^\s*(?:\*{1,2})?\s*(?:\(\s*|\([^)]{0,35}\)\s*)?"
    r"(?:(?:is|was|would be)\s+)?(?:(?:the|an?)\s+)?(?:incorrect|wrong|rejected)\b", re.IGNORECASE,
)


@dataclass(frozen=True)
class Number:
    value: float
    unit: str


def _decimal(digits: str) -> float:
    digits = re.sub(r"[ '’\u00a0\u202f]", "", digits)
    if "," in digits and "." in digits:
        sep = "," if digits.rfind(",") > digits.rfind(".") else "."
        digits = digits.replace("." if sep == "," else ",", "").replace(sep, ".")
    elif "," in digits or "." in digits:
        sep = "," if "," in digits else "."
        chunks = digits.split(sep)
        grouping = all(len(chunk) == 3 for chunk in chunks[1:]) and 0 < len(chunks[0]) <= 3
        # A lone dot is the standard decimal point, including in compact units like 1.234M.
        if grouping and (sep == "," and chunks[0] != "0" or len(chunks) > 2):
            digits = "".join(chunks)
        else:
            digits = "".join(chunks[:-1]) + "." + chunks[-1]
    return float(digits)


def extract_numbers(text: str, *, asserted: bool = True) -> list[Number]:
    text = _CLOCK.sub(" ", _NAMED_DATE.sub(" ", _DATE.sub(" ", text)))
    numbers = []
    for match in _NUMBER.finditer(text):
        if asserted and (_REJECTED.search(text[:match.start()]) or _NEGATED_SUFFIX.search(text[match.end():])):
            continue
        value = _decimal(match["digits"])
        if match["sign"] in ("-", "−"):
            value = -value
        scale = (match["scale"] or "").lower()
        value *= {"k": 1e3, "thousand": 1e3, "m": 1e6, "million": 1e6, "b": 1e9, "billion": 1e9}.get(scale, 1)
        unit = (match["unit"] or match["currency"] or "").lower()
        unit = {"%": "percent", "€": "eur", "euro": "eur", "euros": "eur", "$": "usd", "£": "gbp"}.get(unit, unit)
        numbers.append(Number(value / 100 if unit == "percent" else value, unit))
    return numbers


def matches_number(text, expected, *, rel_tol=0.01, abs_tol=0.0, unit=None, asserted=True) -> bool:
    unit = {"%": "percent", "€": "eur", "$": "usd", "£": "gbp"}.get(unit, unit)
    return any(
        math.isclose(number.value, float(expected), rel_tol=rel_tol, abs_tol=abs_tol)
        for number in extract_numbers(text, asserted=asserted)
        if not unit or number.unit == unit.lower()
    )


# A Markdown table's delimiter row, with or without outer pipes (`|---|:-:|`, `--- | ---`); a bare `---` is a rule.
_TABLE_RULE = re.compile(r"\s*(?:\|\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?|:?-+:?\s*(?:\|\s*:?-+:?\s*)+\|?)\s*")


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _table_header(lines: list[str], index: int) -> int | None:
    """The index of the header line of the Markdown table whose body holds `lines[index]`, else None.

    Outer pipes are optional, as in GitHub Markdown: a body row is any line with a pipe below the table's
    delimiter row, with only such rows between them."""
    if "|" not in lines[index] or _TABLE_RULE.fullmatch(lines[index]):
        return None
    for above in range(index - 1, 0, -1):
        if "|" not in lines[above]:
            return None
        if _TABLE_RULE.fullmatch(lines[above]):
            return above - 1 if "|" in lines[above - 1] else None
    return None


def without_labelled_percentages(text: str, measure: str) -> str:
    """Ignore percentages explicitly assigned to another measure in prose or a table."""
    label = re.escape(measure)
    percent = r"[+−-]?\d+(?:[.,]\d+)?[ \t]*(?:%|percent\b)"
    prose = re.compile(
        rf"(\b{label}\b[ \t]*(?:(?:is|was|of)[ \t]+|[:=][ \t]*)?){percent}"
        rf"|{percent}(?=[ \t]+(?:for|in)[ \t]+{label}\b)",
        re.I,
    )
    recap = re.compile(rf"^\s*(?:-\s+)?(?:Identical margins:\s+)?(?:each|every) channel (?:shows|has)"
                       rf"(?: exactly)? ({percent})(?=\s*[.!?]|\s*$)", re.I)
    heading = re.compile(rf"{label}(?:\s*\(%\))?", re.I)
    net = r"\bnet[ _-]+margin\b"
    net_margin = re.compile(net, re.I)
    denied_net_margin = re.compile(
        rf"\b(?:no(?:\s+(?:canonical|agreed|governed|official|defined|approved|standard))*"
        rf"|not(?:\s+(?:the|a))?|isn't)\s+{net}"
        rf"|{net}(?:\s+metric)?\s+(?:(?:is|was)\s+(?:not(?!\s+(?:only|just|merely)\b)|unavailable|undefined)"
        r"|isn't|wasn't|has\s+no|does\s+not|doesn't|can't|cannot)\b",
        re.I,
    )
    net_caption = re.compile(r"^\s*(?:[#>\-]+\s*)?(?:net[ _-]+margin\b|here(?:'s| is)\b|the (?:table|breakdown)\b)", re.I)
    net_question = re.compile(rf"(?:[#>\-]+\s*)?{net}(?:\s+by\s+[\w-]+(?:\s+and\s+[\w-]+)?)?\s*\?", re.I)

    def drop_amount(match):
        if _REJECTED.search(match.string[:match.start()]):
            return match[0]
        return match[1] or ""

    lines = plain_text(text).splitlines()
    cleaned = []
    table_values: list[list[str]] = []
    framed_as_net = False
    for i, line in enumerate(lines):
        header = _table_header(lines, i)
        if header is not None:
            headings, cells = _cells(lines[header]), _cells(line)
            if len(cells) == len(headings) and not framed_as_net:
                ignored = [j for j, name in enumerate(headings) if heading.fullmatch(name)]
                other_percent = any(j not in ignored and re.search(percent, cell, re.I) for j, cell in enumerate(cells))
                values = [cells[j] for j in ignored if re.fullmatch(percent, cells[j], re.I)]
                table_values.append([] if other_percent else values)
                for j in ignored:
                    cells[j] = re.sub(percent, "", cells[j], flags=re.I)
                cleaned.append(" | ".join(cells))
                continue
            table_values.clear()
            cleaned.append(line)
            continue
        if line.strip():
            # A recap can refer to the immediately preceding table if every channel had that same gross figure.
            summary = recap.search(line)
            if not framed_as_net and summary and table_values and all(values == [summary[1]] for values in table_values):
                start, end = summary.span(1)
                line = line[:start] + line[end:]
            table_values.clear()
        # A heading starts a section. A net caption or question can also frame the text across blank lines.
        is_heading = bool(re.match(r"^\s{0,3}#{1,6}\s+", line))
        if is_heading:
            framed_as_net = False
        sentences = []
        for sentence in re.split(r"(?<=[.!?])(?=\s)", line):
            assertion = denied_net_margin.sub("", sentence).strip()
            positive_net = bool(net_margin.search(assertion))
            lead_in = (net_question.fullmatch(assertion) if assertion.endswith("?")
                       else is_heading or net_caption.search(assertion) or assertion.endswith(":"))
            if positive_net and lead_in:
                framed_as_net = True
            sentences.append(sentence if framed_as_net or positive_net else prose.sub(drop_amount, sentence))
        cleaned.append("".join(sentences))
    return "\n".join(cleaned)


def _measure_fragment(lines: list[str], index: int, segment: str, measure: re.Pattern, measures) -> str:
    """The part of a label's row that holds `measure`: its table column, else its prose span.

    Prose keeps one direction per segment. If no amount follows the last measure keyword but one precedes the
    first ("EUR 50 of net revenue and EUR 9 of spend"), each keyword takes the text back to the previous
    keyword or colon. Otherwise ("in November 2026, net revenue EUR 50, ad spend EUR 9"), each takes the
    text up to the next keyword.
    """
    start = _table_header(lines, index)
    if start is not None:
        header, row = _cells(lines[start]), _cells(lines[index])
        column = next((i for i, name in enumerate(header) if measure.search(name)), None)
        return row[column] if column is not None and len(row) == len(header) else ""
    keywords = sorted({hit.span() for pattern in (measure, *measures) for hit in pattern.finditer(segment)})
    if not keywords:
        return ""
    lead = segment.rfind(":", 0, keywords[0][0]) + 1
    # Any amount after the last keyword means amounts follow their keywords, whatever precedes the first one
    # (a year, say). Read backwards only when nothing follows the last keyword and an amount leads the first.
    amounts_first = not extract_numbers(segment[keywords[-1][1]:]) and bool(extract_numbers(segment[lead:keywords[0][0]]))
    spans = []
    for hit in measure.finditer(segment):
        if amounts_first:
            start = max((end for _, end in keywords if end <= hit.start()), default=lead)
            spans.append(segment[start:hit.start()])
        else:
            spans.append(segment[hit.end():next((start for start, _ in keywords if start >= hit.end()), len(segment))])
    return " ; ".join(spans)


# A sentence ends at . ! or ? before whitespace; a decimal point never does.
_SENTENCE_END = re.compile(r"[.!?](?=\s|$)")
# A label at either end of a range ("Jun–Nov 2026", "2026-12-11 to 2026-12-17") does not own the range's amount.
_RANGE_BEFORE = re.compile(r"(?:[–—]|(?<=\w)-|(?:\d|\b[A-Z][a-z]+)\s+(?:to|through|until))\s*$")
_RANGE_AFTER = re.compile(r"\s*(?:[–—]|-(?=\s*\w)|(?:to|through|until)\s)", re.IGNORECASE)
_RATIO = re.compile(r"\bper\b|/", re.IGNORECASE)


def labelled_matches(text: str, expected: dict, *, aliases=None, measure=None, measures=(), bare=False,
                     **tolerance) -> set[str]:
    """Match asserted amounts in the same row/clause as each label.

    With `measure` (a keyword regex), only the table column whose heading matches it counts, or in prose
    the amount after the keyword, up to the next keyword of `measure` or of the sibling `measures`. Two
    measures reported per label therefore cannot stand in for each other.

    When a label has Markdown table rows that state an amount, those rows decide it, together with any direct
    prose assertion about it: a sentence that names that label alone, with the amount in the label's own clause
    (with `measure`, its keyword span), the label at neither end of a range and the amount not a ratio. So
    "Email revenue was €3,609" still contradicts an email row of €183,606.67, while a subtotal across several
    labels, a total or a footnote neither rescues a wrong row nor poisons a right one. Without a row, every prose
    mention decides. A label passes when some deciding mention holds the expected amount and none holds only
    another; with `bare`, a label mentioned without any amount passes too.
    """
    found = _label_verdicts(text, expected, aliases=aliases, measure=measure, measures=measures, **tolerance)
    return {label for label, verdicts in found.items() if _stated(verdicts, bare)}


def labelled_amounts(text: str, labels, *, aliases=None) -> set[str]:
    """The labels stated with any asserted amount: after the label in its row or clause, or before it in its
    clause ("EUR 999 for yesterday") unless that part names a date or another label first."""
    found = _label_verdicts(text, dict.fromkeys(labels, math.nan), aliases=aliases)
    stated = {label for label, verdicts in found.items() if any(verdict is not None for _, verdict, _ in verdicts)}
    names = {name.casefold(): label for label in labels for name in (label, *(aliases or {}).get(label, []))}
    pattern = _names(names)
    for match in pattern.finditer(text):
        before = _BEFORE_START.split(text[:match.start()])[-1]
        if not (_DATE.search(before) or pattern.search(before)) and extract_numbers(before):
            stated.add(names[match[0].casefold()])
    return stated


def _stated(verdicts: list[tuple[bool, bool | None, bool | None]], bare: bool) -> bool:
    rows = [verdict for in_table, verdict, _ in verdicts if in_table and verdict is not None]
    if rows:
        deciding = rows + [direct for in_table, _, direct in verdicts if not in_table and direct is not None]
    else:
        deciding = [verdict for _, verdict, _ in verdicts]
    return False not in deciding and (True in deciding or bare)


def _label_verdicts(text: str, expected: dict, *, aliases=None, measure=None, measures=(),
                    **tolerance) -> dict[str, list[tuple[bool, bool | None, bool | None]]]:
    """Every asserted mention of each label as (inside a table body, verdict, direct verdict). A verdict is True
    when the mention's row or clause holds the expected amount, False when it holds only other amounts and None
    when it holds none; the direct verdict judges a prose mention's own clause, None unless it is a direct
    assertion (see `labelled_matches`)."""
    names = {}
    for label in expected:
        names[label] = label
        names.update({alias: label for alias in (aliases or {}).get(label, [])})
    if not names:
        return {}
    pattern = re.compile(
        r"(?<!\w)(?:" + "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True)) + r")(?!\w)",
        re.IGNORECASE,
    )
    by_name = {name.casefold(): label for name, label in names.items()}
    measure = re.compile(measure, re.IGNORECASE) if measure else None
    measures = [re.compile(other, re.IGNORECASE) for other in measures]
    found: dict[str, list[tuple[bool, bool | None, bool | None]]] = {}
    lines = text.splitlines()
    for position, line in enumerate(lines):
        if re.search(r"\b(?:both|all)\s+(?:are\s+|were\s+)?(?:incorrect|wrong|rejected)\b", line, re.I):
            continue
        in_table = _table_header(lines, position) is not None
        labels = list(pattern.finditer(line))
        stops = [hit.start() for hit in _SENTENCE_END.finditer(line)]

        def part(segment: str, clause: bool = False) -> str:
            if measure is None:
                segment = re.split(r";|(?<=\D)\.(?=\s)|\b(?:total|overall)\b", segment, maxsplit=1, flags=re.I)[0]
                return _AFTER_END.split(segment, maxsplit=1)[0] if clause else segment
            # Keep the label's whole segment: its measures may sit in separate clauses or sentences.
            segment = re.split(r"\b(?:total|overall)\b", segment, maxsplit=1, flags=re.I)[0]
            if not in_table and all(other.pattern == measure.pattern for other in measures):
                amount = segment.strip().removeprefix(":").strip().removesuffix(".")
                # With only one measure, a label followed by one amount may include its ratio as a footnote.
                value = re.sub(r"\s+\([\d.,\s]+/\s*[\d.,]+\)$", "", amount)
                if segment.lstrip().startswith(":") and _NUMBER.fullmatch(value):
                    return value
            return _measure_fragment(lines, position, segment, measure, measures)

        for index, match in enumerate(labels):
            if _REJECTED.search(line[:match.start()]):
                continue
            label = by_name[match[0].casefold()]
            end = labels[index + 1].start() if index + 1 < len(labels) else len(line)
            options = {**tolerance}
            value = expected[label]
            if isinstance(value, dict):
                options.update({key: value[key] for key in ("unit", "rel_tol", "abs_tol") if key in value})
                value = value["value"]
            # A table can declare a common currency/unit in its heading.
            header_unit = False
            if "|" in line and options.get("unit"):
                unit = re.escape(options["unit"])
                header_unit = bool(re.search(
                    rf"(?im)^[ \t]*\|[^\n]*(?<!\w){unit}(?!\w)[^\n]*\|[ \t]*\n"
                    r"[ \t]*\|(?:[ \t]*:?-+:?[ \t]*\|)+[ \t]*$",
                    text,
                ))

            def judge(fragment: str) -> bool | None:
                opts = dict(options)
                if header_unit and all(not item.unit for item in extract_numbers(fragment)):
                    opts.pop("unit")
                return True if matches_number(fragment, value, **opts) else False if extract_numbers(fragment) else None

            verdict = judge(part(line[match.end():end]))
            direct = None
            if not in_table:
                begin = max((stop + 1 for stop in stops if stop < match.start()), default=0)
                finish = min((stop for stop in stops if stop >= match.end()), default=len(line))
                clause = part(line[match.end():min(end, finish)], clause=True)
                alone = sum(begin <= hit.start() < finish for hit in labels) == 1
                ranged = _RANGE_BEFORE.search(line[begin:match.start()]) or _RANGE_AFTER.match(line, match.end())
                if alone and not ranged and not _RATIO.search(clause):
                    direct = judge(clause)
            found.setdefault(label, []).append((in_table, verdict, direct))
    return found


_AFTER_END = re.compile(r";|(?<=\D)\.(?=\s|$)|\n|\s(?:and|but|while)\s", re.IGNORECASE)
_BEFORE_START = re.compile(r";|,\s|(?<=\D)\.\s|\n|\s(?:and|but|while)\s", re.IGNORECASE)


def _names(names) -> re.Pattern:
    names = sorted(set(names), key=len, reverse=True)
    return re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, names)) + r")(?!\w)", re.IGNORECASE)


def paired_match(text: str, label: str, value, *, aliases=(), others=(), **tolerance) -> bool:
    """`label` is stated with `value`. The amount must sit in the rest of the label's clause, or in the clause
    just before it when that clause names none of the `others` (amounts there belong to that other label).
    No mention of `label` may carry only other amounts."""
    pattern, rivals = _names([label, *aliases]), _names(others) if others else None
    found = conflicted = False
    for match in pattern.finditer(text):
        after = _AFTER_END.split(text[match.end():], maxsplit=1)[0]
        before = _BEFORE_START.split(text[:match.start()])[-1]
        if rivals is not None and rivals.search(before):
            before = ""
        if any(matches_number(window, value, **tolerance) for window in (after, before)):
            found = True
        elif extract_numbers(after) or extract_numbers(before):
            conflicted = True
    return found and not conflicted


_ISO_DAY = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")


def dated_phrases(text: str, stems) -> list[str]:
    """The ISO day each phrase matching one of `stems` (regexes) names: the first day after it in its sentence,
    else the last one before it. A phrase that names no day is left out."""
    named = []
    for sentence in re.split(r"[.!?](?=\s|$)|\n", text):
        for stem in stems:
            for phrase in re.finditer(stem, sentence, re.IGNORECASE):
                after = _ISO_DAY.search(sentence, phrase.end())
                before = _ISO_DAY.findall(sentence[:phrase.start()])
                if after or before:
                    named.append(after[0] if after else before[-1])
    return named


def last_json_object(text: str) -> dict | None:
    decoder = json.JSONDecoder()
    last = None
    cursor = 0
    while (start := text.find("{", cursor)) != -1:
        try:
            value, end = decoder.raw_decode(text, start)
        except ValueError:
            cursor = start + 1
        else:
            last = value
            cursor = end
    return last


def set_equal(actual, expected) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and actual.keys() == expected.keys() and all(
            set_equal(actual[key], value) for key, value in expected.items()
        )
    if isinstance(expected, (list, tuple, set)):
        if not isinstance(actual, (list, tuple, set)):
            return False
        return {json.dumps(item, sort_keys=True) for item in actual} == {
            json.dumps(item, sort_keys=True) for item in expected
        }
    return actual == expected
