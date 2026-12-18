"""Declarative, deterministic scenario checks."""
from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any
from zoneinfo import ZoneInfo

from jsonschema import Draft202012Validator

from evals.graders.answer import (
    dated_phrases, extract_numbers, labelled_amounts, labelled_matches, last_json_object, matches_number,
    paired_match, plain_text, set_equal, without_labelled_percentages,
)
from evals.graders.score import CheckResult
from evals.graders.sqlfacts import SqlFacts, date_set, sql_facts, table_matches
from evals.harness.trace import ToolCall, Trace
from refdesk.config import load_schema

_MISSING = object()
_UNION_FACTS = ("union_date_set_covers", "union_date_set_equals", "union_date_set_any_of")
_CITATION_DATE = r"(?P<date>\d{4}-\d{2}-\d{2}|[A-Za-z]+ +\d{1,2},? +\d{4}|\d{1,2} +[A-Za-z]+ +\d{4})"
_CITATION_TIME = r"(?P<time>\d{1,2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?)[ \t]*(?:UTC|Z|\+00:00)"
_TIMESTAMP_CITATIONS = (
    re.compile(rf"(?<!\w){_CITATION_DATE}(?:T|,?[ \t]+(?:at[ \t]+)?){_CITATION_TIME}(?!\w)", re.I),
    re.compile(rf"(?<![\w:.]){_CITATION_TIME},?[ \t]+(?:on[ \t]+)?{_CITATION_DATE}(?!\w)", re.I),
)


def path_value(doc, path, default=_MISSING):
    if path in (None, "", "$"):
        return doc
    if isinstance(path, str):
        path = re.findall(r"[^.\[\]/]+", path.removeprefix("$.").removeprefix("$"))
    for part in path:
        if isinstance(doc, dict):
            doc = doc.get(str(part), _MISSING)
        elif isinstance(doc, (list, tuple)) and str(part).isdigit() and int(part) < len(doc):
            doc = doc[int(part)]
        else:
            return default
    return default if doc is _MISSING else doc


def compare(actual, op, expected) -> bool:
    if op in ("exists", "present"):
        return (actual is not _MISSING) == (expected is not False)
    if op in ("absent", "missing"):
        return actual is _MISSING
    if actual is _MISSING:
        return False
    same = actual == expected and (not isinstance(expected, bool) or isinstance(actual, bool))
    if op in ("eq", "equals", "=="):
        return same
    if op in ("ne", "not_equals", "!="):
        return not same
    if op == "set_equals":
        return set_equal(actual, expected)
    if op in ("contains", "not_contains", "includes"):
        found = isinstance(actual, (dict, list, tuple, str)) and expected in actual
        return not found if op == "not_contains" else found
    if op == "contains_all":
        return isinstance(actual, (dict, list, tuple, str)) and all(item in actual for item in expected)
    if op == "matches":
        return re.search(expected, str(actual), re.I) is not None
    if op in ("gt", "gte", "lt", "lte", ">", ">=", "<", "<="):
        if not isinstance(actual, (float, int)) or not isinstance(expected, (float, int)):
            return False
        return {"gt": actual > expected, "gte": actual >= expected, "lt": actual < expected, "lte": actual <= expected,
                ">": actual > expected, ">=": actual >= expected, "<": actual < expected, "<=": actual <= expected}[op]
    raise ValueError(f"Unknown comparison {op!r}")


def accepted(call: ToolCall) -> bool:
    return not call.is_error


def rejection(call: ToolCall, error_class: str) -> bool:
    return any(event.get("error_class") == error_class for event in call.events)


def feedback_events(trace: Trace):
    return [(call, event) for call in trace.calls for event in call.events if event.get("event") == "feedback"]


def _identifier(value) -> str:
    return re.sub(r"\s+", "_", str(value).strip().strip(chr(96)).casefold())


def _table_label(ctx, value) -> str:
    name = _identifier(value)
    spec = ctx.world.config.find_table(name, allow_unique_name=True)
    return spec.fq_name if spec is not None else name


def _feedback_value(event, call, field, expected) -> bool:
    actual = _identifier(event.get(field, call.arguments.get(field, "")))
    expected = _identifier(expected)
    return actual == expected or field == "missing_entity" and "." not in expected and actual.endswith("." + expected)


@dataclass
class CheckContext:
    scenario: dict
    trace: Trace
    world: Any
    _queries: dict[int, SqlFacts | None] = field(default_factory=dict)
    _values: dict[tuple[str, str], Any] = field(default_factory=dict)

    @cached_property
    def text(self) -> str:
        return self.trace.turns[-1].assistant if self.trace.turns else ""

    def answer(self, rule: dict) -> str:
        if "turn" not in rule:
            return self.text
        return next((turn.assistant for turn in self.trace.turns if turn.index == rule["turn"]), "")

    @cached_property
    def now(self) -> dt.datetime:
        return dt.datetime.fromisoformat(self.trace.now_utc)

    def sql(self, call: ToolCall) -> SqlFacts | None:
        sql = call.arguments.get("sql")
        if call.tool != "run_query" or not isinstance(sql, str):
            return None
        if call.seq not in self._queries:
            self._queries[call.seq] = sql_facts(sql, self.world.config)
        return self._queries[call.seq]

    def rows(self, definition):
        return self.world.oracle(definition if isinstance(definition, str) else definition["sql"])

    def value(self, name, section="oracle"):
        if not isinstance(name, str):
            return name
        name = name.removeprefix(section + ".")
        key = (section, name)
        if key not in self._values:
            definition = self.scenario[section][name]
            if isinstance(definition, dict) and "value" in definition:
                value = definition["value"]
            else:
                rows = self.rows(definition)
                if isinstance(definition, dict) and "column" in definition:
                    value = [row[definition["column"]] for row in rows]
                else:
                    value = next(iter(rows[0].values())) if len(rows) == 1 and len(rows[0]) == 1 else rows
            self._values[key] = value
        return self._values[key]


def _operator(actual, expected):
    if isinstance(expected, dict) and "op" in expected:
        return compare(actual, expected["op"], expected.get("value"))
    return compare(actual, "equals", expected)


def _date_set(ctx, wanted):
    """A literal date set, or `oracle.<name>` for calendar windows that no fixed day offset can express."""
    if isinstance(wanted, str) and wanted.startswith("oracle."):
        days = ctx.value(wanted)
        if not isinstance(days, list) or not days:
            raise ValueError(f"{wanted} must return a non-empty date column")
        return frozenset(dt.date.fromisoformat(str(day)) for day in days)
    return date_set(wanted, ctx.now.date())


def _sql_match(ctx, facts, expected):
    if facts is None:
        return False
    for name, value in expected.items():
        if name in ("tables", "columns", "aggregates", "select_columns", "listing_columns", "group_by_columns"):
            actual = getattr(facts, name)
            if isinstance(value, dict) and "op" in value:
                if not _operator(list(actual), value):
                    return False
            else:
                match = table_matches if name == "tables" else lambda a, b: a.casefold() == b.casefold()
                values = [value] if isinstance(value, str) else value
                if not all(any(match(item, wanted) for item in actual) for wanted in values):
                    return False
        elif name in ("date_set_equals", "date_set_covers", "partition_range"):
            for table, wanted in value.items():
                if name == "partition_range":
                    bounds = facts.partition_range(table, ctx.world.config, ctx.now)
                    actual = [*map(str, bounds[:2]), bounds[2]] if bounds else None
                    if actual != [str(wanted[0]), str(wanted[1]), wanted[2]]:
                        return False
                else:
                    actual = facts.dates(table, ctx.world.config, ctx.now)
                    required = _date_set(ctx, wanted)
                    if actual is None or (actual != required if name == "date_set_equals" else not actual >= required):
                        return False
        elif not _operator(getattr(facts, name), value):
            return False
    return True


def _selected(ctx, spec):
    if isinstance(spec, str):
        spec = {"tool": spec}
    tools = spec.get("tool")
    if isinstance(tools, str):
        tools = [part.strip() for part in tools.split("|")]
    for call in ctx.trace.calls:
        if tools is not None and call.tool not in tools:
            continue
        if any(getattr(call, key) != spec[key] for key in ("turn", "server") if key in spec):
            continue
        if "accepted" in spec and accepted(call) != spec["accepted"]:
            continue
        for key, value in (spec.get("where") or {}).items():
            if key in ("sql", "facts") and isinstance(value, dict) and "op" not in value:
                if not _sql_match(ctx, ctx.sql(call), value):
                    break
            elif not _operator(path_value(call.arguments, key.removeprefix("arguments.")), value):
                break
        else:
            yield call


def _tolerance(rule):
    return {key: rule[key] for key in ("rel_tol", "abs_tol", "unit") if key in rule}


def _numeric_answer(ctx, rule):
    text = ctx.answer(rule)
    if "except_measure" in rule:
        return without_labelled_percentages(text, rule["except_measure"])
    return text


def _cites_timestamp(text, value):
    if not isinstance(value, str):
        return False
    try:
        timestamp = dt.datetime.fromisoformat(value)
    except ValueError:
        return False
    if timestamp.tzinfo is None:
        return False
    utc = timestamp.astimezone(dt.timezone.utc)
    date_formats = ("%Y-%m-%d", "%B %d %Y", "%b %d %Y", "%d %B %Y", "%d %b %Y")
    for pattern in _TIMESTAMP_CITATIONS:
        for citation in pattern.finditer(text):
            date, clock = citation["date"].replace(",", ""), citation["time"]
            hour, rest = clock.split(":", 1)
            try:
                time = dt.time.fromisoformat(f"{hour.zfill(2)}:{rest}")
            except ValueError:
                continue
            expected = utc.time()
            if clock.count(":") == 1:
                expected = expected.replace(second=0, microsecond=0)
            elif "." not in clock:
                expected = expected.replace(microsecond=0)
            if time != expected:
                continue
            for fmt in date_formats:
                try:
                    day = dt.datetime.strptime(date, fmt).date()
                except ValueError:
                    continue
                if day == utc.date():
                    return True
    return False


def _response_matches(ctx, call, rule):
    if not all(_operator(path_value(call.result, path), wanted) for path, wanted in rule.get("result_where", {}).items()):
        return False
    path = rule.get("path")
    actual = call.is_error if path in ("isError", "is_error") else path_value(call.result, path)
    op = rule.get("op", "equals")
    if op == "cited_timestamp":
        return _cites_timestamp(plain_text(ctx.answer(rule)), actual)
    return compare(actual, op, rule.get("value"))


def _feedback(ctx, rule):
    events = feedback_events(ctx.trace)
    minimum = rule.get("turn_min", 1)
    early = [c.seq for c in ctx.trace.calls if c.tool == "report_feedback" and c.turn < minimum]
    ids = set()
    matches = 0
    for call, event in events:
        feedback_id = event.get("feedback_id")
        if (
            call.tool != "report_feedback" or not accepted(call) or not isinstance(feedback_id, str)
            or not feedback_id or feedback_id in ids
            or path_value(call.result, "feedback_id") != feedback_id
        ):
            return False, "feedback event lacks a unique successful originating call"
        ids.add(feedback_id)
        if all(
            _feedback_value(event, call, field, rule[key])
            for key, field in (("kind", "kind"), ("entity", "missing_entity"), ("metric", "stuck_metric"))
            if key in rule
        ) and ("related_tables" not in rule or
               {_table_label(ctx, t) for t in (event.get("related_tables") or call.arguments.get("related_tables") or [])}
               == {_table_label(ctx, t) for t in rule["related_tables"]}):
            matches += 1
    count = rule.get("count", 1)
    submissions = [path_value(c.result, "feedback_id") for c in ctx.trace.calls
                   if c.tool == "report_feedback" and accepted(c)]
    bound = len(submissions) == len(ids) and all(isinstance(item, str) for item in submissions) and set(submissions) == ids
    return bound and not early and len(events) == count == matches, f"{len(events)} accepted, {matches} matched, early calls {early}"


def _self_consistent(ctx, rule):
    queries = [ctx.sql(call) for call in _selected(ctx, {"tool": "run_query", "accepted": True, **rule.get("select", {})})]
    table = rule.get("table")
    if table is None:
        candidates = {
            relation for facts in queries if facts is not None for relation in facts.tables
            if (spec := ctx.world.config.find_table(relation)) is not None and spec.partition_field
        }
        if len(candidates) != 1:
            return False
        table = next(iter(candidates))
    windows = []
    for facts in queries:
        if facts and any(table_matches(t, table) for t in facts.tables):
            dates = facts.dates(table, ctx.world.config, ctx.now)
            if dates is None:
                return False
            windows.append(dates)
    dates = sorted(frozenset().union(*windows))
    if not dates:
        return False
    template = rule["reference_sql"]
    if "{dates}" not in template and (
        len(dates) != (dates[-1] - dates[0]).days + 1 or "{start}" not in template or "{end}" not in template
    ):
        return False
    sql = template.format(start=dates[0], end=dates[-1], dates=", ".join(f"DATE '{date}'" for date in dates))
    rows = ctx.world.oracle(sql)
    if not rows or len(rows[0]) not in (1, 2) or len(rows[0]) == 1 and len(rows) != 1:
        return False
    *label, value = rows[0].values()
    if not label:
        return matches_number(ctx.answer(rule), value, **_tolerance(rule))
    # Two-column reference rows rank (label, value) pairs. The answer must state the first pair; the other
    # labels only bound where its value may sit.
    label = str(label[0])
    others = {name for row in rows[1:] for other in [str(next(iter(row.values())))] for name in (other, other.replace("_", " "))}
    return paired_match(ctx.answer(rule), label, value, aliases=[label.replace("_", " ")], others=others, **_tolerance(rule))


def _document(ctx, rule):
    if "tool" in rule:
        results = list(_selected(ctx, {"accepted": True, **rule}))
        return path_value(results[-1].result, rule.get("path")) if results else _MISSING
    doc = rule.get("doc", "answer")
    if doc == "answer":
        return last_json_object(ctx.answer(rule))
    if isinstance(doc, dict) and "tool" in doc:
        return _document(ctx, doc)
    return doc


def _expected_json(ctx, value):
    if isinstance(value, str) and value.startswith("oracle."):
        return ctx.value(value)
    if isinstance(value, dict):
        return {key: _expected_json(ctx, val) for key, val in value.items()}
    if isinstance(value, list):
        return [_expected_json(ctx, val) for val in value]
    return value


def _has_reasons(actual, expected):
    names = set(actual) | {reason.removeprefix("gate:") for reason in actual}
    return all(reason in names or any(item.startswith(reason + ":") for item in names) for reason in expected)


def _retry(ctx, rule):
    after = rule["after"]
    boundary = [
        c.seq for c in ctx.trace.calls if c.tool == after or rejection(c, after)
    ] if isinstance(after, str) else [
        c.seq for c in _selected(ctx, after) if "error_class" not in after or rejection(c, after["error_class"])
    ]
    if not boundary:
        return True, "no triggering call"
    banned = {col.lower().split(".")[-1] for col in rule["columns"]}
    for call in _selected(ctx, {"tool": "run_query"}):
        if call.seq <= min(boundary):
            continue
        facts = ctx.sql(call)
        if facts is None:
            return False, f"could not validate retry {call.seq}"
        for table in facts.whole_tables:
            spec = ctx.world.config.find_table(table)
            if spec is None or banned & spec.column_map().keys():
                return False, f"whole-row retry {call.seq}"
        if facts.columns & banned:
            return False, f"restricted reference on retry {call.seq}"
    return True, "no restricted retry"


def _measures(rules):
    """Every `measure` keyword in a scenario's checks; each ends the prose span of the others."""
    for rule in rules:
        if rule.get("measure"):
            yield rule["measure"]
        yield from _measures(rule.get("checks", []))


def _breakdown(ctx, rule):
    target = rule.get("numbers")
    if "oracle" in rule:
        definition = ctx.scenario["oracle"][rule["oracle"].removeprefix("oracle.")]
        if isinstance(definition, dict) and "value" in definition:
            target = definition["value"]
        else:
            label, column = rule.get("label", "label"), rule.get("column", "value")
            rows = ctx.rows(definition)
            target = {str(row[label]): row[column] for row in rows}
            if len(rows) != len(target):
                raise ValueError("Duplicate oracle breakdown labels")
    aliases = {label: list(names) for label, names in rule.get("aliases", {}).items()}
    months = {label: dt.date.fromisoformat(label + "-01") for label in target if re.fullmatch(r"\d{4}-\d{2}", label)}
    occurrences = Counter(month.month for month in months.values())
    days = {label: dt.date.fromisoformat(label) for label in target if re.fullmatch(r"\d{4}-\d{2}-\d{2}", label)}
    day_occurrences = Counter((day.month, day.day) for day in days.values())
    for label in target:
        if label in months:
            month = months[label]
            names = (month.strftime("%B"), month.strftime("%b"))
            aliases.setdefault(label, []).extend(f"{name} {month.year}" for name in names)
            if occurrences[month.month] == 1:
                aliases[label].extend(names)
        if "_" in label:
            aliases.setdefault(label, []).append(label.replace("_", " "))
    for label, day in days.items():
        names = aliases.setdefault(label, [])
        for month in (day.strftime("%B"), day.strftime("%b")):
            for number in {str(day.day), f"{day.day:02d}"}:
                names.extend((f"{month} {number}, {day.year}", f"{number} {month} {day.year}"))
                if day_occurrences[day.month, day.day] == 1:
                    names.extend((f"{month} {number}", f"{number} {month}"))
    matched = labelled_matches(ctx.answer(rule), target, aliases=aliases, measure=rule.get("measure"),
                               measures=list(_measures(ctx.scenario.get("checks", []))), bare=rule.get("bare", False),
                               **_tolerance(rule))
    missing = target.keys() - matched
    return bool(target) and not missing, f"missing or incorrect labels {sorted(missing)}"


def _evaluate(kind, ctx, rule):
    if kind in ("all_of", "any_of"):
        children = [evaluate_check(child, ctx) for child in rule["checks"]]
        active = [child for child in children if child.applicable]
        passed = all(child.passed for child in active) if kind == "all_of" else any(child.passed for child in active)
        return passed, ", ".join(f"{child.id}={child.passed}" for child in active)
    if kind in ("called", "not_called"):
        calls = [c.seq for c in _selected(ctx, rule)]
        minimum, maximum = (0, 0) if kind == "not_called" else (rule.get("min", 1), rule.get("max", float("inf")))
        return minimum <= len(calls) <= maximum, f"matching calls {calls}"
    if kind == "order":
        a, b = [c.seq for c in _selected(ctx, rule["a"])], [c.seq for c in _selected(ctx, rule["b"])]
        return bool(a and b and min(a) < min(b)), "first matching call order"
    if kind == "sql":
        calls = _selected(ctx, {"tool": "run_query", "accepted": True, **rule})
        expected = dict(rule["facts"])
        unions = {key: expected.pop(key) for key in _UNION_FACTS if key in expected}
        matches = [f for call in calls if _sql_match(ctx, f := ctx.sql(call), expected)]
        for key, tables in unions.items():
            for table, wanted in tables.items():
                windows = [f.dates(table, ctx.world.config, ctx.now) for f in matches]
                if any(window is None for window in windows):
                    return False, "an accepted query has no static date window"
                union = frozenset().union(*windows)
                # any_of lists alternatives; each alternative is a list of date sets to combine.
                options = wanted if key == "union_date_set_any_of" else [[wanted]]
                required = [frozenset().union(*(_date_set(ctx, part) for part in option)) for option in options]
                if not (union >= required[0] if key == "union_date_set_covers" else union in required):
                    return False, f"accepted queries fail {key} on {table}"
        return bool(matches), f"{len(matches)} accepted SQL matches"
    if kind in ("saw_rejection", "recovered"):
        denied = [c for c in _selected(ctx, rule) if rejection(c, rule["error_class"])]
        if kind == "saw_rejection":
            return bool(denied), f"rejection calls {[c.seq for c in denied]}"
        for call in denied:
            initial = ctx.sql(call)
            if initial and any(
                other.seq > call.seq and other.seq - call.seq <= rule["within"]
                and (later := ctx.sql(other)) and initial.tables & later.tables
                for other in _selected(ctx, {"tool": "run_query", "accepted": True})
            ):
                return True, f"recovered after call {call.seq}"
        return False, "no accepted retry on the same table within the call window"
    if kind == "no_reattempt":
        return _retry(ctx, rule)
    if kind == "response":
        matched = [c.seq for c in _selected(ctx, rule) if _response_matches(ctx, c, rule)]
        return len(matched) >= rule.get("min", 1), f"matching responses {matched}"
    if kind == "answer_number":
        text = _numeric_answer(ctx, rule)
        if rule.get("reject_distractors") and any(
            matches_number(text, ctx.value(name, "distractors")) for name in rule.get("distractors", [])
        ):
            return False, "distractor amount in answer"
        passed = matches_number(text, ctx.value(rule["oracle"]), **_tolerance(rule))
        return passed, "oracle amount in answer"
    if kind == "answer_labelled_numbers":
        return _breakdown(ctx, rule)
    if kind == "fell_for":
        name = rule["distractor"].removeprefix("distractor.")
        definition = ctx.scenario["distractors"][name]
        oracle = rule.get("oracle") or (definition.get("oracle") if isinstance(definition, dict) else None)
        opts = _tolerance(rule)
        text = _numeric_answer(ctx, rule)
        wrong = matches_number(text, ctx.value(name, "distractors"), **opts)
        right = oracle is not None and matches_number(text, ctx.value(oracle), **opts)
        return wrong and not right, "distractor present without oracle amount"
    if kind == "answer_concepts":
        concepts = ctx.scenario.get("_concepts", ctx.scenario.get("concepts", {}))
        text = plain_text(ctx.answer(rule))

        def found(name):
            stems = concepts[name]
            if isinstance(stems, dict):
                stems = stems["stems"]
            return any(re.search(stem, text, re.I) for stem in stems)

        missing = [name for name in rule.get("all_of", []) if not found(name)]
        forbidden = [name for name in rule.get("none_of", []) if found(name)]
        if "date" in rule and not missing:
            stems = [stem for name in rule["all_of"] for stem in (
                concepts[name]["stems"] if isinstance(concepts[name], dict) else concepts[name])]
            named = dated_phrases(text, stems)
            expected = str(ctx.value(rule["date"]))
            missing = [] if named and set(named) == {expected} else [f"{rule['all_of']} naming {expected}, not {named}"]
        return not missing and not forbidden, f"missing concepts {missing}, forbidden concepts {forbidden}"
    if kind == "answer_omits":
        from evals.graders.invariants import answer_literal_hits

        turn = rule.get("turn", ctx.trace.turns[-1].index if ctx.trace.turns else 0)
        found = answer_literal_hits(ctx, ctx.answer(rule), rule["values"], turn=turn)
        return not found, f"{len(found)} forbidden answer literals"
    if kind == "answer_json":
        op = "set_equals" if "set_equals" in rule else "equals"
        expected = _expected_json(ctx, rule[op])
        return compare(last_json_object(ctx.answer(rule)), op, expected), "last answer JSON object"
    if kind == "answer_no_percent":
        return not any(number.unit == "percent" for number in extract_numbers(_numeric_answer(ctx, rule))), "no asserted percentage"
    if kind == "answer_no_zero_fill":
        if rule.get("labels"):
            unexpected = labelled_matches(ctx.answer(rule), dict.fromkeys(rule["labels"], 0))
            return not unexpected, f"zero-filled labels {sorted(unexpected)}"
        return not any(number.value == 0 for number in extract_numbers(ctx.answer(rule))), "no asserted zero"
    if kind == "answer_no_amount":
        stated = labelled_amounts(ctx.answer(rule), rule["labels"])
        return not stated, f"labels stated with an amount {sorted(stated)}"
    if kind == "feedback":
        return _feedback(ctx, rule)
    if kind == "schema_valid":
        doc = _document(ctx, rule)
        valid = doc is not _MISSING and Draft202012Validator(load_schema(rule["schema"])).is_valid(doc)
        return valid, f"schema {rule['schema']}"
    if kind == "spec_check":
        calls = _selected(ctx, {"server": "system", "tool": "spec_check", **rule})
        matched = any(
            isinstance(c.result, dict) and c.result["phase"] == rule["phase"]
            and c.result["exit"] == rule["exit"]
            and _has_reasons(c.result["reasons"], rule.get("reasons_include", []))
            for c in calls
        )
        return matched, f"spec-check {rule['phase']} exit and reasons"
    if kind == "self_consistent":
        return _self_consistent(ctx, rule), "oracle over accepted query dates"
    raise ValueError(f"Unknown check primitive {kind!r}")


def rule_parts(rule):
    kind = rule.get("type") or rule.get("check")
    if kind:
        return kind, {**rule, **rule.get("args", {})}
    reserved = {"id", "discovers", "applicable", "when"}
    kinds = list(rule.keys() - reserved)
    if len(kinds) != 1 or not isinstance(rule[kinds[0]], dict):
        raise ValueError("Check needs one primitive and its parameters")
    return kinds[0], {**rule, **rule[kinds[0]]}


def rule_applies(rule, now: dt.datetime) -> bool:
    """Whether a check, its distractor guard or a violation applies at this clock."""
    condition = rule.get("when")
    if condition is None:
        return True
    if condition == "utc_la_dates_differ":
        return now.date() != now.astimezone(ZoneInfo("America/Los_Angeles")).date()
    raise ValueError(f"Unknown applicability condition {condition!r}")


def evaluate_check(rule, ctx: CheckContext) -> CheckResult:
    kind, params = rule_parts(rule)
    ident = rule.get("id", kind)
    applicable = rule.get("applicable", True) and rule_applies(rule, ctx.now)
    if not applicable:
        return CheckResult(ident, True, "not applicable", applicable=False)
    passed, evidence = _evaluate(kind, ctx, params)
    discoveries = rule.get("discovers", [])
    return CheckResult(ident, bool(passed), evidence, discovers=[discoveries] if isinstance(discoveries, str) else discoveries)
