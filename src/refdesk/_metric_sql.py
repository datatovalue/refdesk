# Vendored unchanged from https://github.com/datatovalue/stringline (src/stringline/metric_sql.py at commit
# ee92ddde851835d3f01e5bd14f0c2f7cba9aaf50). MIT License, Copyright (c) 2026 Data to Value B.V., the same license and
# holder as Refdesk's LICENSE. Do not edit here: update it from a pinned Stringline release, together with tests/fixtures/conformance/metric-sql.json
# (conformance/metric-sql.json there) and its SHA-256 in tests/test_metric_sql_conformance.py. Refdesk calls only
# `metric_columns`, from query_guard.parse_metric_aggregate.
"""The SQL an executable metric may use. docs/reference.md defines it and conformance/metric-sql.json holds its cases,
which an agent reader tests its own parser against. It is parsed here as written: a general SQL parser repairs text,
such as a CASE without THEN, that is outside the definition."""
from datetime import date
import re


TOKEN = re.compile(r"""\s*(?:
    (?P<string>'(?:[^'\\\r\n]|\\[\\'"])*'|"(?:[^"\\\r\n]|\\[\\'"])*")
  | (?P<number>(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?(?![\w.]))
  | (?P<name>[A-Za-z_]\w*)
  | `(?P<quoted>[A-Za-z_]\w*)`
  | (?P<symbol><=|>=|<>|!=|[-+*/(),.=<>])
  | (?P<end>\Z))""", re.VERBOSE | re.ASCII)
# Tested on the text as written, so a string literal cannot hold them either.
FORBIDDEN = ("--", "/*", "*/", "#", ";")
# BigQuery's reserved words, and the functions it calls without parentheses: as a bare word none of them is a column.
RESERVED = frozenset("""ALL AND ANY ARRAY AS ASC ASSERT_ROWS_MODIFIED AT BETWEEN BY CASE CAST COLLATE CONTAINS CREATE
    CROSS CUBE CURRENT DEFAULT DEFINE DESC DISTINCT ELSE END ENUM ESCAPE EXCEPT EXCLUDE EXISTS EXTRACT FALSE FETCH
    FOLLOWING FOR FROM FULL GRAPH_TABLE GROUP GROUPING GROUPS HASH HAVING IF IGNORE IN INNER INTERSECT INTERVAL INTO IS JOIN LATERAL
    LEFT LIKE LIMIT LOOKUP MERGE NATURAL NEW NO NOT NULL NULLS OF ON OR ORDER OUTER OVER PARTITION PRECEDING PROTO
    QUALIFY RANGE RECURSIVE RESPECT RIGHT ROLLUP ROWS SELECT SET SOME STRUCT TABLESAMPLE THEN TO TREAT TRUE UNBOUNDED
    UNION UNNEST USING WHEN WHERE WINDOW WITH WITHIN
    CURRENT_DATE CURRENT_DATETIME CURRENT_TIME CURRENT_TIMESTAMP""".split())
AGGREGATES = ("SUM", "COUNT", "COUNTIF", "MIN", "MAX", "AVG")
FUNCTIONS = ("SAFE_DIVIDE", "COALESCE", "IFNULL", "NULLIF", "ABS", "ROUND", "CAST", "IF")
CAST_TYPES = ("FLOAT64", "NUMERIC", "INT64")
COMPARISONS = ("=", "<>", "!=", "<", "<=", ">", ">=")
# What a part of the expression is. ANY is a column, or a function that returns what it is given.
ANY, NUMBER, STRING, DATE, BOOL, NULL, CONDITION = "any", "a number", "a string", "a date", "TRUE or FALSE", "NULL", "a condition"


class Parser:
    """Recursive descent over the definition. Each method reads one construct and returns what it is."""

    def __init__(self, sql):
        self.sql, self.at, self.tokens, self.columns = sql, 0, [], set()
        self.inside = self.aggregated = False
        place = 0
        while not self.tokens or self.tokens[-1][0] != "end":
            match = TOKEN.match(sql, place)
            if not match:
                rest = sql[place:].lstrip()
                if rest[0] in "'\"":
                    raise ValueError(f"the string {rest[:40]} is not allowed; it does not end, or has a backslash before "
                                     "something other than a quote or a backslash")
                raise ValueError(f"{re.match(r'[0-9.][A-Za-z0-9_.]*|.', rest)[0]} is not allowed")
            kind, place = match.lastgroup, match.end()
            text = match[kind]
            if kind == "number" and (int(text) >= 2 ** 63 if text.isdigit() else float(text) == float("inf")):
                raise ValueError(f"the number {text[:40]} is not allowed; it is out of range")
            self.tokens.append((kind, text.upper() if kind == "name" else text, match.start(kind), place, text))

    def peek(self, *words, ahead=0):
        """Whether the next token is one of these words or symbols."""
        kind, word, *_ = self.tokens[min(self.at + ahead, len(self.tokens) - 1)]
        return kind in ("name", "symbol") and word in words

    def take(self, *words):
        """Read the next token if it is one of these words or symbols."""
        found = self.peek(*words)
        self.at += found
        return found

    def expect(self, *words, hint=""):
        if not self.take(*words):
            self.refuse(hint or f"; {' or '.join(words)} is expected there")

    def refuse(self, hint=""):
        """Refuse the next token."""
        kind, _, start, end, _ = self.tokens[self.at]
        if kind == "end":
            raise ValueError(f"it ends too early{hint.replace(' there', '')}")
        raise ValueError(f"{self.sql[start:end]} is not allowed{hint}")

    def since(self, start):
        """The text read since the token at this index."""
        return self.sql[self.tokens[start][2]:self.tokens[self.at - 1][3]][:80]

    def within(self, what):
        if not self.inside:
            raise ValueError(f"{what} outside an aggregate is not allowed")

    def value(self, numeric=False):
        """An expression that is no condition, and a number if numeric."""
        start = self.at
        kind = self.either()
        if kind == CONDITION:
            raise ValueError(f"the condition {self.since(start)} outside IF, CASE WHEN and COUNTIF is not allowed")
        return self.number(kind, start) if numeric else kind

    def number(self, kind, start):
        if kind not in (ANY, NUMBER):
            raise ValueError(f"{self.since(start)} is not allowed where a number is expected")
        return NUMBER

    def common(self, start, *kinds):
        """What an expression is that returns or compares values of these kinds. BigQuery reads a string beside a date
        as one."""
        known = set(kinds) - {ANY, NULL}
        if known == {STRING, DATE}:
            return DATE
        if len(known) > 1:
            raise ValueError(f"{self.since(start)} mixes {' and '.join(sorted(known))}, which is not allowed")
        return known.pop() if known and ANY not in kinds else ANY if ANY in kinds else NULL

    def condition(self, kind=None, start=None):
        """An expression that can be true, or a check that one just read since start can."""
        if kind is None:
            start, kind = self.at, self.either()
        if kind not in (ANY, BOOL, CONDITION):
            raise ValueError(f"{self.since(start)} is not allowed where a condition is expected")
        return CONDITION

    def either(self):
        return self.joined("OR", lambda: self.joined("AND", self.negated))

    def joined(self, word, part):
        start = self.at
        kind = part()
        while self.peek(word):
            self.within(f"the condition {self.since(start)} {word}")
            self.condition(kind, start)
            self.at += 1
            start = self.at
            kind = self.condition(part(), start)
        return kind

    def negated(self):
        if not self.peek("NOT"):
            return self.comparison()
        self.within("NOT")
        self.at += 1
        start = self.at
        return self.condition(self.negated(), start)

    def comparison(self):
        start = self.at
        kind = self.sum()
        negated = self.peek("NOT") and self.peek("IN", "BETWEEN", ahead=1)
        if not (negated or self.peek("IN", "BETWEEN", "IS", *COMPARISONS)):
            return kind
        self.within(f"a condition on {self.since(start)}")
        self.compared(kind, start)
        kinds = [kind]
        self.at += negated
        if self.take("IS"):
            self.take("NOT")
            self.expect("NULL")
        elif self.take("IN"):
            self.expect("(")
            kinds.append(self.literal("IN"))
            while self.take(","):
                kinds.append(self.literal("IN"))
            self.expect(")")
        elif self.take("BETWEEN"):
            kinds.append(self.operand())
            self.expect("AND")
            kinds.append(self.operand())
        else:
            self.at += 1
            kinds.append(self.operand())
        if self.peek("IN", "BETWEEN", "IS", *COMPARISONS):
            raise ValueError(f"comparing the condition {self.since(start)} is not allowed")
        self.common(start, *kinds)
        return CONDITION

    def operand(self):
        start = self.at
        kind = self.sum()
        self.compared(kind, start)
        return kind

    def compared(self, kind, start):
        if kind == CONDITION:
            raise ValueError(f"comparing the condition {self.since(start)} is not allowed")
        if kind == NULL:
            raise ValueError("a comparison with NULL is never true and is not allowed; write IS NULL")

    def sum(self):
        return self.arithmetic(("+", "-"), lambda: self.arithmetic(("*", "/"), self.signed))

    def arithmetic(self, operators, part):
        start = self.at
        kind = part()
        while self.peek(*operators):
            self.number(kind, start)
            self.at += 1
            start = self.at
            kind = self.number(part(), start)
        return kind

    def signed(self):
        if not self.take("-"):
            return self.primary()
        start = self.at
        return self.number(self.signed(), start)

    def literal(self, where):
        """A string, number, date, TRUE or FALSE, and no NULL: a comparison with it is never true."""
        kind, word, *_ = self.tokens[self.at]
        signed = self.peek("-") and self.tokens[self.at + 1][0] == "number"
        dated = word == "DATE" and self.tokens[self.at + 1][0] == "string"
        if not (kind in ("string", "number") or signed or dated or self.peek("TRUE", "FALSE")):
            self.refuse(f"; {where} takes only literals other than NULL")
        return self.signed()

    def primary(self):
        kind, word, start, _, text = self.tokens[self.at]
        if self.take("("):
            found = self.either()
            self.expect(")")
            return found
        if kind == "name" and word == "CASE":
            return self.case()
        if kind not in ("string", "number", "name", "quoted"):
            self.refuse()
        after = self.tokens[self.at + 1]
        if kind == "name" and after[0] == "string":
            if word != "DATE":
                raise ValueError(f"{'a raw string' if word == 'R' else text + ' before a string'} is not allowed")
            self.within("a date")
            self.at += 2
            try:
                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", after[1][1:-1], re.ASCII):
                    raise ValueError
                date.fromisoformat(after[1][1:-1])
            except ValueError:
                raise ValueError(f"the date {after[1]} is not allowed; write a real one as DATE '2026-12-31'") from None
            return DATE
        if kind == "name" and self.peek("(", ahead=1):
            return self.call(word)
        self.at += 1
        if kind == "number":
            return NUMBER
        if kind == "string" or kind == "name" and word in ("TRUE", "FALSE", "NULL"):
            self.within(text)
            return STRING if kind == "string" else NULL if word == "NULL" else BOOL
        if self.peek(".", "("):
            begin = self.at - 1
            while self.take(".") and self.tokens[self.at][0] in ("name", "quoted"):
                self.at += 1
            if self.peek("("):
                raise ValueError(f"{self.since(begin)}() is not allowed")
            raise ValueError(f"the qualified column {self.since(begin)} is not allowed; write the bare column name")
        if kind == "name" and word in RESERVED:
            self.at -= 1
            self.refuse()
        if len(text) > 300:
            raise ValueError(f"the column name {text[:80]} is not allowed; it is longer than 300 characters")
        self.within(f"the column {text}")
        self.columns.add(text.lower())
        return ANY

    def case(self):
        self.within("CASE")
        start = self.at
        self.expect("CASE")
        simple = not self.peek("WHEN")
        compared, results = [self.value()] if simple else [], []
        self.expect("WHEN")
        while True:
            if simple:
                compared.append(self.literal("CASE x WHEN"))
            else:
                self.condition()
            self.expect("THEN")
            results.append(self.value())
            if not self.take("WHEN"):
                break
        if self.take("ELSE"):
            results.append(self.value())
        self.expect("END")
        self.common(start, *compared)
        return self.common(start, *results)

    def call(self, name):
        if name not in AGGREGATES and name not in FUNCTIONS:
            raise ValueError(f"{self.tokens[self.at][4]}() is not allowed")
        if name == "IF":
            self.within("IF()")
        if name in AGGREGATES:
            if self.inside:
                raise ValueError(f"{name}() is an aggregate inside an aggregate, which is not allowed")
            self.inside = self.aggregated = True
        start, values = self.at, []
        self.at += 2
        kind, takes = NUMBER, f"; {name}() takes {'three' if name == 'IF' else 'two'} arguments"
        if name == "COUNT":
            if not self.take("*"):
                self.take("DISTINCT")
                self.value()
        elif name == "COUNTIF":
            self.condition()
        elif name in ("MIN", "MAX"):
            kind = self.value()
        elif name == "CAST":
            if self.value() == DATE:
                raise ValueError("CAST() of a date is not allowed")
            self.expect("AS")
            self.expect(*CAST_TYPES)
        elif name == "IF":
            self.condition()
            for _ in range(2):
                self.expect(",", hint=takes)
                values.append(self.value())
        elif name in ("COALESCE", "IFNULL", "NULLIF"):
            values.append(self.value())
            if name != "COALESCE":
                self.expect(",", hint=takes)
                values.append(self.value())
            while name == "COALESCE" and self.take(","):
                values.append(self.value())
        else:
            self.value(numeric=True)
            if name == "SAFE_DIVIDE":
                self.expect(",", hint=takes)
                self.value(numeric=True)
            elif name == "ROUND" and self.take(","):
                self.take("-")
                if not (self.tokens[self.at][0] == "number" and self.tokens[self.at][1].isdigit()):
                    self.refuse("; ROUND() takes a whole number of decimals")
                self.at += 1
        self.expect(")")
        if name in AGGREGATES:
            self.inside = False
        return self.common(start, *values) if values else kind


def metric_columns(sql):
    """The lowercased columns an executable metric's SQL reads, sorted; ValueError naming what is not allowed."""
    if not (isinstance(sql, str) and sql.strip()):
        raise ValueError("it has no expression.sql")
    if not re.fullmatch(r"[\x20-\x7e\t\r\n]*", sql):
        raise ValueError("it holds a character that is not printable ASCII")
    for text in FORBIDDEN:
        if text in sql:
            raise ValueError(f"{text} is not allowed, not even in a string")
    parser = Parser(sql)
    try:
        parser.value()
    except RecursionError:
        raise ValueError("it is nested too deeply") from None
    if parser.tokens[parser.at][0] != "end":
        parser.refuse()
    if not parser.aggregated:
        raise ValueError("it has no aggregate (SUM, COUNT, COUNTIF, MIN, MAX or AVG)")
    return sorted(parser.columns)
