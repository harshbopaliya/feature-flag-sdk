"""Targeting rules: a small Interpreter/Composite. JSON conditions are parsed once, when a config
arrives, into an immutable node tree; evaluation is a walk over that tree with no parsing.

    {"all": [ {"attr": "country", "op": "in", "values": ["US", "CA"]},
              {"any": [ {"attr": "plan", "op": "eq", "values": ["pro"]},
                        {"segment": "beta-testers"} ]},
              {"not": {"attr": "email", "op": "ends_with", "values": ["@competitor.com"]}} ]}

Parsing is strict: an unknown operator, a bad regex or a missing segment rejects the *whole* config,
so a typo in the dashboard can't silently turn a rule into "matches nobody" (or everybody).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

Context = Mapping[str, Any]


class RuleError(ValueError):
    pass


def _num(x: Any) -> float | None:
    if isinstance(x, bool):
        return None
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def _semver(x: Any) -> tuple[int, ...] | None:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", str(x))
    return tuple(int(p) for p in m.groups()) if m else None


def _date(x: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(x).replace("Z", "+00:00"))
    except ValueError:
        return None


def _cmp(conv: Callable[[Any], Any], test: Callable[[Any, Any], bool]) -> Callable[[Any, list[Any]], bool]:
    def op(actual: Any, values: list[Any]) -> bool:
        a = conv(actual)
        return a is not None and any((b := conv(v)) is not None and test(a, b) for v in values)

    return op


OPERATORS: dict[str, Callable[[Any, list[Any]], bool]] = {
    "eq": lambda a, vs: a in vs,
    "neq": lambda a, vs: a not in vs,
    "in": lambda a, vs: a in vs,
    "not_in": lambda a, vs: a not in vs,
    "contains": lambda a, vs: isinstance(a, str) and any(str(v) in a for v in vs),
    "starts_with": lambda a, vs: isinstance(a, str) and a.startswith(tuple(map(str, vs))),
    "ends_with": lambda a, vs: isinstance(a, str) and a.endswith(tuple(map(str, vs))),
    "gt": _cmp(_num, lambda a, b: a > b), "gte": _cmp(_num, lambda a, b: a >= b),
    "lt": _cmp(_num, lambda a, b: a < b), "lte": _cmp(_num, lambda a, b: a <= b),
    "semver_gte": _cmp(_semver, lambda a, b: a >= b), "semver_lt": _cmp(_semver, lambda a, b: a < b),
    "before": _cmp(_date, lambda a, b: a < b), "after": _cmp(_date, lambda a, b: a > b),
}


class Node:
    def matches(self, ctx: Context, segments: Mapping[str, Node]) -> bool:
        raise NotImplementedError


@dataclass(frozen=True)
class Clause(Node):
    attr: str
    op: str
    values: tuple[Any, ...]
    pattern: re.Pattern | None = None

    def matches(self, ctx: Context, segments: Mapping[str, Node]) -> bool:
        if self.attr not in ctx:
            return self.op in ("neq", "not_in")  # absent attribute: only negative operators match
        actual = ctx[self.attr]
        if isinstance(actual, (list, tuple, set)):  # multi-valued attribute: any element
            return any(self._one(x) for x in actual)
        return self._one(actual)

    def _one(self, actual: Any) -> bool:
        if self.pattern is not None:
            return isinstance(actual, str) and self.pattern.search(actual) is not None
        return OPERATORS[self.op](actual, list(self.values))


@dataclass(frozen=True)
class All(Node):
    children: tuple[Node, ...]

    def matches(self, ctx, segments):
        return all(c.matches(ctx, segments) for c in self.children)


@dataclass(frozen=True)
class Any_(Node):
    children: tuple[Node, ...]

    def matches(self, ctx, segments):
        return any(c.matches(ctx, segments) for c in self.children)


@dataclass(frozen=True)
class Not(Node):
    child: Node

    def matches(self, ctx, segments):
        return not self.child.matches(ctx, segments)


@dataclass(frozen=True)
class InSegment(Node):
    name: str

    def matches(self, ctx, segments):
        return segments[self.name].matches(ctx, segments)


@dataclass(frozen=True)
class Always(Node):
    def matches(self, ctx, segments):
        return True


_NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")  # (a+)+ style catastrophic backtracking


def parse(raw: Any, segment_names: set[str], depth: int = 0) -> Node:
    if depth > 16:
        raise RuleError("condition nested too deeply")
    if raw is None or raw == {}:
        return Always()
    if not isinstance(raw, dict):
        raise RuleError(f"condition must be an object, got {raw!r}")
    if "all" in raw:
        return All(tuple(parse(c, segment_names, depth + 1) for c in raw["all"]))
    if "any" in raw:
        return Any_(tuple(parse(c, segment_names, depth + 1) for c in raw["any"]))
    if "not" in raw:
        return Not(parse(raw["not"], segment_names, depth + 1))
    if "segment" in raw:
        if raw["segment"] not in segment_names:
            raise RuleError(f"unknown segment {raw['segment']!r}")
        return InSegment(raw["segment"])
    attr, op, values = raw.get("attr"), raw.get("op"), raw.get("values")
    if not isinstance(attr, str) or not isinstance(values, list):
        raise RuleError(f"clause needs 'attr' and a 'values' list: {raw!r}")
    if op == "matches":
        if len(values) != 1 or not isinstance(values[0], str) or len(values[0]) > 200 or _NESTED_QUANTIFIER.search(values[0]):
            raise RuleError(f"unsafe or invalid regex in {raw!r}")
        try:
            return Clause(attr, op, tuple(values), re.compile(values[0]))
        except re.error as exc:
            raise RuleError(f"bad regex {values[0]!r}: {exc}") from exc
    if op not in OPERATORS:
        raise RuleError(f"unknown operator {op!r}")
    return Clause(attr, op, tuple(values))
