"""Minimal Sigma rule evaluator used to unit-test detections against sample events.

pySigma parses the rule and resolves the condition (``1 of selection_*``, ``|all``,
``|contains`` ...) into a tree of AND/OR/NOT nodes. This module walks that tree and
matches each leaf against a flat event dictionary, following Sigma semantics:
string comparisons are case-insensitive and wildcards (``*``/``?``) are honoured.
"""
from __future__ import annotations

import re

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)


_CACHE: dict[tuple, re.Pattern] = {}


def _compile(value: SigmaString) -> re.Pattern:
    key = value.s
    if key in _CACHE:
        return _CACHE[key]
    parts = []
    for part in value.s:
        if isinstance(part, str):
            parts.append(re.escape(part))
        elif part is SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part is SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:  # placeholders etc.
            raise NotImplementedError(f"Unsupported Sigma string part: {part!r}")
    _CACHE[key] = re.compile("".join(parts), re.IGNORECASE | re.DOTALL)
    return _CACHE[key]


def match_value(expected, actual) -> bool:
    if isinstance(expected, SigmaNull):
        return actual is None
    if actual is None:
        return False
    if isinstance(expected, SigmaString):
        return _compile(expected).fullmatch(str(actual)) is not None
    if isinstance(expected, SigmaNumber):
        return str(actual).strip() == str(expected.number)
    if isinstance(expected, SigmaBool):
        return str(actual).lower() == str(expected.boolean).lower()
    if isinstance(expected, SigmaRegularExpression):
        return re.search(str(expected.regexp), str(actual)) is not None
    raise NotImplementedError(f"Unsupported Sigma value type: {type(expected).__name__}")


def _evaluate(node, event: dict) -> bool:
    if isinstance(node, ConditionAND):
        return all(_evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return match_value(node.value, event.get(node.field))
    if isinstance(node, ConditionValueExpression):  # keyword search across all fields
        return any(match_value(node.value, v) for v in event.values())
    raise NotImplementedError(f"Unsupported condition node: {type(node).__name__}")


def matches(rule: SigmaRule, event: dict) -> bool:
    """Return True if ``event`` satisfies any of the rule's conditions."""
    return any(_evaluate(cond.parsed, event) for cond in rule.detection.parsed_condition)
