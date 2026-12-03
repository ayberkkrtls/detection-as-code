"""Unit tests for detections: every rule must fire on its true positives and stay quiet on its true negatives."""
from __future__ import annotations

import pytest
from sigma.rule import SigmaRule

from tools.common import SAMPLES_DIR, load_yaml, rule_files
from tools.lint import lint_all
from tools.sigma_eval import matches

RULES = rule_files()


def _cases(kind: str):
    for path in RULES:
        sample = SAMPLES_DIR / path.name
        for i, case in enumerate((load_yaml(sample) or {}).get(kind, []) if sample.exists() else []):
            yield pytest.param(path, case, id=f"{path.stem}::{i}::{case.get('description', '')}")


def _rule(path) -> SigmaRule:
    return SigmaRule.from_yaml(path.read_text(encoding="utf-8"))


def test_lint_clean():
    assert lint_all() == []


@pytest.mark.parametrize("path,case", list(_cases("true_positives")))
def test_true_positive(path, case):
    assert matches(_rule(path), case["event"]), f"rule did NOT fire on: {case['description']}"


@pytest.mark.parametrize("path,case", list(_cases("true_negatives")))
def test_true_negative(path, case):
    assert not matches(_rule(path), case["event"]), f"rule fired on benign event: {case['description']}"
