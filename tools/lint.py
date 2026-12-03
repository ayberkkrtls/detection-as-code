#!/usr/bin/env python3
"""Quality gate for Sigma rules: metadata, naming, ATT&CK mapping and test samples."""
from __future__ import annotations

import re
import sys
import uuid
from collections import Counter
from datetime import date
from pathlib import Path

from sigma.rule import SigmaRule

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import SAMPLES_DIR, TACTICS, attack_names, load_yaml, rel, rule_files, techniques  # noqa: E402

REQUIRED = ["title", "id", "status", "description", "references", "author", "date",
            "tags", "logsource", "detection", "falsepositives", "level"]
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
PREFIX = {"windows": "win", "linux": "lnx", "macos": "mac", "aws": "aws", "azure": "azure",
          "gcp": "gcp", "m365": "m365", "okta": "okta"}
FILENAME = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)+\.yml$")


def lint_rule(path: Path, known_techniques: dict) -> list[str]:
    errors: list[str] = []
    raw = load_yaml(path)
    err = lambda msg: errors.append(f"{rel(path)}: {msg}")  # noqa: E731

    for key in REQUIRED:
        if not raw.get(key):
            err(f"missing required field '{key}'")
    if errors:
        return errors

    try:
        SigmaRule.from_dict(raw)
    except Exception as exc:  # pySigma raises many specific error types
        err(f"pySigma parse error: {exc}")

    try:
        if uuid.UUID(str(raw["id"])).version != 4:
            err("id must be a UUIDv4")
    except ValueError:
        err("id is not a valid UUID")

    if raw["status"] not in STATUSES:
        err(f"invalid status '{raw['status']}'")
    if raw["level"] not in LEVELS:
        err(f"invalid level '{raw['level']}'")
    if len(raw["title"]) > 100:
        err("title longer than 100 characters")
    if not isinstance(raw["date"], date) and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(raw["date"])):
        err("date must be YYYY-MM-DD")

    if not FILENAME.match(path.name):
        err("file name must be lower_snake_case and end with .yml")
    product = raw["logsource"].get("product")
    if product in PREFIX and not path.name.startswith(PREFIX[product] + "_"):
        err(f"file name must start with '{PREFIX[product]}_' for product '{product}'")

    tags = raw["tags"]
    if any(t != t.lower() for t in tags):
        err("tags must be lowercase")
    rule_tactics = [t for t in tags if t.startswith("attack.") and t.split(".", 1)[1] in TACTICS]
    rule_techniques = techniques(tags)
    if not rule_tactics:
        err("at least one ATT&CK tactic tag is required (e.g. attack.execution)")
    if not rule_techniques:
        err("at least one ATT&CK technique tag is required (e.g. attack.t1059.001)")
    for tech in rule_techniques:
        if tech not in known_techniques:
            err(f"technique {tech} missing from tools/attack_techniques.yml")
    for t in tags:
        if t.startswith("attack.") and t not in rule_tactics and not re.match(r"^attack\.(t\d{4}(\.\d{3})?|[gs]\d{4})$", t):
            err(f"unknown ATT&CK tag '{t}'")

    sample = SAMPLES_DIR / path.name
    if not sample.exists():
        err(f"missing test samples file {rel(sample)}")
    else:
        data = load_yaml(sample) or {}
        if not data.get("true_positives"):
            err("samples file needs at least one true_positives entry")
        if not data.get("true_negatives"):
            err("samples file needs at least one true_negatives entry")
    return errors


def lint_all() -> list[str]:
    known = attack_names()
    files = rule_files()
    errors = [e for f in files for e in lint_rule(f, known)]
    for kind in ("id", "title"):
        counts = Counter(str(load_yaml(f).get(kind)) for f in files)
        errors += [f"duplicate {kind}: {v}" for v, n in counts.items() if n > 1]
    names = Counter(f.name for f in files)
    errors += [f"duplicate rule file name: {n}" for n, c in names.items() if c > 1]
    rule_names = {f.name for f in files}
    errors += [f"orphan samples file: {rel(s)}" for s in SAMPLES_DIR.glob("*.yml") if s.name not in rule_names]
    return errors


def main() -> int:
    errors = lint_all()
    for e in errors:
        print(f"ERROR {e}")
    print(f"{len(rule_files())} rules checked, {len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
