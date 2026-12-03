"""Shared helpers for the detection-as-code tooling."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
SAMPLES_DIR = ROOT / "tests" / "samples"
QUERIES_DIR = ROOT / "queries"
DOCS_DIR = ROOT / "docs"
ATTACK_FILE = ROOT / "tools" / "attack_techniques.yml"

# MITRE ATT&CK Enterprise tactics in kill-chain order (Sigma tag form).
TACTICS = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}

TECHNIQUE_TAG = re.compile(r"^attack\.t(\d{4})(?:\.(\d{3}))?$")


def rule_files() -> list[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def load_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def techniques(tags: list[str]) -> list[str]:
    out = set()
    for tag in tags or []:
        m = TECHNIQUE_TAG.match(tag)
        if m:
            out.add(f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else ""))
    return sorted(out)


def tactics(tags: list[str]) -> list[str]:
    found = {t.split(".", 1)[1] for t in tags or [] if t.startswith("attack.") and t.split(".", 1)[1] in TACTICS}
    return [t for t in TACTICS if t in found]


def attack_names() -> dict[str, str]:
    return load_yaml(ATTACK_FILE)


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()
