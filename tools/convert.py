#!/usr/bin/env python3
"""Convert every Sigma rule into native SIEM queries.

Output: queries/<target>/<rule>.<ext> plus queries/manifest.json describing which
rule/target pairs converted and why the others are unsupported.
"""
from __future__ import annotations

import json
import shutil
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from sigma.collection import SigmaCollection
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaLogSource

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import QUERIES_DIR, load_yaml, rel, rule_files  # noqa: E402

warnings.filterwarnings("ignore")
PLUGINS = InstalledSigmaPlugins.autodiscover()
RESOLVER = PLUGINS.get_pipeline_resolver()


def _mapping(name: str, mapping: dict[str, str]) -> ProcessingPipeline:
    return ProcessingPipeline(name=name, priority=5, items=[ProcessingItem(FieldMappingTransformation(mapping))])


@dataclass
class Attempt:
    pipeline: ProcessingPipeline | None
    note: str = ""
    wrap: Callable[[str], str] = lambda q: q


@dataclass
class Target:
    key: str
    label: str
    short: str
    backend: str
    ext: str
    attempts: Callable[[SigmaLogSource], list[Attempt]]


def splunk_attempts(ls: SigmaLogSource) -> list[Attempt]:
    if ls.product == "aws":
        return [Attempt(None, wrap=lambda q: f"index=aws sourcetype=aws:cloudtrail {q}")]
    return [Attempt(RESOLVER.resolve(["sysmon", "splunk_windows"]))]


def kql_attempts(ls: SigmaLogSource) -> list[Attempt]:
    from sigma.pipelines.azuremonitor import azure_monitor_pipeline
    from sigma.pipelines.microsoft365defender import microsoft_365_defender_pipeline

    if ls.product == "windows" and ls.service == "security":
        return [Attempt(_mapping("sec", {"Provider_Name": "EventSourceName"})
                        + azure_monitor_pipeline(query_table="SecurityEvent"))]
    if ls.product == "windows" and ls.service == "system":
        return [Attempt(_mapping("sys", {"Provider_Name": "Source", "ImagePath": "EventData"})
                        + azure_monitor_pipeline(query_table="Event"))]
    if ls.product == "aws":
        return [Attempt(_mapping("aws", {"eventSource": "EventSource", "eventName": "EventName"}),
                        wrap=lambda q: f"AWSCloudTrail\n| where {q}")]
    return [Attempt(microsoft_365_defender_pipeline())]


def qradar_attempts(ls: SigmaLogSource) -> list[Attempt]:
    return [Attempt(RESOLVER.resolve(["qradar-aql-fields"])),
            Attempt(RESOLVER.resolve(["qradar-aql-payload"]), "payload search fallback (unmapped fields)")]


def ecs_attempts(ls: SigmaLogSource) -> list[Attempt]:
    return [Attempt(RESOLVER.resolve(["ecs_windows"]) if ls.product == "windows" else None)]


TARGETS = [
    Target("splunk", "Splunk SPL", "Splunk", "splunk", "spl", splunk_attempts),
    Target("sentinel", "Microsoft Sentinel / Defender XDR (KQL)", "Sentinel", "kusto", "kql", kql_attempts),
    Target("qradar", "IBM QRadar AQL", "QRadar", "q_radar_aql", "aql", qradar_attempts),
    Target("elastic", "Elastic / OpenSearch / Wazuh Indexer (Lucene)", "Elastic", "lucene", "lucene", ecs_attempts),
    Target("esql", "Elastic ES|QL", "ES|QL", "esql", "esql", ecs_attempts),
]


def convert_rule(path: Path, target: Target) -> tuple[str | None, str]:
    text = path.read_text(encoding="utf-8")
    ls = SigmaLogSource.from_dict(load_yaml(path)["logsource"])
    last_error = ""
    for attempt in target.attempts(ls):
        try:
            backend = PLUGINS.backends[target.backend](processing_pipeline=attempt.pipeline)
            queries = backend.convert(SigmaCollection.from_yaml(text))
            return "\n".join(attempt.wrap(q) for q in queries), attempt.note
        except Exception as exc:  # backend-specific errors: record and try the next strategy
            last_error = str(exc).splitlines()[0][:160]
    return None, last_error


def main() -> int:
    manifest: dict = {"targets": {t.key: {"label": t.label, "short": t.short} for t in TARGETS}, "rules": {}}
    for target in TARGETS:
        shutil.rmtree(QUERIES_DIR / target.key, ignore_errors=True)
        (QUERIES_DIR / target.key).mkdir(parents=True)
    for path in rule_files():
        entry = manifest["rules"].setdefault(path.stem, {"path": rel(path), "results": {}})
        for target in TARGETS:
            query, note = convert_rule(path, target)
            if query is None:
                entry["results"][target.key] = {"status": "unsupported", "reason": note}
                continue
            out = QUERIES_DIR / target.key / f"{path.stem}.{target.ext}"
            out.write_text(query.rstrip() + "\n", encoding="utf-8")
            entry["results"][target.key] = {"status": "ok", "file": rel(out), **({"note": note} if note else {})}
    (QUERIES_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    total = len(manifest["rules"]) * len(TARGETS)
    ok = sum(r["status"] == "ok" for e in manifest["rules"].values() for r in e["results"].values())
    print(f"converted {ok}/{total} rule-target pairs into {rel(QUERIES_DIR)}/")
    for name, e in manifest["rules"].items():
        for t, r in e["results"].items():
            if r["status"] != "ok":
                print(f"  - {name} -> {t}: {r['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
