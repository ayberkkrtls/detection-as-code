<div align="center">

# 🛡️ Detection-as-Code

### Multi-SIEM detection engineering pipeline built on Sigma

Write a detection **once**, unit-test it against real attack telemetry, map it to **MITRE ATT&CK**,
and ship it automatically as **Splunk SPL, Microsoft Sentinel KQL, IBM QRadar AQL and Elastic** queries.

[![CI](https://github.com/ayberkkrtls/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/ayberkkrtls/detection-as-code/actions/workflows/ci.yml)
![Rules](https://img.shields.io/badge/rules-16-blue)
![ATT&CK](https://img.shields.io/badge/ATT%26CK%20techniques-20-red)
![Sigma](https://img.shields.io/badge/format-Sigma-8A2BE2)
![SIEMs](https://img.shields.io/badge/SIEM-Splunk%20%7C%20Sentinel%20%7C%20QRadar%20%7C%20Elastic-success)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

</div>

---

## Why this repository exists

In most SOCs detections live inside the SIEM UI: no version history, no peer review, no tests,
and every platform migration means rewriting hundreds of searches by hand. This repository treats
detections like software:

| Practice | How it is implemented here |
|---|---|
| **Vendor-neutral source of truth** | Every detection is a [Sigma](https://sigmahq.io) rule under [`rules/`](rules) |
| **Unit tests for detections** | Each rule ships with true-positive and true-negative events in [`tests/samples/`](tests/samples); CI fails if a rule misses an attack or fires on benign activity |
| **Quality gate** | [`tools/lint.py`](tools/lint.py) enforces UUIDs, naming, severity, references, false-positive notes and ATT&CK tagging |
| **Multi-SIEM delivery** | [`tools/convert.py`](tools/convert.py) compiles every rule with pySigma into [`queries/`](queries) for 5 query languages |
| **Coverage as code** | [`tools/coverage.py`](tools/coverage.py) produces an [ATT&CK coverage report](docs/COVERAGE.md) and a [Navigator layer](docs/attack-navigator-layer.json) |
| **CI/CD** | [GitHub Actions](.github/workflows/ci.yml) runs the whole pipeline on every push and pull request and blocks stale generated files |

## Pipeline

```mermaid
flowchart LR
    A[Sigma rule<br/>rules/*.yml] --> B{lint.py<br/>quality gate}
    B --> C{pytest<br/>TP / TN samples}
    C --> D[convert.py<br/>pySigma]
    D --> S[Splunk SPL]
    D --> K[Sentinel / Defender KQL]
    D --> Q[QRadar AQL]
    D --> E[Elastic Lucene / ES&#124;QL]
    C --> F[coverage.py]
    F --> G[COVERAGE.md]
    F --> H[ATT&CK Navigator layer]
```

## One rule → four SIEMs

[`win_security_kerberoasting_rc4.yml`](rules/windows/security/win_security_kerberoasting_rc4.yml) compiles to:

<details open>
<summary><b>Splunk SPL</b></summary>

```spl
source="WinEventLog:Security" EventCode=4769 TicketEncryptionType="0x17" Status="0x0" NOT (ServiceName IN ("*$", "krbtgt"))
```
</details>

<details>
<summary><b>Microsoft Sentinel KQL</b></summary>

```kql
SecurityEvent
| where (EventID == 4769 and TicketEncryptionType =~ "0x17" and Status =~ "0x0") and (not((ServiceName in~ ("krbtgt") or ServiceName endswith "$")))
```
</details>

<details>
<summary><b>IBM QRadar AQL</b></summary>

```sql
SELECT * FROM events WHERE devicetype=12 AND ("Event ID"=4769 AND "Ticket Encryption Type"='0x17' AND Status='0x0') AND (NOT((LOWER("Service Name") LIKE '%$' OR "Service Name"='krbtgt')))
```
</details>

<details>
<summary><b>Elastic (Lucene, ECS)</b></summary>

```text
winlog.channel:Security AND ((event.code:4769 AND winlog.event_data.TicketEncryptionType:0x17 AND winlog.event_data.Status:0x0) AND (NOT (service.name:(*$ OR krbtgt))))
```
</details>

## Detection catalogue

<!-- RULES:START -->
| Tactic | Rule | ATT&CK | Level |
|---|---|---|---|
| Initial Access | [Office Application Spawning Shell or LOLBin](rules/windows/process_creation/win_proc_office_spawn_shell.yml) | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | 🟧 high |
| Execution | [Linux Reverse Shell Command](rules/linux/process_creation/lnx_proc_reverse_shell.yml) | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | 🟧 high |
| Execution | [Remote Execution via PsExec-like Service](rules/windows/process_creation/win_proc_psexec_remote_execution.yml) | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | 🟨 medium |
| Execution | [Scheduled Task Created with Suspicious Command or Location](rules/windows/process_creation/win_proc_schtasks_suspicious_create.yml) | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | 🟨 medium |
| Execution | [Suspicious PowerShell Encoded Command](rules/windows/process_creation/win_proc_powershell_encoded_command.yml) | [T1027](https://attack.mitre.org/techniques/T1027/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | 🟧 high |
| Persistence | [Account Added to Local Administrators Group](rules/windows/security/win_security_member_added_local_admins.yml) | [T1098](https://attack.mitre.org/techniques/T1098/) | 🟨 medium |
| Persistence | [Suspicious Service Installation](rules/windows/system/win_system_suspicious_service_install.yml) | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | 🟧 high |
| Defense Evasion | [AWS CloudTrail Logging Disabled or Deleted](rules/cloud/aws/aws_cloudtrail_logging_disabled.yml) | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) | 🟧 high |
| Defense Evasion | [Microsoft Defender Tampering via PowerShell](rules/windows/process_creation/win_proc_defender_tampering_powershell.yml) | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | 🟧 high |
| Defense Evasion | [Windows Security Audit Log Cleared](rules/windows/security/win_security_audit_log_cleared.yml) | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | 🟧 high |
| Credential Access | [Potential Kerberoasting - RC4 Service Ticket Request](rules/windows/security/win_security_kerberoasting_rc4.yml) | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | 🟨 medium |
| Credential Access | [Suspicious LSASS Process Memory Access](rules/windows/process_access/win_proc_access_lsass_memory.yml) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 🟧 high |
| Discovery | [Privileged Domain Group Enumeration via Net.exe](rules/windows/process_creation/win_proc_net_privileged_group_recon.yml) | [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | 🟨 medium |
| Command and Control | [File Download via Certutil](rules/windows/process_creation/win_proc_certutil_download.yml) | [T1105](https://attack.mitre.org/techniques/T1105/) | 🟧 high |
| Exfiltration | [Data Exfiltration to Cloud Storage via Rclone](rules/windows/process_creation/win_proc_rclone_exfiltration.yml) | [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | 🟧 high |
| Impact | [Shadow Copy or Backup Catalog Deletion](rules/windows/process_creation/win_proc_inhibit_system_recovery.yml) | [T1490](https://attack.mitre.org/techniques/T1490/) | 🟧 high |
<!-- RULES:END -->

Full tactic-by-tactic breakdown and the per-SIEM conversion matrix: **[docs/COVERAGE.md](docs/COVERAGE.md)**.

## Supported platforms

| Target | Backend / pipeline | Output |
|---|---|---|
| Splunk Enterprise / ES | `splunk` + `sysmon`, `splunk_windows` | [`queries/splunk`](queries/splunk) |
| Microsoft Sentinel / Defender XDR | `kusto` + `SecurityEvent`, `Event`, `AWSCloudTrail`, XDR tables | [`queries/sentinel`](queries/sentinel) |
| IBM QRadar | `q_radar_aql` + field mapping, payload fallback | [`queries/qradar`](queries/qradar) |
| Elastic Security / OpenSearch / Wazuh indexer | `lucene` + `ecs_windows` | [`queries/elastic`](queries/elastic) |
| Elastic ES&#124;QL | `esql` + `ecs_windows` | [`queries/esql`](queries/esql) |

## Repository layout

```text
rules/                 Sigma rules, grouped by product / log source
tests/samples/         True-positive & true-negative events per rule (same file name)
tests/test_rules.py    Detection unit tests (pytest)
tools/lint.py          Rule quality gate
tools/sigma_eval.py    Lightweight Sigma evaluator used by the tests
tools/convert.py       Multi-SIEM compiler (pySigma)
tools/coverage.py      ATT&CK coverage report + Navigator layer + README table
queries/               Generated queries per SIEM + manifest.json   (do not edit)
docs/                  Generated coverage artefacts                 (do not edit)
templates/             Starting point for new rules and samples
```

## Quick start

```bash
git clone https://github.com/ayberkkrtls/detection-as-code.git
cd detection-as-code
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
make all        # lint → test → convert → coverage
```

## Adding a detection

1. Copy [`templates/rule.yml`](templates/rule.yml) to `rules/<product>/<logsource>/<prefix>_<name>.yml` and generate a fresh UUIDv4 for `id`.
2. Copy [`templates/samples.yml`](templates/samples.yml) to `tests/samples/<same file name>` and add at least one attack event and one benign look-alike.
3. Run `make all`. Lint and tests must pass; queries and coverage are regenerated.
4. Commit the rule, samples and the regenerated `queries/` + `docs/`, then open a pull request.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full rule style guide.

## Roadmap

- [ ] Sigma correlation rules (brute force, password spraying, impossible travel)
- [ ] Automated deployment to Splunk / Sentinel via their REST APIs
- [ ] Replay of real EVTX samples (e.g. from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)) in CI
- [ ] Atomic Red Team test IDs linked to each rule
- [ ] Linux auditd and Microsoft Entra ID sign-in detections

## Author

**@ayberkkrtls** - SIEM & Detection Engineering · [GitHub](https://github.com/ayberkkrtls)

If this repository helps your SOC, a ⭐ is appreciated. Issues and pull requests are welcome.
