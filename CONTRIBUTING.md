# Contributing

## Rule style guide

- **One behaviour per rule.** Prefer several precise rules over one broad rule.
- **File name**: `<prefix>_<logsource>_<behaviour>.yml` in lower snake case. Prefix by product: `win_`, `lnx_`, `mac_`, `aws_`, `azure_`, `gcp_`, `m365_`, `okta_`.
- **Selections** are named `selection_*`, exclusions `filter_main_*` (always-on) or `filter_optional_*` (environment specific).
- **Prefer `OriginalFileName` alongside `Image`** so renamed binaries are still caught.
- **ATT&CK**: tag at least one tactic (`attack.execution`) and one technique (`attack.t1059.001`). Add new technique names to `tools/attack_techniques.yml`.
- **False positives** must be realistic and actionable - say how to tune.
- **Level**: `critical` only for near-certain compromise, `high` for strong signals, `medium` for suspicious behaviour that needs context.
- **Status**: start as `experimental`, promote to `test` after a week in production without noisy alerts, then `stable`.

## Tests

Every rule needs a samples file in `tests/samples/` with the **same file name**:

- `true_positives`: events the rule must match (cover each `selection_*` branch).
- `true_negatives`: benign events that look similar and must **not** match (exercise your filters).

## Checklist before opening a PR

```bash
make all
git status   # commit rules, samples, queries/ and docs/
```
