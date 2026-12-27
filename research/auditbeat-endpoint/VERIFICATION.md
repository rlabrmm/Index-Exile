# Verification, test commands and rollback — Auditbeat / Linux ESCU

[Research overview](README.md) · [ESCU compatibility study](ESCU-COMPATIBILITY.md) · [Field coverage](FIELD-COVERAGE.md)

All tests are read-only. No detection is enabled or executed with alert actions, no audit rule is modified, and `Linux_Auditd` remains the independent main release. Keep credentials session-only: never place them in command lines, logs, Git or memory.

## 1. Offline replay (clean, no credentials)

The offline evaluator validates fixture schema (totals, duplicate classes, malformed dependencies), evaluates synthetic rules with the same engine used for real normalized dependencies, and exits non-zero on failure.

```bash
python3 tests/offline_field_audit.py --out results/offline-fixtures.json
python3 tests/offline_field_audit.py --real-matrix <private-compat_final.json> --out /tmp/offline-real.json
python3 tests/live_readonly_check.py --self-test --out results/live-self-test.json
```

Expected: `PASS fixtures 13/13 schema_errors=0`, real-matrix counts `lost_matches:148, not_compatible_as_written:116, windows_only_values:2, compatible_with_context_loss:1` (when private matrix is supplied), and live self-test `PASS` with exit paths `0,1,2`.

Fixtures carry numerator/denominator/scope/action/evidence ID. Whole-window `Processes.process_guid` is `13/3558` and `Processes.process_hash` is `12/3558` (partial, not safe for BY/grouping). Literal `unknown` is tracked separately from missing.

## 2. Opt-in live read-only runner (verified TLS only)

Prompts for the password with `getpass`; never stores credentials. Requires HTTPS and verified TLS (no insecure fallback). Applies `index=linux sourcetype=ixe:auditbeat` to every primary raw and model probe, includes a separate `index=main` leakage check, validates response completeness, and rejects zero baseline / empty positive controls.

```bash
python3 tests/live_readonly_check.py --user <user> --base https://<splunk-mgmt>:8089 \
  --start 1798286143 --end 1798286178 --window 900 --max-events 20000 \
  --out results/live-readonly-window.json
```

Exit codes: `0` all requested checks passed, `1` assertion/check failure, `2` blocked/incomplete execution. A reproduced historical defect is not a remediation pass.

## 3. Required sanitized outputs

`results/` contains `manifest.json`, `rules.csv` (267 anonymized rule rows), `dependencies.csv` (3255 rule-field edges), `fields.csv` (318 unique fields), `checks.json`, `benchmark.csv`, and `schema.json`. Regenerate totals from these files; do not publish empty tables as results. Proprietary SPL, host identifiers, raw events and credentials are excluded.

## 4. Acceptance / rollback

Acceptance (tested scope only): offline fixture pass, live runner self-test pass, verified-TLS live probes pass with matching `summariesonly=false/true` counts, no `index=main` leakage, positive BY control > 0, full-BY/isolated zero-field probes 0, no fabricated values. Any missing mandatory live evidence means overall **INCOMPLETE**.

Rollback: stop Auditbeat, restore previous auditbeat.yml/enablement, restore UF outputs and remove new input, restart UF, restore prior Enterprise input states and remove new app, restart Enterprise. Remove rotation policy and retain spool until reconciled. Never flush audit rules, weaken controls, reboot for a test, or override audit immutability.
