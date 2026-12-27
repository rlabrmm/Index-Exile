# Verification, test commands and rollback — Auditbeat / Linux ESCU (v3)

[Research overview](README.md) · [ESCU compatibility study](ESCU-COMPATIBILITY.md) · [Field coverage](FIELD-COVERAGE.md)

All tests are read-only. No detection is enabled or executed with alert actions, no audit rule is modified, no production/lab configuration is changed, and `Linux_Auditd` remains the independent main release. Keep credentials session-only: never place them in command lines, logs, Git or repository artifacts. Private SPL, raw events, rule literals and stable rule IDs stay outside Git; rule IDs in reports are salted by name-derived hashes in `rule_input.v1.json`/`predictions.v1.json` and `private_rule_id_map.json` is stored outside the repository.

## 1. Offline replay and independence (no credentials)

```bash
# Optional private original inputs; output is a sanitized, versioned allowlist.
python3 tests/build_rule_input.py \
  --saved-searches <private-originals.json> \
  --dependency-matrix <private-matrix.json> \
  --knowledge <private-macros.json>

# Rebuild canonical measurement table from verified baseline + private probe aggregates.
python3 tests/build_measurements.py --canonical-probes <private-canonical-probes.json>

# Gate 1: independent evaluator. Banned historical keys/verdicts/labels are rejected.
python3 tests/offline_field_audit.py --self-test --out results/gate1-self-test.json
python3 tests/offline_field_audit.py

# Gate 2: reports and corruption checks (private compat only feeds verdict-diff.csv).
python3 tests/build_reports.py --private-compat <private-compat_final.json> \
  --out-corruption <out-corruption.json>
python3 tests/build_reports.py --verify
```

Expected: Gate 1 `GATE1_SELF_TEST PASS checks 22 failed []`; predictions frozen at `263` rules with `input_fingerprint` and `coverage_fingerprint`, `observed_event_loss_included=false`; Gate 2 `REPORTS OK` and `VERIFY PASS errors 0 corruption PASS failed []`. The evaluator never reads historical verdicts, issue lists, prior counts or reduced verdict CSVs; roles and operator classes are parsed independently from original SPL (`WHERE` vs `BY`) and matrix candidates are only used as the field universe.

Gate 1 self-test covers strip/shuffle/invert label invariance, controlled predicate and distribution changes, OR branches, negation, missing versus literal `unknown`, partial BY collapse, multivalue presence, unsupported join/union/transaction syntax, malformed/duplicate/missing dependency inputs, empty input, and byte-identical deterministic import-to-report replay.

Gate 2 validator checks unique keys, referential integrity, reverse field rule counts, cohort totals, exclusive measurement categories, forbidden ambiguous scope qualifiers, frozen fingerprints, manifest checksums and empty-success/invalid-success rejection; corruption tests deliberately mutate each invariant and require rejection.

## 2. Opt-in live read-only runner (verified TLS only)

Prompts for the password with `getpass` (or reads a session-only line on non-TTY stdin); never stores credentials. Requires HTTPS with an explicit CA PEM and certificate CN; uses OpenSSL `s_client -CAfile ... -partial_chain -verify_return_error -verify_hostname <cn> -servername <cn>`. `-partial_chain` is required because the lab's legacy Splunk CA lacks X.509v3 basicConstraints; signature chain, validity and hostname verification remain enforced and there is **no insecure fallback**. Optional `--pinned-cert-sha256` pins the leaf certificate.

`--mode baseline|acceptance` is mandatory with exactly one `--expect` profile. Baseline assertions are never inherited as acceptance expectations; acceptance profiles require independent ground truth (`run_id`, `marker`, `target_commands`, expected IDs or salted ID hashes/count, expected process/filesystem/reduced/fillnull counts, exclusions). Every exit persists a sanitized structured result (exit `0` requested mode passes / baseline defect reproduced, `1` assertion failure, `2` blocked/incomplete). `mock_only=true` self-test results never count as live evidence.

```bash
# Mocked runner self-test (never live evidence).
printf 'unused\n' | python3 tests/live_readonly_check.py --mode baseline --self-test \
  --expect /dev/null --base https://127.0.0.1:8089 --ca-pem /dev/null --tls-cn unused \
  --out results/live-self-test.json

# Real verified-TLS baseline reproduction (prompts for password interactively).
python3 tests/live_readonly_check.py --mode baseline \
  --expect results/profiles/baseline-20261226.json \
  --base https://<splunk-mgmt>:8089 --ca-pem <trusted-ca.pem> \
  --tls-cn <cert-cn> --out results/live-baseline-20261226.json --timeout 90

# Real verified-TLS acceptance (independent ground truth, marker-scoped).
python3 tests/live_readonly_check.py --mode acceptance \
  --expect results/profiles/acceptance-20261227-full.json \
  --base https://<splunk-mgmt>:8089 --ca-pem <trusted-ca.pem> \
  --tls-cn <cert-cn> --out results/live-acceptance-20261227-full.json --timeout 90
```

Measured results on 2026-12-27:

- Baseline: `status=baseline_defect_reproduced`, exit `0`, 49 assertions, `mock_only=false`; historical window `13256` raw, `3558/3558` Processes raw/summary, `2031/2031` Filesystem raw/summary, minimal BY `2501` groups/events, full BY without fillnull `0` groups, with `fillnull_value=null` `2501` groups, `index=main` leakage `0`.
- Acceptance: `status=failed`, exit `1`, 20 assertions, `mock_only=false`; marker-scoped independent ground truth `2500` target commands; indexed target events `2487` (also reduced BY `2487`, full BY with fillnull `2487`), Filesystem marker `0`, main leakage `0`, `failed_execve_scaffolding_events=9957`, `other_source_control.auditd=0`; 13 unique auditd serials absent from spool and index. This is a real observed collector loss; it is reported, not tuned away.

## 3. Required sanitized outputs

`results/` contains `manifest.json`, `rules.csv`, `dependencies.csv`, `fields.csv`, `verdict-diff.csv`, `checks.json`, `benchmark.csv`, `benchmark.json`, `schema.json`, `rule_input.v1.json`, `measurements.v1.json`, `predictions.v1.json`, `gate1-self-test.json`, `live-baseline-20261226.json`, `live-acceptance-20261227-full.json`, `live-self-test.json`, `mapping-alternatives-20261227.json`, and `profiles/`. Regenerate totals from these files; do not publish empty tables as results. Proprietary SPL, host identifiers, raw events and credentials are excluded.

## 4. Acceptance / rollback

Acceptance (tested scope only) requires: (1) offline evaluator/validator tests and corruption tests pass; (2) inventory predictions frozen independently; (3) verified-TLS baseline reproduces the defect but is not acceptance; (4) verified-TLS acceptance profile with independent ground truth matches process counts, reduced BY groups, reviewed full BY fillnull fidelity and negative controls with zero observed event loss; (5) mapping changes are evidence-backed, applied only to reviewed local copies, and verified by search-time equivalent `eval`; (6) `Linux_Auditd` main release unchanged; (7) no detection enabled/modified and no alert action fired; (8) benchmark metrics carry units/denominators or are explicitly `blocked`/unavailable, never estimated.

Current v3 result: checks 1–3, 5, 6 and 7 pass; check 4 **fails** due to observed 13/2500 event loss; check 8 is `PARTIAL_BLOCKED` (lag, CPU/RSS, queue, disk, raw-byte proxy, representative search latencies and on-disk acceleration summary bytes measured; actual license accounting, isolated Linux_Auditd CPU/RAM, repeat index-lag, per-run acceleration cost attribution and steady-state blocked). Overall status is not silently promoted to PASS.

**Rollback (if any reviewed local configuration is ever deployed under separate authorization):** stop Auditbeat, restore previous `auditbeat.yml`/enablement, restore UF outputs and remove the new input, restart UF, restore prior Enterprise input states and remove the new app, restart Enterprise. Remove rotation policy and retain the spool until reconciled. Never flush audit rules, weaken controls, reboot for a test, or override audit immutability. V3 itself changed no host configuration; only reviewed local repository copies were updated.
