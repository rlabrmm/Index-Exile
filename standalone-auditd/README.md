# Standalone Linux Auditd development track (2.0.1)

Goal: qualify `Linux_Auditd_Compat.Auditd` as the single-root successor to the published
`Linux_Auditd` model, using native auditd collection through the existing universal forwarder.
Status: **READY** on tested package bytes `2.0.1` (2026-12-29; no production deployment performed).

Prior `2.0.0` decision/evidence is preserved as history (`../research/auditd-escu/HISTORY-2.0.0.md`
and private archive); it does not qualify 2.0.1. Package qualification is separate from current
host readiness: the lab host was restored to captured `enabled 0` and is **NOT OPERATIONAL** for
audit collection until preflight/authorized enablement/post-install canary in `PREFLIGHT.md`.

## Final package (two clean builds byte-identical)

| Artifact | SHA-256 |
| --- | --- |
| `TA_ixe_compat-2.0.1.tgz` | `b5ab9e0fb23b17da8b5e12a81953e47b60fd04a4300aa10fc32be9f589a1e10c` |
| `Linux_Auditd_ESCompatibility_2.0.1.tar.gz` | `901632f7f9de1f63afb68860a5c23841b874d8bf5f1a1de904a5266b987e4710` |
| `Linux_Auditd_ESCompatibility_2.0.1/SHA256SUMS` | `ccbe5958fc333a063b90463d33e0b6ee471c334fd51f0dee1cc96e05ffa959d5` |
| `Linux_Auditd_ESCompatibility_2.0.1/MANIFEST.json` | `4aa75d75df37142421a31cfdec985363c65e33a14fea18ab4887df3ad3bbc1a6` |

Archives are under `../research/auditd-escu/dist/` (ignored build output; rebuilt by
`build_package.py`; embed fixed `PACKAGE_CANDIDATE`, external decision authoritative). Model:
`Linux_Auditd_Compat` root `Auditd`, 1 object, 130 declared fields, constraint
`index=linux (sourcetype=linux_audit OR sourcetype=auditd)`. TA: `TA_ixe_compat` 2.0.1. ESCU macro
override `[linux_auditd]` separately mergeable.

## Pipeline

`/var/log/audit/audit.log*` -> universal forwarder (`index=linux`, `sourcetype=linux_audit`) ->
scoped `TA_ixe_compat` search-time extractions -> `Linux_Auditd_Compat.Auditd` -> reviewed searches /
accelerated summaries. No Auditbeat, Endpoint, Risk enablement or other collector dependency.

## v4 stage outputs

| Stage | Output | Result |
| --- | --- | --- |
| 1 Safe recovery | `safe_lab.py`, `audit_state.py`, plan-first `restore_lab.py`, `tests/control_bundle/`, `workspace/tests/test_v4_*.py` | Journaled allowlisted files/stanzas/REST/temp/audit state, host/run manifest/backup hash validation, drift rejection, resumable/idempotent rollback; legacy blanket restore removed; audit states 0/1/2 mock + real drift tests pass; 45 offline tests pass |
| 2 Scope/field | `scope.csv`, `exclusions.csv`, `migration.csv`, `field-contract.csv`, `evidence/field-values-audit.json` | 72 direct + 1 shared + 1 excluded Risk; fresh 2.0.1 live 3445-record parity: 47 presence + 12 distribution + raw/model null/blank counts match (blank a3 3/3, msg 3445); 0 mismatches |
| 3 Detection | `cases.csv`, `fixtures/rule_fixture_events.json`, `fixtures/rule_expected_oracle.json`, `evidence/fixtures-latest.json` | `fixtures-2.0.1-r4`: 73/73 rules, 240/240 cases (88/73/73/6); independent frozen oracle 240/240 original + 240/240 model; original/model equal 240/240; isolated cleanup verified |
| 4 Qualification | `reports/live-2.0.1-r3/`, `reports/load-2.0.1-r4/`, `reports/pkgtest-2.0.1-candidate3/`, `reports/final-state-2.0.1.json` | Live 3445 records/15 markers/summary 135.7s/restored 0; load 5/5 stages 4271 records/0 loss/summary 133.1s/recovery 6.007s; package exact archives fresh+ACL+btool+visibility+least-privilege+migration+reinstall+rollback+baseline; final baseline restored, host NOT OPERATIONAL (enabled 0) |
| 5 Delivery | `decision.json`, `evidence-bundle.json`, `../research/auditd-escu/dist/`, docs | READY on tested bytes; verifier fixed roles + 22/22 negative mutation tests; offline verify/report READY; docs/release notes/changelog/safe rollback/preflight updated; prior 2.0.0 preserved |

## Reproducible commands

Run from `Dev` workspace (credentials only from environment; never save secrets in files):

```sh
python3 research/auditd-escu/escu_runner.py --mode offline
python3 research/auditd-escu/escu_runner.py --mode build --twice
python3 research/auditd-escu/escu_runner.py --mode verify
python3 research/auditd-escu/escu_runner.py --mode report
# safe recovery: plan default then apply only with explicit existing run id + lab opt-in
python3 standalone-auditd/restore_lab.py --run-id <existing-run-id>
python3 standalone-auditd/restore_lab.py --run-id <existing-run-id> --apply --lab-opt-in --verify-live
# live requires --lab-opt-in; disabled initial state also requires --authorize-temporary-enable
python3 research/auditd-escu/escu_runner.py --mode live --lab-opt-in --authorize-temporary-enable --enable-seconds 7
python3 standalone-auditd/load_test.py --lab-opt-in --authorize-temporary-enable --run-id <load-run-id>
python3 standalone-auditd/run_rule_fixtures.py --lab-opt-in --workers 3 --timeout 120 --run-id <fixtures-run-id>
python3 standalone-auditd/package_lab_test.py --lab-opt-in --run-id <pkgtest-run-id>
python3 standalone-auditd/verify_evidence.py --self-test
```

Detailed commands and per-script interfaces are in [RUNNER.md](../research/auditd-escu/RUNNER.md).
Final decision and residual limitations: [decision.json](decision.json), [LIMITATIONS.md](LIMITATIONS.md).
Safety/preflight/recovery: [PREFLIGHT.md](../research/auditd-escu/PREFLIGHT.md),
[RECOVERY.md](../research/auditd-escu/RECOVERY.md).
Migration, coverage, monitoring and troubleshooting: [MIGRATION.md](MIGRATION.md), [COVERAGE.md](COVERAGE.md),
[MONITORING.md](MONITORING.md), [TROUBLESHOOTING.md](TROUBLESHOOTING.md), [CHANGELOG.md](CHANGELOG.md).

Sensitive evidence and raw lab snapshots remain in ignored `private ignored storage/` storage (never in public artifacts).
