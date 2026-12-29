# Linux_Auditd_Compat single-root model — ESCU compatibility (2.0.1)

Decision: **READY** on tested package bytes 2.0.1 (2026-12-29; no production deployment). Prior 2.0.0
decision/evidence is preserved in [HISTORY-2.0.0.md](HISTORY-2.0.0.md); it does not qualify 2.0.1.

Start with [PREFLIGHT.md](PREFLIGHT.md), [RECOVERY.md](RECOVERY.md),
[PRODUCTION-QUALIFICATION.md](PRODUCTION-QUALIFICATION.md) and [RUNNER.md](RUNNER.md). Package
artifacts are in `dist/`. Sensitive lab snapshots/evidence remain in ignored `private ignored storage/`.

## What this is

A single-root BaseEvent data model `Linux_Auditd_Compat.Auditd` with one root and record-type predicates
(`Auditd.type`/`audit_type`) replacing the published 45-object `Linux_Auditd` child-dataset model, plus a
scoped search-time extraction app `TA_ixe_compat` 2.0.1 and separately mergeable ESCU `[linux_auditd]`
macro override. Native auditd only; no Auditbeat/Endpoint/Risk enablement dependency.

- Model: 130 declared fields, constraint `index=linux (sourcetype=linux_audit OR sourcetype=auditd)`.
- Field additions `msg`, `SYSCALL`, `UID`, `AUID`, `a4`-`a8` resolved all required in-scope ESCU fields.
- TA props/transforms unchanged from 1.0.0 (preserves vendor defaults); app version 2.0.1.
- Package: `dist/TA_ixe_compat-2.0.1.tgz` sha256 `b5ab9e0fb23b17da8b5e12a81953e47b60fd04a4300aa10fc32be9f589a1e10c`;
  `dist/Linux_Auditd_ESCompatibility_2.0.1.tar.gz` sha256 `901632f7f9de1f63afb68860a5c23841b874d8bf5f1a1de904a5266b987e4710`.
- Two clean builds byte-identical; package embeds a fixed `PACKAGE_CANDIDATE` marker; authoritative
  decision is external `standalone-auditd/decision.json` + `evidence-bundle.json`.

## v4 remediation highlights

- Safe journaled recovery first: plan-by-default `restore_lab.py`, host/run-bound validated snapshot
  manifest, hashed backups, path/symlink/escape guards, per-stanza shared-config edits, exact owned
  cleanup, drift detection, resumable/idempotent rollback; no blanket rm/wildcard/chown -R/forced
  `auditctl -e 0`. See [RECOVERY.md](RECOVERY.md).
- Audit state guard: initial state/rules/pid captured; state 0 requires explicit temporary enablement
  authorization; states 1/2 observed only; never alters immutable; concurrent drift refuses forced off.
- Evidence verifier: fixed artifact-role inventory per gate independent of submitted lists, recomputed
  inner checks, candidate config/package hash binding, offline shared computed decision, 22 mutation
  tests on an independent known control bundle (`tests/control_bundle/`).
- Independent frozen detection oracle: rule-specific expected values + exact aggregates derived from
  fixture inputs before searches; original/model each checked against oracle and each other; no
  descriptive marker fields.

## Evidence summary (2.0.1)

- Scope: 72 direct Linux auditd rules + 1 shared branch (`9b468f504e1d`); 1 indirect cross-source Risk
  rule `14e85a390ab7` excluded with reason; 1266 Windows-only, 17 owner-disabled Risk, 146 Linux
  other-source, 807 other excluded with IDs in `exclusions.csv`; 0 drift vs matrix.
- Fixtures: `fixtures-2.0.1-r4` — 73/73 rules, 240/240 cases (88 positive, 73 near-miss, 73 missing-input,
  6 boundary), original and model each 240/240 against frozen oracle and equal to each other.
- Live capture/parity: `live-2.0.1-r3`, closed window `[1798529265,1798529278)`, 3445 records, 15 marker
  records; host rotated logs/raw/model/`tstats false`/`tstats true` identical identity digest and fields;
  summary finalized lag 135.7s; state restored 0; main leak 0; duplicate sourcetype 0.
- Load: `load-2.0.1-r4` budgets v3 — all 5 stages (smoke/paced/bursts/sustained/restart_recovery),
  4271 records, 0 loss/duplicates, online p95 ≤2.56s/p99 ≤2.68s, restart recovery 6.007s, summary
  finalized 133.1s, temp journal cleanup verified (9 exact resources), audit final state unchanged.
- Package lab: `pkgtest-2.0.1-candidate3` on exact archives — fresh install 2.0.1, ownership/modes,
  btool, visibility, ACL/least privilege (`ess_analyst` read, admin write denied), simulated legacy
  migration, idempotent reinstall preserving unrelated stanza, journaled rollback and REST/sentinel
  verification, live baseline search/btool/audit checks all passed (`restore-verification.json`).
- Final lab state (`reports/final-state-2.0.1.json`): baseline files/model/ACL/btool/search restored;
  audit `enabled 0`, `lost 0`, `backlog 0`, rules hash unchanged; **host operational readiness = false**
  (restored disabled host is NOT OPERATIONAL; package qualification is separate).
- Negative verifier self-tests: 22/22 required IDs on known control bundle, independently re-run.

## Documentation

- [PREFLIGHT.md](PREFLIGHT.md) — read-only preflight + post-install canary; host readiness separation
- [RECOVERY.md](RECOVERY.md) — journal/snapshot recovery design and regression coverage
- [PRODUCTION-QUALIFICATION.md](PRODUCTION-QUALIFICATION.md) — gate evidence and remediation results
- [RUNNER.md](RUNNER.md) — reproducible commands and safety rules
- [DEPLOYMENT.md](DEPLOYMENT.md) / [ROLLBACK.md](ROLLBACK.md) — installation, ACLs, rollback/restore
- [MIGRATION.md](MIGRATION.md) / [COVERAGE.md](COVERAGE.md) — legacy mapping, scope/field/fixture coverage
- [MONITORING.md](MONITORING.md) / [SIZING.md](SIZING.md) — signals, observed lab values, budgets
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) / [KNOWN-GAPS.md](KNOWN-GAPS.md) / [LIMITATIONS.md](LIMITATIONS.md)
- [RELEASE-NOTES.md](RELEASE-NOTES.md) / [CHANGELOG.md](CHANGELOG.md) / [HISTORY-2.0.0.md](HISTORY-2.0.0.md)
- [COMPATIBILITY.md](COMPATIBILITY.md), [LIVE-VALIDATION.md](LIVE-VALIDATION.md) — historical baseline notes
