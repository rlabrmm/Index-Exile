# Linux_Auditd_Compat single-root model — ESCU compatibility (2.0.0)

Decision: **READY** on tested package bytes 2.0.0 (2026-12-28; no production deployment).
Start with [PRODUCTION-QUALIFICATION.md](PRODUCTION-QUALIFICATION.md) for the final gate evidence and
[RUNNER.md](RUNNER.md) for reproducible commands. Package artifacts are in `dist/`.

## What this is

A single-root BaseEvent data model `Linux_Auditd_Compat.Auditd` with one root and record-type predicates
(`Auditd.type`/`audit_type`) replacing the published 45-object `Linux_Auditd` child-dataset model, plus a
scoped search-time extraction app `TA_ixe_compat` 2.0.0 and separately mergeable ESCU `[linux_auditd]`
macro override. Native auditd only; no Auditbeat/Endpoint dependency.

- Model: 130 declared fields, constraint `index=linux (sourcetype=linux_audit OR sourcetype=auditd)`.
- v2 field additions: `msg`, `SYSCALL`, `UID`, `AUID`, `a4`-`a8` (resolved all required ESCU fields).
- TA props/transforms unchanged from 1.0.0 (preserves vendor defaults); app version 2.0.0.
- Package: `dist/TA_ixe_compat-2.0.0.tgz` sha256 `e5d654a8...becb9a2`;
  `dist/Linux_Auditd_ESCompatibility_2.0.0.tar.gz` sha256 `5e116616...00e5504`.

## Evidence summary

- Scope: 72 direct Linux auditd rules + 1 shared branch applicable; 1 indirect cross-source Risk rule
  excluded with reason; 1266 Windows-only + 17 owner-disabled Risk rules excluded with IDs in
  `exclusions.csv`; 0 drift vs `matrix.csv`.
- Fixtures: 73/73 rules, 240/240 branch cases passed (88 positive, 73 near-miss, 73 missing-input,
  6 boundary); original read-only SPL vs model equivalent identical.
- Live capture/parity (`live-20261227T174500Z`): 3851 records across host rotated audit logs, indexed raw,
  model search, `tstats summariesonly=false`, `tstats summariesonly=true` — 0 identity/field differences;
  18 tagged marker records; summary finalized after bounded wait.
- Load (`load-20261228T185000Z`, final budgets v3): all 5 stages, 2841 records, 0 loss/duplicates,
  summary lag 150.9s, restart recovery 3.268s; prior failed/aborted attempts preserved in `reports/`.
- Package lab (`pkgtest-final-20261228T191000Z`): fresh install, ownership/ACL, btool, visibility,
  least-privilege `ess_analyst` read + write denied, simulated legacy migration, reinstall, rollback and
  baseline restoration passed; independent restore `restore-final-20261228T193000Z` passed.

## Documentation

- [PRODUCTION-QUALIFICATION.md](PRODUCTION-QUALIFICATION.md) — final gate report and evidence
- [RUNNER.md](RUNNER.md) — offline/live/verify/build/restore commands and safety
- [MIGRATION.md](MIGRATION.md) — legacy Linux_Auditd mapping and simulated migration results
- [COVERAGE.md](COVERAGE.md) — scope, field contract and branch fixture coverage
- [DEPLOYMENT.md](DEPLOYMENT.md) / [ROLLBACK.md](ROLLBACK.md) — install destinations, ACLs, rollback/restoration
- [MONITORING.md](MONITORING.md) / [SIZING.md](SIZING.md) — signals, budgets and observed lab values
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) / [KNOWN-GAPS.md](KNOWN-GAPS.md) / [LIMITATIONS.md](LIMITATIONS.md)
- [RELEASE-NOTES.md](RELEASE-NOTES.md) / [CHANGELOG.md](CHANGELOG.md)
- [COMPATIBILITY.md](COMPATIBILITY.md), [LIVE-VALIDATION.md](LIVE-VALIDATION.md) — historical baseline notes

Sensitive lab snapshots/private evidence remain in restricted private qualification storage (not included in public artifacts); package contains no
credentials, host keys, raw events, private evidence, internal paths or vendor ESCU SPL.
