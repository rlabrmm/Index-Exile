# Changelog — standalone Linux Auditd qualification

## 2.0.0 (2026-12-28)

- Model `Linux_Auditd_Compat` single root `Auditd` expanded from 121 to 130 declared fields:
  added `msg`, enriched uppercase `SYSCALL`, `UID`, `AUID`, and EXECVE arguments `a4`-`a8`.
- TA `TA_ixe_compat` bumped to 2.0.0 (props/transforms unchanged; app.conf version/description);
  macro override remains separately mergeable and preserves vendor defaults.
- Refreshed ESCU scope from effective lab configuration: 72 direct rules + 1 applicable shared branch;
  1 cross-source Risk dependency documented/excluded; 2236 non-applicable rules inventoried in exclusions.
- Added sanitized synthetic branch fixtures: 240 cases across 73 rules (88 positive, 73 near-miss,
  73 missing-input, 6 boundary); original vs model equivalence proved on isolated test index.
- Live closed-window parity: 3851 records across host rotated logs, raw, model, `tstats false/true`;
  0 identity differences; 12 field value distributions and 47 field presence counts matched.
- Deterministic package 2.0.0 with explicit installation map, manifest, checksums, decision snapshot.
- Added migratable legacy mapping (`migration.csv`), monitoring/troubleshooting/coverage/migration docs.
- Added reproducible runner modes `offline`, `live`, `verify`, `build`, `restore`, `report`;
  evidence bundle verifier with 8 negative self-tests; restore script.
- Lab validation: fresh install, ACLs, btool, search visibility, least-privilege (`ess_analyst` read,
  write denied), simulated migration, reinstall idempotence, rollback and baseline restoration passed.
- Bounded load testing final budgets v3 passed all five stages on tested package config:
  2841 records, 0 loss/duplicates, summary lag 150.9s, restart recovery 3.268s, queue drained.
  Prior unsuccessful attempts preserved.
- Decision: **READY** on tested bytes (no production deployment). Residual limitations in LIMITATIONS.md.
