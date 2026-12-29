# Changelog — standalone Linux Auditd qualification

## 2.0.1 (2026-12-29) — v4 remediation / requalification

- **Safe recovery before live work**: added `safe_lab.py` journaled allowlisted transaction engine
  (host/run-bound snapshot manifest, backup hash validation, path escape/symlink rejection, expected
  post-state, atomic writes, per-stanza shared-config edits, drift detection, resumable/idempotent
  rollback, exact owned cleanup). `restore_lab.py` now defaults to read-only plan and requires an
  existing explicit `--run-id`, `--apply` and `--lab-opt-in`; legacy blanket rm/wildcard/chown -R/
  forced `auditctl -e 0` restore removed. Live `package_lab_test.py`, `live_capture.py`, `load_test.py`,
  `run_rule_fixtures.py`, `lab_candidate.py` use the same safe model.
- **Audit state guard**: added `audit_state.py`; captures initial state/rules/pid/immutable, requires
  explicit authorization for temporary enablement from state 0, observes states 1/2 without toggling,
  never alters immutable mode, restores only captured state changed by the run, refuses forced off on
  concurrent drift. Live/load final states returned to enabled 0/lost 0/backlog 0/rules hash unchanged.
- **False-READY prevention**: rewrote `verify_evidence.py` with fixed artifact-role inventory per gate
  independent of submitted lists, recomputed inner outcomes, phase run/candidate config/package hash
  binding, duplicate/stale/mock/mismatch rejection (even with refreshed file hashes), shared offline
  computed decision for verify/report, and 22 mutation tests on known control bundle
  (`tests/control_bundle/`, `make_control_bundle.py`). Empty file lists for package_lab and
  negative_verifier with PASS flags fail nonzero with specific role reasons.
- **Independent detection oracle**: `build_rule_fixtures.py` emits machine-checkable rule-specific
  expected values/aggregates from fixture inputs before searches (`fixtures/rule_expected_oracle.json`,
  `cases.csv.expected_result`), replacing descriptive `expected_identity` strings; `run_rule_fixtures.py`
  compares original and model independently to frozen oracle and to each other with row/value/aggregate/
  null/boundary checks and order independence; isolated REST/index/token/model/temp rollback verified.
- **Package 2.0.1**: TA app.conf 2.0.1; archive embeds fixed `PACKAGE_CANDIDATE` marker (authoritative
  decision external) so final decision updates cannot mutate qualified bytes. Two clean builds identical:
  TA `b5ab9e0f...589a1e10c`, full `901632f7...6b987e4710`.
- **Fresh qualification on exact 2.0.1 archives** (not reused 2.0.0): fixtures `fixtures-2.0.1-r4`
  73/73 rules 240/240 cases + independent oracle; live `live-2.0.1-r3` 3445 records, 15 markers,
  0 diffs, summary finalized 135.7s; load `load-2.0.1-r4` 5/5 stages 4271 records, 0 loss/dups, p95 ≤2.56s,
  p99 ≤2.68s, restart recovery 6.007s, summary 133.1s; package lab `pkgtest-2.0.1-candidate3` all 46
  checks + restore verification; final baseline state restored with host NOT OPERATIONAL (enabled 0).
- Added `/auth` offline tests (`workspace/tests/test_v4_safe_recovery.py`, `test_v4_verifier.py`), docs
  `PREFLIGHT.md`, `RECOVERY.md`, updated RUNNER/ROLLBACK/DEPLOYMENT/qualification report; preserved
  2.0.0 report as `HISTORY-2.0.0.md` and private archive.
- Decision: **READY** on tested bytes 2.0.1 (no production deployment, commit or push).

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
