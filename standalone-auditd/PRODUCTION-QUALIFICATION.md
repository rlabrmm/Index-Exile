# Production qualification — Standalone Linux Auditd / ESCU (2.0.1)

Date: 2026-12-29. Decision: **READY** on tested package bytes **2.0.1** (no production deployment
performed). Prior 2.0.0 decision/evidence is preserved in `HISTORY-2.0.0.md` and Git history; it
does not qualify 2.0.1. Start with `PREFLIGHT.md` and `RECOVERY.md` for safety/operational gates.

## Release identity

- Package: `Linux_Auditd_ESCompatibility_2.0.1`; model `Linux_Auditd_Compat.Auditd`, 1 root object,
  130 declared fields, constraint `index=linux (sourcetype=linux_audit OR sourcetype=auditd)`.
- TA: `TA_ixe_compat` 2.0.1 (props/transforms unchanged; app.conf version 2.0.1). Macro override
  `[linux_auditd]` remains separately mergeable; vendor defaults preserved.
- Two consecutive clean builds were byte-identical (builds.json `identical: true`):

| Artifact | SHA-256 |
| --- | --- |
| `dist/TA_ixe_compat-2.0.1.tgz` | `b5ab9e0fb23b17da8b5e12a81953e47b60fd04a4300aa10fc32be9f589a1e10c` |
| `dist/Linux_Auditd_ESCompatibility_2.0.1.tar.gz` | `901632f7f9de1f63afb68860a5c23841b874d8bf5f1a1de904a5266b987e4710` |
| `dist/Linux_Auditd_ESCompatibility_2.0.1/SHA256SUMS` | `ccbe5958fc333a063b90463d33e0b6ee471c334fd51f0dee1cc96e05ffa959d5` |
| `dist/Linux_Auditd_ESCompatibility_2.0.1/MANIFEST.json` | `4aa75d75df37142421a31cfdec985363c65e33a14fea18ab4887df3ad3bbc1a6` |

Package archives contain a fixed `PACKAGE_CANDIDATE` marker (not the external decision) so final
release-decision updates cannot change qualified archive bytes. Authoritative decision:
`standalone-auditd/decision.json` + `evidence-bundle.json`. Secret/forbidden scan hits: 0.

## v4 remediation highlights

1. **Safe recovery first**: new journaled allowlisted transaction model (`safe_lab.py`), plan-first
   `restore_lab.py`, per-stanza shared config management, path/symlink/backup/drift validation,
   idempotent/resumable rollback. Old blanket restore (rm -rf/wildcards/chown -R/auditctl -e 0) was
   removed/rejected. A real live mid-rollback failure (candidate2) was recovered safely by journal,
   then final package qualification candidate3 passed cleanly.
2. **Audit state safety**: `audit_state.py` captures initial state including immutable line/rules hash;
   state 0 requires explicit `--authorize-temporary-enable`; states 1/2 are observed without toggling;
   restore verifies no concurrent drift and never forces disabled state over drift. Live/load final
   states returned to captured `enabled 0`, `lost 0`, `backlog 0`, rules hash unchanged; immutable
   unlocked state unchanged.
3. **False-READY prevention**: `verify_evidence.py` enforces a fixed artifact-role inventory per gate
   independent of submitted file lists; recomputes outcomes from underlying checks; binds phase run IDs,
   candidate archive/config hashes, budgets, scope, windows; rejects duplicates/stale/mock/mismatched
   hashes even with refreshed file hashes; shares computed decision between verify/report (offline);
   22/22 mutation tests pass on a known control bundle. Empty file lists for package_lab/negative_verifier
   with PASS flags fail nonzero with specific `missing required artifact role` reasons.
4. **Independent detection oracle**: `build_rule_fixtures.py` now emits machine-checkable rule-specific
   expected values and exact aggregate values derived from fixture inputs before either search runs
   (`fixtures/rule_expected_oracle.json`, `cases.csv.expected_result`); descriptive `expected_identity`
   strings/marker requirements removed. `run_rule_fixtures.py` compares original and model outputs
   independently against the frozen oracle and against each other, preserving order independence.
5. **Qualification + delivery**: offline tests first, safe recovery verification, build twice, fresh
   candidate-installed live/load/fixtures/package runs, rollback, final host baseline check, docs/mirror.

## Environment and baseline

- Splunk 10.4.2 lab host `splunk`; 4 cores, 3875 MB RAM, ~58 GB filesystem (~49% used), auditd active,
  207 rules (rules sha256 `bdd793dc...cfe178`), universal forwarder `splunkd -p 8079` running.
- Captured baseline: TA `TA_ixe_compat` props/transforms/metadata only (no `app.conf`), model
  `Linux_Auditd_Compat` 125 REST fields, baseline model ACL admin-only, `[linux_auditd]` macro,
  acceleration enabled (`-1h`, `*/5`, max_concurrent 1), unrelated `Linux_Auditd_Study` and
  `savedsearches.conf` sentinel objects.
- Kernel audit initial/final: `enabled 0`, `pid 673`, `lost 0`, `backlog 0`, 207 rules, same rules hash,
  `loginuid_immutable 0 unlocked`; temporary enablement used only bounded `auditctl -e 1`→`-e 0` with
  authorization, never forced off, rules immutable untouched.
- Candidate 2.0.1 installed via journaled transaction (`qual-install-2.0.1-r2`) for live/load/fixtures,
  then restored with `restore_lab.py --apply --verify-live`; final read-only check
  `reports/final-state-2.0.1.json` confirms baseline restored and host operational readiness = false
  (disabled host is NOT OPERATIONAL for collection; package qualification is separate).

## Gate results

| Gate | Status | Evidence |
| --- | --- | --- |
| Scope reconciliation | PASS | 72 direct + 1 shared (`9b468f504e1d`); 1 excluded cross-source Risk dependency (`14e85a390ab7`) with reason; 1266 Windows-only, 17 owner-disabled Risk, 146 Linux other-source, 807 other excluded IDs in `exclusions.csv`; 0 drift vs matrix |
| Model + field contract | PASS | 130 fields; 2.0.1 rebuilds; new live window 3445 records: 47 presence counts and 12 value distributions matched raw/model/tstats false/true; live field audit raw=model present/null/blank for all 47 fields (including raw blank `a3`=3/model=3, `msg` present 3445); 0 mismatches; 76 raw unmodeled none required |
| Rule branch fixtures | PASS | `fixtures-2.0.1-r4`: 73/73 rules, 240/240 cases (88 positive, 73 near-miss, 73 missing-input, 6 boundary); independent frozen oracle 240/240 for original AND model; original-vs-model equal 240/240; oracle sha256 `db9359d0...d0251f`; isolated index/QA model/token/temp cleaned |
| Live capture + rotation + collection | PASS | `live-2.0.1-r3`, closed window `[1798529265,1798529278)`: 3445 fresh records, 15 marker records, host rotated logs (including `.1/.2/.gz`...) and indexed raw match exactly; activity clean; main leak 0, duplicate `sourcetype=auditd` 0; restored state 0 |
| Closed-window parity + finalized acceleration | PASS | Host/raw/model/`tstats false`/`tstats true` identity digest `60168bf8...14b098`, 3445 groups/records, 0 identity/field differences; summary `ready=true`, tstats true count/msg 3445/3445, summary lag 135.7s bounded by 5-min cron; `summariesonly=true` not counted until finalized |
| Load budgets + restart recovery | PASS | `load-2.0.1-r4` budgets v3: all 5 stages smoke 239, paced 631, bursts 739, sustained 2027, restart_recovery 635 = 4271 records; 0 loss/extra/count-diff/duplicates; online p95 ≤2.56s / p99 ≤2.68s; restart recovery 6.007s ≤60s; audit lost 0/backlog 0; temp journal resources 9 verified removed; summary 4271/4271 + msg 4271 done, lag 133.1s ≤900s; final state unchanged |
| Deterministic packaging | PASS | two clean builds identical hashes above; manifest version/TA 2.0.1; internal/stage/dist checksums verified; secret scan 0 |
| Package lab + recovery/rollback | PASS | `pkgtest-2.0.1-candidate3`: exact archive hashes; fresh install/version 2.0.1/130 fields/ownership; btool errors 0; visibility raw/model counts 3851 and fields match; ACL + least-privilege read/write denied; simulated legacy migration 45 objects, root empty, per-type counts match; reinstall idempotent with unrelated stanza preserved; safe journal rollback removes created app/model/QA files, restores owned model/datamodel stanzas and REST ACL/user; sentinels content/perms unchanged; btool/search/audit baseline verified (`restore-verification.json`) |
| Negative verifier self-tests | PASS | 22/22 required mutation tests on known control bundle (`negative-verifier-selftest.json`, control_bundle_sha256 `d29ee201...db3520`), independently re-run by verifier; includes review empty-file-list failures with nonzero + specific reasons, missing section/file/malformed, failed inner check, refreshed hash mismatch, stale decision, blocked run |
| Final lab state | PASS | `final-state-2.0.1.json`: all baseline file/REST/btool/search/audit/forwarder checks true; audit enabled 0/lost 0/backlog 0/rules hash unchanged; QA model/index/legacy app absent; host operational readiness = **false** (restored disabled) |
| Production deployment | NOT PERFORMED | out of scope; no commits/pushes |

## Regression and CLI verification

```sh
python3 research/auditd-escu/escu_runner.py --mode offline
python3 research/auditd-escu/escu_runner.py --mode verify
python3 research/auditd-escu/escu_runner.py --mode report
pytest -q Dev/tests/test_v4_safe_recovery.py Dev/tests/test_v4_verifier.py Dev/tests/test_pipeline.py Dev/tests/test_updates.py
```

All offline tests passed (45 tests total: safe recovery/audit states, verifier CLI/selftest, legacy
pipeline/update suites); offline/verify/report modes exit 0 with computed decision READY. Report and
verify work offline without contacting the lab.

## Residual limitations / known gaps

See `LIMITATIONS.md`, `KNOWN-GAPS.md`, `PREFLIGHT.md`. Summary: synthetic fixtures prove rule logic/oracle
parity not production traffic; shared branch Sysmon dependency outside native deliverable; excluded Risk
dependency; bounded lab load not capacity guarantee; summary lag ~133-136s bounded by 5-min cron;
rotation source basename metadata matched exactly in this window but historical per-file attribution can
vary under UF; restored disabled host is NOT OPERATIONAL until authorized enablement/canary; no
production deployment/commit/push.

## Artifacts

- Package: `dist/TA_ixe_compat-2.0.1.tgz`, `dist/Linux_Auditd_ESCompatibility_2.0.1.tar.gz`,
  `dist/SHA256SUMS`, stage `MANIFEST.json`/`SHA256SUMS`.
- Evidence: `standalone-auditd/evidence-bundle.json`, `standalone-auditd/decision.json`,
  `reports/fixtures-2.0.1-r4/fixtures-results.json`, `reports/live-2.0.1-r3/{live-capture,parity,summary-observation}.json`,
  `reports/load-2.0.1-r4/load-results.json`, `reports/pkgtest-2.0.1-candidate3/{package-test,restore-verification}.json`,
  `reports/build-reproducibility/builds.json`, `reports/final-state-2.0.1.json`,
  `evidence/negative-verifier-selftest.json`.
- Recovery/safety: `RECOVERY.md`, `PREFLIGHT.md`, `standalone-auditd/safe_lab.py`,
  `audit_state.py`, `restore_lab.py`, `tests/control_bundle/`, `workspace/tests/test_v4_*.py`.
- Preserved prior release: `HISTORY-2.0.0.md` and private archived 2.0.0 artifacts.
