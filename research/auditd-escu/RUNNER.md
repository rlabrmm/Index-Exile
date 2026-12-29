# Qualification runner and reproducible commands (v4 / 2.0.1)

`escu_runner.py` unifies offline validation, live qualification, evidence verification, deterministic
builds, safe journaled restore and offline report/decision. It never enables saved searches, dispatches
alerts, writes lookups, collects data or triggers external calls from detection SPL. Secrets are read
only from environment variables (`SPLUNK_USER`, `SPLUNK_PASSWORD`, `LAB_SSH_PASSWORD`) and are never
written to output.

## Modes

| Mode | Purpose | Side effects | Exit 0 only when |
| --- | --- | --- | --- |
| `offline` | Validate model/TA 2.0.1/macro/scope/cases/oracle sources; no network | none | all checks pass |
| `live` | Requires `--lab-opt-in` (+ `--authorize-temporary-enable` if initial state 0); bounded capture + parity + finalized summary | temporary authorized `auditctl -e 1` then restore captured state, exact temp cleanup, journaled | capture + parity checks pass |
| `verify` | Fixed-role verifier against `evidence-bundle.json` (`--require-ready`) | none | bundle/gates computed READY |
| `build` | Build deterministic package; `--twice` builds twice from clean inputs, writes `builds.json` | recreates `dist/` | build succeeds and hashes identical |
| `restore` | Read-only plan by default; requires existing `--run-id`; with `--lab-opt-in` applies journaled rollback + `--verify-live` | only owned journaled resources restored; never fresh ID/latest | plan or rollback/live verification passes |
| `report` | Recompute decision offline from bundle and compare `decision.json` | none | computed READY and decision.json consistent |

Every invocation uses bounded timeouts and returns nonzero on failure (1 gate/validation, 2 CLI/
precondition). No mode generates a fresh restoration ID.

## Commands (run from `Dev`; credentials from environment only)

```sh
export SPLUNK_USER=<approved>
export SPLUNK_PASSWORD=<approved>
export LAB_SSH_PASSWORD=<approved>

python3 research/auditd-escu/escu_runner.py --mode offline
python3 research/auditd-escu/escu_runner.py --mode build --twice
python3 research/auditd-escu/escu_runner.py --mode verify
python3 research/auditd-escu/escu_runner.py --mode report

# safe recovery: read-only plan first (existing run id required; never latest/fresh id)
python3 standalone-auditd/restore_lab.py --run-id <existing-install-or-package-run-id>
# apply only after plan review + explicit lab opt-in (+ optional read-only live verification)
python3 standalone-auditd/restore_lab.py --run-id <existing-install-or-package-run-id> \
  --apply --lab-opt-in --verify-live

# candidate install session for live/load qualification (journal left applied)
python3 standalone-auditd/lab_candidate.py --run-id <install-run-id> --lab-opt-in
python3 research/auditd-escu/escu_runner.py --mode live --lab-opt-in \
  --authorize-temporary-enable --enable-seconds 7 --run-id <live-run-id>
python3 standalone-auditd/load_test.py --lab-opt-in --authorize-temporary-enable --run-id <load-run-id>
python3 standalone-auditd/run_rule_fixtures.py --lab-opt-in --workers 3 --timeout 120 --run-id <fixtures-run-id>
python3 standalone-auditd/restore_lab.py --run-id <install-run-id> --apply --lab-opt-in --verify-live

# exact archive package qualification against the currently built 2.0.1 archives
python3 standalone-auditd/package_lab_test.py --lab-opt-in --run-id <pkgtest-run-id>

# regression/self-tests (offline)
python3 standalone-auditd/build_rule_fixtures.py            # regenerate cases/oracle from inputs (private rule snapshot needed)
python3 standalone-auditd/verify_evidence.py --self-test    # 22 mutation tests on tests/control_bundle
python3 standalone-auditd/tests/make_control_bundle.py       # regenerate known control bundle
pytest -q Dev/tests/test_v4_safe_recovery.py Dev/tests/test_v4_verifier.py Dev/tests/test_pipeline.py Dev/tests/test_updates.py

# assemble evidence bundle + decision from recorded final runs, then verify/report
python3 standalone-auditd/build_evidence_bundle.py
python3 research/auditd-escu/escu_runner.py --mode verify
python3 research/auditd-escu/escu_runner.py --mode report
```

Scripts `live_capture.py`, `load_test.py`, `run_rule_fixtures.py`, `package_lab_test.py` all require
explicit `--lab-opt-in`; disabled initial audit state additionally requires
`--authorize-temporary-enable` (otherwise they report BLOCKED without enabling/forcing off). Do not
invoke the removed legacy restore commands from prior revisions.

## Safety rules

- Detection SPL guard rejects destructive/action commands (`collect`, `delete`, `outputlookup`,
  `outputcsv`, `sendemail`, `sendalert`, `script`, `run`, `dispatch`, `savedsearch`, `map`, `mcollect`,
  `mevent`, `tscollect`, `close`, `refresh`, `summarize`).
- SSH host key verified against `pinned known-host file`; TLS uses verified CA chain + matching hostname.
- Journals validate host/run manifest, backup hashes, allowlisted paths, no symlink/path escape,
  expected post-state and no concurrent drift before any rollback mutation.
- Shared config files are changed only per owned stanza; unrelated stanzas/models/alerts/sentinels are
  watched and preserved; cleanup uses exact paths only.
- Audit guard never alters immutable mode, never forces audit off when not enabled by the run, and
  refuses restoration on rules/pid drift.
- Evidence/public artifacts contain aggregate counts, hashes, field names, digests and sanitized
  identifiers only; raw events, credentials, secrets and private snapshots stay outside public files.

## Recorded 2.0.1 evidence runs

| Purpose | Run ID | Result |
| --- | --- | --- |
| Rule branch fixtures | `fixtures-2.0.1-r4` | 73/73 rules, 240/240 cases; independent oracle 240/240 original+model |
| Live capture + parity | `live-2.0.1-r3` | 3445 records, 15 markers, 0 identity/field diffs, summary finalized 135.7s |
| Final load | `load-2.0.1-r4` | 5/5 stages, 4271 records, 0 loss/dups, lag p95 ≤2.56/p99 ≤2.68s, recovery 6.007s, summary 133.1s |
| Candidate install/restore | `qual-install-2.0.1-r2` | applied for live/load then restored with live baseline verification |
| Final package lab | `pkgtest-2.0.1-candidate3` | exact archives; fresh/ACL/btool/visibility/least-prev/migration/reinstall/rollback/baseline all pass |
| Final host baseline | `final-state-2.0.1` | all baseline checks true; enabled 0/lost 0/backlog 0; host NOT OPERATIONAL (restored disabled) |
| Negative verifier | `selftest-2.0.1-final` | 22/22 required mutation tests on control bundle |

Earlier failed/aborted runs are preserved in `reports/` (candidate1 baseline precondition bug,
candidate2 interrupted journal recovered safely, early live summary readiness failure before candidate
install, load r2 temp-journal fix, fixtures r2/r3 oracle corrections) and are not counted as final
passing evidence.
