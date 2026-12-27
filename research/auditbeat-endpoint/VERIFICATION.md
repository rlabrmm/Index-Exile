# Verification, test commands and rollback — Auditbeat / Linux ESCU (v4)

[Research overview](README.md) · [ESCU compatibility study](ESCU-COMPATIBILITY.md) · [Field coverage](FIELD-COVERAGE.md)

All checks are bounded and read-only. No detection is enabled or executed with alert actions, no audit rule is edited, no Auditbeat/UF/Splunk configuration file is changed, no production data is touched, and `Linux_Auditd` remains the independent main release. Keep credentials session-only: never place them in command lines, logs, Git or repository artifacts. Private SPL, raw events, raw host/boot identifiers, raw audit serials and rule literals stay outside Git; only counts, salted per-identity digests and hashes are published.

## 1. Offline replay, independence and report derivation

```bash
# Optional private original inputs; output is a sanitized, versioned allowlist.
python3 tests/build_rule_input.py \
  --saved-searches <private-originals.json> \
  --dependency-matrix <private-matrix.json> \
  --knowledge <private-macros.json>

# Rebuild canonical measurement table from verified baseline + private probe aggregates.
python3 tests/build_measurements.py --canonical-probes <private-canonical-probes.json>

# Gate 1: independent evaluator. Banned historical labels/keys/verdicts are rejected.
python3 tests/offline_field_audit.py --self-test --out results/gate1-self-test.json
python3 tests/offline_field_audit.py

# Gate 2 v4: run-keyed report builder, validator and regression/corruption suite.
python3 tests/build_reports.py --self-test \
  --private-compat <private-compat_final.json> \
  --out-corruption <out-corruption.json> --out-self-test <out-self-test.json>
python3 tests/build_reports.py --runs results/runs.json \
  --private-compat <private-compat_final.json> --out-corruption <out-corruption.json>
python3 tests/build_reports.py --verify
```

Gate 1 passes 22/22 independence and label-invariance checks. Predictions remain frozen for 263 allowlisted rules / 3,260 dependency edges (`observed_event_loss_included=false`): 144 predicted group-collapse-without-fillnull, 109 not-compatible-as-written, 7 review-required, 1 selection-loss, 2 Windows-only-values, 0 compatible.

Gate 2 v4 derives tables, checks and manifest from explicit run inputs in `results/runs.json` (role → run, scope, configuration, artifact hashes). It rejects mixed runs, mocks posing as live, stale artifact hashes and contradictory assertions. Its self-test passes 12 checks: archived failed run replay (without inventing IDs), synthetic clean 50, same-count substitution 50, missing evidence, deterministic double rebuild, corruption sub-suite, mixed-run/mock/stale/contradictory rejection, stable-ID reconciliation and representative grouping tests. Corruption tests reject mutation of measurement keys/categories/scope, historical keys in the allowlist, prediction fingerprints, estimated benchmark values, false success, manifest drift, stale hashes, mock-as-live, mixed roles, contradictory assertions, copied global status, stale trial artifacts and unverified buffer restoration.

Stable-ID reconciliation (comparison only; historical verdicts never feed predictions): prior 267 rules → 263 mapped current rules, 0 prior-only stable IDs, 0 current-only stable IDs, 0 duplicates, 4 unmapped prior entries (private names hashed), net −4.

## 2. V4 live runner — identity multiset, frozen ground truth, FIM controls

`tests/live_readonly_check.py` uses verified TLS only: OpenSSL `s_client -CAfile <ca> -partial_chain -verify_return_error -verify_hostname <cn> -servername <cn>`, no insecure fallback or `CERT_NONE`. `--mode baseline|acceptance` requires one matching `--expect` profile; baseline and acceptance expectations are never shared. Credentials are prompted session-only; every exit persists a sanitized result (`0` pass / baseline reproduced, `1` confirmed assertion/multiset failure, `2` blocked/incomplete).

V4 acceptance behavior:

- Common identity is `salted_host|salted_boot|event_time_ms|serial`, normalized identically at each boundary; one execution is one audit event, not one audit record. Serial reuse is disambiguated by event time.
- A private independent `/var/log/audit/audit.log*` reference is frozen **before** any Splunk read for that trial. SYSCALL `exe`/`success=yes` is authoritative; EXECVE arguments supply marker/iteration; failed PATH-search scaffolding and helper executables are excluded. Expected IDs are never derived from spool/index delivery.
- Spool evidence scans all bounded relevant rotations, with per-file line/byte budgets, newline/truncation checks and relevant-gap coverage (gaps wholly before the trial window are recorded separately, not treated as trial-window gaps).
- Raw index extraction uses bounded `/services/search/jobs` + `/results` pagination with completion, `eventCount`, offset, truncation and boundary checks. `process.args{}` (Splunk multivalue table name) and ISO/table timestamps are normalized.
- Missing, unexpected, duplicate, ambiguous and payload-mismatch identities are reported at spool and index boundaries. Only counts, salted digests and evidence hashes are persisted. Canonical-list digest `sha256(sorted canonical identities)` is distinct from the list of per-ID `sha256(salt:id:canonical)[:24]` digests. A digest string is never iterated as a character set.
- Endpoint reconciliation uses a verified join key when present; unavailable join-key coverage is explicitly labeled `NOT_JOINED` / aggregate-only and is not a mismatch. `summariesonly=true` lag is recorded separately as `cim_summary=aggregate_only`; it does not block ingestion. FIM requires a dedicated watched directory with a known positive create/update/rename/delete control (5 events) and a negative excluded control (`*.swp`, 0 events), checking genuine names/path basenames and rename/delete semantics.

Offline CLI regression suite (mock-only, never live evidence):

```bash
printf 'unused\n' | python3 tests/live_readonly_check.py --mode baseline --self-test \
  --expect /dev/null --base https://127.0.0.1:8089 --ca-pem /dev/null --tls-cn unused \
  --out results/live-self-test.json
```

Result: `self_test=PASS`, 13/13 checks (`substitution_same_count` fails A,B→A,C despite equal total/cardinality, exit 1; `reorder_pass` passes exit 0; `duplicate` exit 1; `missing_page` exit 2; `unrelated_host` excluded/pass; `reused_serial` pass; `reused_serial_ambiguous` blocked; `digest_mismatch` blocked; `delayed_delivery` blocked; `delayed_delivery_grace` pass; `empty_fim` fail; baseline/acceptance independence; canonical digest not a character set).

## 3. V4 controlled trials and localization (redacted per-run reconciliation)

Host-side helpers (no credentials, no config edits): `tests/host_run_trial.py` (bounded marker workload + FIM controls), `tests/host_spool_catchup.py` (wait for spool flush of the trial window), `tests/host_extract_evidence.py` (freeze independent audit.log, bounded spool/FIM/Endpoint evidence, host counters), and `tests/host_netlink_state.py` (read-only Auditbeat AUDIT netlink socket drop counter). Published sanitized profiles/results are in `results/v4-trials/<run_id>/`; totals and hashes are in `results/live-trial-reconciliation.json`. Raw ground truth/spool evidence stays private outside Git.

```bash
# Preflight (read-only): auditctl -s/-l, auditbeat/splunk/auditd active, df, spool, UF queue metrics, netlink socket counters, index lag.
sudo python3 tests/host_netlink_state.py
# Reversible enable for one trial only:
sudo auditctl -e 1
sudo python3 tests/host_run_trial.py --run-id <run> --marker <unique> \
  --mode burst --iterations 500 --pace-s 0 --out <private>/trial.json
# Immediately restore disabled state after the workload, then wait for spool flush:
sudo auditctl -e 0
sudo python3 tests/host_spool_catchup.py <run> <unique> <workload_end_epoch> 90
# Freeze independent evidence BEFORE reading Splunk:
sudo python3 tests/host_extract_evidence.py --mode freeze --run-id <run> \
  --marker <unique> --iterations 500 \
  --target-commands touch,stat,mv,sha256sum,rm \
  --window-start <start_epoch> --window-end <end_epoch> \
  --output-dir <private-evidence-dir> --profile-out <private-evidence-dir>/profile.json
# Then run verified-TLS acceptance with the frozen profile/evidence (interactive password):
python3 tests/live_readonly_check.py --mode acceptance --expect <private>/profile.json \
  --ground-truth <private>/ground-truth.json \
  --spool-evidence <private>/spool-evidence.json \
  --fim-evidence <private>/fim-evidence.json \
  --endpoint-evidence <private>/endpoint-evidence.json \
  --late-grace-s 60 --base https://<splunk-mgmt>:8089 \
  --ca-pem <trusted-ca.pem> --tls-cn <cert-cn> --out <private>/live-result.json
```

Measured scope (single authorized lab host, target workload = 500 iterations / 2,500 target executions per trial; smoke = 3 iterations; paced = 500 iterations, 0.05 s pause per iteration):

| Trial | Condition | Target identities (expected → spool/index) | FIM +/ − | Netlink drop delta | Result |
| --- | --- | --- | ---: | --- | --- |
| smoke | default buffer (212,992 B) | 15 → 15/15 | 5 / 0 | n/a | passed |
| paced 500 | default buffer | 2,500 → 2,500/2,500 | 5 / 0 | n/a | passed |
| baseline burst 1 | default buffer | 2,500 → 2,497/2,497 | 5 / 0 | n/a | **failed** (3 missing) |
| baseline burst 2 | default buffer | 2,500 → 2,498/2,498 | 5 / 0 | fd8 +80 | **failed** (2 missing) |
| raised-buffer smoke | 16 MiB receive buffer | 15 → 15/15 | 5 / 0 | 0 | passed |
| raised-buffer paced | 16 MiB receive buffer | 2,500 → 2,500/2,500 | 5 / 0 | 0 | passed |
| raised-buffer burst 1 | 16 MiB receive buffer | 2,500 → 2,500/2,500 (9.827 s) | 5 / 0 | 0 | passed |
| raised-buffer burst 2 | 16 MiB receive buffer | 2,500 → 2,500/2,500 (9.533 s) | 5 / 0 | 0 | passed |
| raised-buffer burst 3 | 16 MiB receive buffer | 2,500 → 2,500/2,500 (8.966 s) | 5 / 0 | 0 | passed |

Archived December 27 failure is preserved unchanged: `results/live-acceptance-20261227-full.json` SHA-256 `29023d4d8f36d4e1059c950c6e25df33465647e1e06943636ad0ba793c17e109`, profile `8e1a0ea3ffb5f7c4b87806441cab50c74eef3fc859edaae873e2e9ffd082812d`; replay shows expected 2,500 / observed 2,487 / aggregate missing 13 with `missing_ids_published=false` (never invents IDs).

**Localization evidence.** In the pre-change instrumented burst, the 2 missing target executions were contiguous in time (offsets ~2.50 s), both spool and index were short by the same 2 identities, independent audit.log contained all 2,500, `auditctl -s` reported `lost 0`, FIM controls passed, and the Auditbeat AUDIT multicast netlink socket (`fd 8`, protocol 9, group 1) kernel drop counter increased by 80 (`883366 → 883446`). The socket's `rb` was the kernel default 212,992 B. One temporary runtime-only change (`net.core.rmem_default=16777216`, `net.core.rmem_max=16777216`) plus an Auditbeat-only restart gave `rb=16777216` and drop counter 0; all three 500-iteration bursts then passed with drop delta 0. This localizes the new burst loss to capture-boundary socket buffer overflow, not CIM mapping, FIM, index filtering or page truncation.

**Temporary-change restoration (verified).** `sysctl` was restored to `net.core.rmem_default=212992` / `net.core.rmem_max=212992`, Auditbeat was restarted (socket `rb=212992`, drops 0), auditd PID remained unchanged, 207 rules remained loaded, services active, and auditing was restored to `enabled 0`. No persistent sysctl file, Auditbeat/UF config, audit rule or detection was changed; the empty trial FIM directory was removed. The restored default buffer remains a residual risk. Passing under the temporary raised buffer does not prove the historical v3 13/2,500 loss had the same cause.

## 4. Reported status and remaining blockers

Current `results/checks.json` (regenerated from `results/runs.json`; active acceptance = `v4-fix-burst1-IXEV4BURSTF1A20261227`, archived failed role preserved separately):

- Software/offline tests: `PASS` (Gate 1 22/22; Gate 2 self-test 12/12; CLI regression 13/13; corruption suite PASS).
- Inventory evaluation: `PASS` (independent frozen predictions; 263 rules / 3,260 deps; 144 grouping-collapse predicted separately from measured delivery).
- Live baseline: `baseline_defect_reproduced` (verified TLS; historical window).
- Acceptance identity multiset: `PASS` (expected 2,500, observed 2,500 spool and index, missing/unexpected/duplicate/ambiguous/payload-mismatch 0).
- Ingestion: `PASS` for the tested post-change burst. CIM summary: `aggregate_only` (summary acceleration lag measured separately; raw/summary modes recorded). Endpoint reconciliation: `NOT_JOINED` / aggregate-only (no verified join-key population). FIM controls: `PASS` (5 positive, 0 negative, genuine names and rename/delete semantics).
- Archived failed acceptance: preserved `failed` with original hashes.
- Benchmark: `PARTIAL_BLOCKED` (v3 measured lag/resource/latency/disk metrics; actual license accounting, repeated matched lag, isolated Linux_Auditd CPU/RAM and steady-state remain blocked; see `results/benchmark.json`).

Overall status: **INCOMPLETE**, not silently promoted to PASS, because the passing trials required a temporary raised receive buffer that has been restored, Endpoint per-identity join is unavailable (aggregate-only), steady-state matched benchmark metrics remain blocked, and historical v3 loss is preserved as failed.

## 5. Rollback

Temporary lab changes already restored and verified; if repeating the receive-buffer experiment, rollback is:

```bash
sudo sysctl -w net.core.rmem_default=212992 net.core.rmem_max=212992
sudo systemctl restart auditbeat
sudo auditctl -e 0        # Auditbeat restart can re-enable kernel auditing; restore observed enabled 0
# verify: sysctl values 212992; ss -f netlink -m -p shows auditbeat rb212992; auditctl -s enabled 0; auditctl -l | wc -l = 207
sudo rmdir /usr/local/bin/ixe-fim-control 2>/dev/null || true   # only empty trial directory created by host_run_trial.py
```

If any production/lab configuration change is ever made under separate authorization, stop Auditbeat, restore the prepared YAML/enablement, restore UF outputs and remove the new input, restart UF, restore Enterprise inputs/app, restart Enterprise, and retain spool until reconciled. Never flush audit rules, weaken controls, reboot for a test, or override audit immutability. No production change, detection enablement or alert action was made by v4.
