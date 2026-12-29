# Production qualification — Standalone Linux Auditd / ESCU

Date: 2026-12-28 (final evidence window; live capture window 2026-12-27 UTC)
Decision: **READY** on tested package bytes **2.0.0** (no production deployment performed).

## Release identity

- Package: `Linux_Auditd_ESCompatibility_2.0.0`
- Model: `Linux_Auditd_Compat.Auditd`, 1 root object, 130 declared fields,
  constraint `index=linux (sourcetype=linux_audit OR sourcetype=auditd)`
- TA: `TA_ixe_compat` 2.0.0 (props/transforms unchanged from 1.0.0; app.conf version 2.0.0)
- ESCU macro override: separately mergeable `[linux_auditd]` stanza
- Deterministic builds: two consecutive clean builds produced identical hashes:

| Artifact | SHA-256 |
| --- | --- |
| `dist/TA_ixe_compat-2.0.0.tgz` | `e5d654a831bf340a04e34847e814dc58b12436350ad0874b73ed03c73becb9a2` |
| `dist/Linux_Auditd_ESCompatibility_2.0.0.tar.gz` | `5e1166169e2fab924a3c34d5921793599024c7736b7203ca12a92a15500e5504` |
| `dist/Linux_Auditd_ESCompatibility_2.0.0/SHA256SUMS` | `3e25271e184936cf1b9a25011ed663b7faeb0d47e03308ee2ce898255a93e968` |
| `dist/Linux_Auditd_ESCompatibility_2.0.0/MANIFEST.json` | `f522cfd0de800f2c286ad81580db951e2df8fc84aca7d22bb2e3520fccdb1ed7` |

Package notes: includes TA, model source JSON, optional datamodels acceleration config, macro override,
decision snapshot, INSTALL/README, manifest and checksums; contains no credentials, host keys, raw events,
private evidence, internal paths or vendor ESCU SPL (secret/forbidden scan hits = 0).

## Environment and baseline

- Splunk Enterprise 10.4.2 (build `33c3bf42cd73`), lab host Linux 5.15 x86_64, 4 cores, 3875 MB RAM,
  ~58 GB filesystem (~49% used), license quota 200 GB.
- Splunk and universal forwarder were running; auditd active. Pre-change baseline stored privately:
  TA_ixe_compat props/transforms only, model `Linux_Auditd_Compat` 125 REST fields (121 declared + 4 built-ins),
  `[linux_auditd]` macro override, datamodels acceleration enabled (`-1h`, cron `*/5`, max_concurrent 1).
- Collection path: `/var/log/audit/audit.log*` monitored by `Splunk_TA_nix` on the universal forwarder
  with `index=linux`; indexed sourcetype empirically `linux_audit`; `sourcetype=auditd` count 0 and
  `index=main` audit leakage 0.
- Kernel auditing was observed initially `enabled 0`; each temporary authorized enablement window used
  `auditctl -e 1`/`-e 0` only, never rules flush/change. Final state: `enabled 0`, `lost 0`, `backlog 0`;
  audit rules count/hash unchanged from baseline (no audit rule deltas proposed or applied).
- Baseline snapshot and sensitive evidence are in ignored `private restricted snapshot storage/`.

## Scope reconciliation (refreshed effective configuration)

| Item | Result |
| --- | ---: |
| Effective ESCU saved search stanzas scanned | 2,310 |
| Direct Linux auditd rules | 72 (all 72 matrix IDs matched; no additions/removals/metadata drift) |
| Applicable shared Linux auditd branch | 1 (`9b468f504e1d` Linux Suspicious Namespace Creation, cross-source Sysmon for Linux join) |
| Indirect cross-source Risk dependency | 1 (`14e85a390ab7`) — excluded from native branch parity with ID/reason (Risk.All_Risk dependency, owner-disabled, not native auditd search) |
| Windows-only excluded rules | 1,266 |
| Owner-disabled Risk data-dependency excluded rules | 17 |
| Linux other-source excluded rules | 146 |
| Other non-Linux-auditd excluded rules | 807 |
| Direct rules declaring `action.risk=1` (risk actions) | 53 |

Lookups: no direct auditd rule uses a lookup; all rules remain disabled (no search was enabled/modified;
no alert action dispatched by detection SPL).

## Model and field contract

- Model v2 adds 9 declared fields required by ESCU field contract: `msg`, `SYSCALL`, `UID`, `AUID`,
  `a4`, `a5`, `a6`, `a7`, `a8` (121 -> 130 fields). Existing `sig` field already covered ANOM_ABEND.
- 11 historical `msg` references rechecked after macro expansion: 10 use `rex "msg=audit(...)"` against
  raw `_raw` (proven non-dependency on extracted `msg` field); 1 (`963787394eeb`) uses `rex field=msg`
  and is resolved by declaring `msg` in the model (raw envelope `audit(timestamp:serial):`).
- Live closed window `[1798394630, 1798394640)` (fresh capture, 3851 records):
  - 47 model fields: presence counts matched across raw, model search, `tstats summariesonly=false`,
    `tstats summariesonly=true` (0 diffs).
  - 12 key fields (`type`, `execve_command`, `proctitle`, `comm`, `exe`, `msg`, `SYSCALL`, `UID`, `AUID`,
    `item`, `name`, `cwd`): non-null value distributions identical across all four paths.
  - null/blank/unknown/incorrect audit: unknown columns 0, incorrect values 0; raw blank `a3` (1) matches
    model blank `a3` (1). Absent values remain absent; no fabricated fill values.
  - 76 observed raw fields remain unmodeled (vendor CIM/enrichment aliases or non-required raw fields);
    no required in-scope rule dependency is unmodeled.
- `msg`, `SYSCALL`, `UID`, `AUID`, `a4`-`a8` are populated empirically on raw + model + summaries.

## Rule conversion and branch fixtures

All fixtures are **sanitized synthetic records** in an isolated test index (`ixeqa_audit`), host
`ixeqa-fixture`, QA model constrained to that index; clearly separate from live capture.

- Run `fixtures-20261228T190000Z`: 73/73 applicable rules, **240/240 cases passed**:
  88/88 positive, 73/73 near-miss, 73/73 missing-input, 6/6 boundary.
- Every case compares original read-only SPL and model-equivalent SPL on identical events: columns, row
  multiplicity and values identical; positive cases returned >0 rows and negative/missing/boundary cases 0.
- Coverage includes OR branches, thresholds/boundaries, time windows, exceptions, multi-record PATH/CWD/
  SYSCALL correlation, join/streamstats/bucket rules and the cross-source shared branch (temporary HEC
  token for isolated Sysmon event, removed after test).
- Earlier unsuccessful fixture run `fixtures-20261227T172500Z` (5 failures) is preserved; fixture design
  errors were corrected (not candidate product failures) and the full suite rerun from scratch.
- Artifacts: `cases.csv`, `fixtures/rule_fixture_events.json`, `COVERAGE.md`, `evidence/msg-dependency-audit.json`.

## Live capture and closed-window parity

Run `live-20261227T174500Z`, closed window `[1798394630, 1798394640)` UTC, boot id captured, no DAEMON_START
in window (unambiguous boot context):

| Path | Records | Identity groups (host+boot+ts+serial+type+item) | Digest |
| --- | ---: | ---: | --- |
| Independent host rotated audit logs (`audit.log` 1002 + `audit.log.1` 2849) | 3851 | 3851 | `8020cccb...cdeda12` |
| Indexed raw `index=linux sourcetype=linux_audit` | 3851 | 3851 | `8020cccb...cdeda12` |
| Model search `Linux_Auditd_Compat.Auditd` | 3851 | 3851 | `8020cccb...cdeda12` |
| `tstats summariesonly=false` | 3851 | 3851 | `8020cccb...cdeda12` |
| `tstats summariesonly=true` | 3851 | 3851 | `8020cccb...cdeda12` |

- 0 missing, 0 extra, 0 multiplicity differences across all comparisons. Omitting `item` collapses 3851
  groups to 2916 (461 multiplicity groups), proving `item` must be included for full identity.
- Type totals: PATH 1574, PROCTITLE 714, SYSCALL 714, CWD 639, EXECVE 171, SOCKADDR 11, CONFIG_CHANGE 5,
  CRED_ACQ 4, CRED_DISP 3, USER_ACCT 3, USER_AUTH 3, USER_END 3, USER_START 3, LOGIN 2, CRED_REFR 1,
  USER_CMD 1.
- Live benign tagged activity (unique marker) verified: 18 marker records, 8 `execve_command` values
  decoding quoted/hex/repeated args, multi-PATH/PATH+CWD correlation by audit key, rotation split across
  two files, cleanup of temp dir; total ingestion lag p50 1.58s, p95 2.43s, p99 2.84s.
- Acceleration: fresh window returned 0 on `summariesonly=true` while pending, then matched raw 3851
  records and new fields (`msg` 3851, `SYSCALL` 714, `a4` 12); summary job scanned 3851 events in ~6.8s,
  disk ~466,944 bytes; observed lag ~352s bounded by 5-minute cron. Stale/pending summary was rejected
  until it matched, never counted as loss.
- Ambiguity reported: host rotated file attribution (`audit.log` 1002 / `audit.log.1` 2849) vs indexed
  `source` metadata (all `audit.log`) due to UF reading rotated content under the monitored path; totals
  and per-record identities matched. Total-level source reconciliation passes; per-file basename
  attribution under rotation is ambiguous.

## Load, budgets and recovery

Final budgets v3 (`load_budgets.json`) were predeclared before the passing run; budgets v2 preserved as
`load_budgets.v2.json`. Run `load-20261228T185000Z`: **PASS** all 5 stages, 2841 records.

| Stage | Records | p95 lag | p99 lag | CPU busy % | Mem available MB | UF queue peak -> at rest | Result |
| --- | ---: | ---: | ---: | --- | ---: | --- | --- |
| smoke (1.5s) | 129 | 2.053s | 2.053s | 8.42 | 1762 | 574 -> 0 | PASS |
| paced (3 x 1.0s) | 355 | 2.898s | 2.910s | 16.35/10.42/13.76 | 1709 | 374 -> 0 | PASS |
| bursts (3 x 1.5s) | 379 | 2.719s | 2.733s | 10.19/47.96/18.6 | 1771 | 0 -> 0 | PASS |
| sustained (6s tagged activity loop) | 1821 | 2.149s | 2.232s | 7.99 | 1785 | 0 -> 0 | PASS |
| restart_recovery (UF stop/start, 5s) | 157 | 9.834s (outage in window, informational) | 9.834s | 8.43 | 2174 | 0 -> 0 | PASS: recovery 3.268s <=60s |

- 0 lost/extra/count-diff identities in every stage; 0 duplicate groups; audit `lost 0`, `backlog 0` at
  rest; disk stayed 49%; summary completion final: 2841/2841 records and 2841/2841 `msg` counts matched;
  summary lag 150.9s <= 900s; after restart forwarder process up and all buffered host events forwarded.
- Earlier attempts preserved: `load-20261227T180500Z` (aborted: ambient host load/SSH banner timeout and
  poll timeout under unrelated Scheduled ES/CIM jobs + pre-existing test webhook alert flood; invalid
  run), `load-20261227T182000Z` (smoke/paced passed; bursts p99 26.1s because enable duration was not
  bounded due SSH activity delay/alert flood; harness remediated with strictly bounded root pulse),
  `load-20261227T183000Z` (aborted poll timeout under ambient load), `load-20261227T195000Z`,
  `load-20261227T200500Z` (measurement semantics: queue-at-rest vs immediate post snapshot; online p95
  misapplied to intentional forwarder outage; budgets v3 separated online SLO from restart recovery SLO),
  `load-20261228T183000Z` (UF not started after VM reboot; restarted forwarder). None showed loss or
  duplicate identities; failed runs preserved and not counted as passing evidence.
- License usage observed via `/services/licenser/usage`: 0 at start and 13,068,990 bytes at end of final
  run (asynchronous/partial reading; baseline lab usage ~3.22 GB of 200 GB from earlier snapshot).
  Production sizing requires separate review; see SIZING.md.

## Package install, migration, rollback and restoration

Run `pkgtest-final-20261228T191000Z` on the exact final archives (hashes above) in isolated lab:

- Archive checksums match `dist/SHA256SUMS`; internal package `sha256sum -c` passed.
- Fresh install from clean state: TA extracted to `$SPLUNK_HOME/etc/apps/TA_ixe_compat`, model source
  installed as `Linux_Auditd_Compat.json` (loaded 130 fields), `[linux_auditd]` merged into DA-ESS local
  macros, optional datamodels config installed; ownership `splunk:splunk`, modes verified; app version 2.0.0;
  btool check candidate error lines 0; props/transforms/macro btool visible.
- Search visibility: model/raw counts and `execve_command`, `msg`, `a4`, `SYSCALL` counts matched 3851;
  macro override search `linux_auditd` selected 3851 linux_audit records.
- ACL and least privilege: model ACL set read `[admin, ess_analyst]`, write `[admin]`; temporary
  `ess_analyst` user searched model (3851) and admin-only write was denied; temp user removed.
- Reinstall: package reinstall idempotent; macro stanza count 1 and unrelated stanza preserved; counts OK.
- Simulated migration (no prior operational install): legacy published app model 45 objects installed
  temporarily; legacy root search 0 on linux_audit data vs target 3851; target per-type counts matched
  raw for SYSCALL 714, EXECVE 171, PATH 1574, CWD 639, PROCTITLE 714; legacy removed.
- Rollback/baseline restoration: baseline tar+config restored; baseline model 125 fields, admin-only ACL,
  TA props/transforms hashes, no installed app.conf, baseline macro, datamodels and savedsearches hashes,
  auditctl enabled 0/lost 0/backlog 0, btool candidate errors 0, baseline model search 3851;
  QA model/index and legacy app removed; temp files cleaned.
- Independent restore run `restore-final-20261228T193000Z` passed all baseline checks including forwarder
  running. Pre-existing unrelated lab test webhook saved search was temporarily disabled during testing
  and restored to its original baseline file during restoration.

## Acceptance gate status (final)

| Gate | Status | Evidence |
| --- | --- | --- |
| Scope reconciliation + explicit exclusions | PASS | 72 direct + 1 shared; 1 indirect Risk excluded with reason; exclusions.csv; 0 drift |
| Model field contract (missing/null/blank/unknown/incorrect) | PASS | 130 fields; 9 missing columns resolved; 47 presence + 12 distribution live checks matched; 0 unknown/incorrect |
| Rule branch positive/negative/missing/boundary parity | PASS | 73/73 rules; 240/240 cases; original vs model identical; 88/88 positive |
| Live collection, fresh records, rotation | PASS | 3851 live records + 18 marker records; host rotated logs match; restored enabled 0 |
| Closed-window identity & field parity incl. acceleration | PASS | Host/raw/model/tstats false/true identical digest/fields; fresh summary matched after bounded wait |
| Resource budgets and stop conditions | PASS | Final budgets v3 all 5 stages; 2841 records; no loss/dups; summary lag 150.9s; recovery 3.27s |
| Deterministic packaging (build twice) | PASS | TA/model/macro/manifest/stage checksums identical across clean builds |
| Lab install/ACL/btool/visibility/least privilege/migration/reinstall/rollback/baseline | PASS | pkgtest-final + restore-final all checks true |
| Evidence integrity + negative verifier self-tests | PASS | evidence bundle hash checks, run-ID coherence, 8 tamper tests in negative-verifier-selftest.json |
| Production deployment | NOT PERFORMED (out of scope) | No production system touched |

## Residual limitations

See `LIMITATIONS.md`: synthetic branch fixtures (not production traffic), cross-source Sysmon dependency of
shared branch outside native auditd deliverable, owner-disabled Risk dependency excluded, lab load not
capacity guarantee, rotation source-basename attribution ambiguity, acceleration summary lag/cost and
sizing approval required, pre-existing lab test alert restored to baseline, no commits/pushes.

## Artifacts

- Package: `dist/TA_ixe_compat-2.0.0.tgz`, `dist/Linux_Auditd_ESCompatibility_2.0.0.tar.gz`, `dist/SHA256SUMS`
- Decision/evidence: final decision embedded in package `decision.json` and source track `standalone-auditd/decision.json`;
  evidence bundle `standalone-auditd/evidence-bundle.json`, machine summaries under `evidence/`, reports under `reports/`.
- Docs: `README.md`, `RUNNER.md`, `DEPLOYMENT.md`, `ROLLBACK.md`, `SIZING.md`, `KNOWN-GAPS.md`,
  `MIGRATION.md`, `COVERAGE.md`, `MONITORING.md`, `TROUBLESHOOTING.md`, `CHANGELOG.md`, `LIMITATIONS.md`.
