# Production qualification — Standalone Linux Auditd / ESCU

Date: 2026-12-27 (UTC lab window)
Decision: **NOT READY** for production release packaging/promotion.

This report supersedes the readiness claim implied by the earlier compatibility follow-up. The model/TA extraction layer passed a closed-window live parity check, but the broader ESCU production gates for full rule-branch coverage, unresolved model dependencies, cross-source Risk behavior, and lab clean-install/upgrade/rollback verification are not satisfied.

## Scope reconciliation

| Item | Finding |
| --- | --- |
| ESCU saved-search stanzas parsed from the live SH | 2,311 |
| Direct Linux auditd rules | 72 |
| Indirect cross-source Linux auditd rule | 1 (`14e85a390ab7`, Web Anomaly Followed by Server Process Execution) |
| Direct rule IDs matched against `matrix.csv` | 72/72 |
| Windows-only / non-auditd ESCU rules | excluded from this matrix; not Linux auditd evidence sources |
| Reported rule-field rows | 605 |
| Distinct referenced fields | 58 |
| Direct rules with disabled=1 | 72 (source default; no enabling was performed) |

The old `matrix.csv` is not exhaustive: the indirect rule `14e85a390ab7` references Linux Auditd risk source names inside a `Risk.All_Risk` lookup/tstats search. The earlier single-line inventory missed it because the reference is on a continuation line. It is tracked separately as an unresolved cross-source dependency.

Raw audit fields referenced by the 72 direct rules are present in the candidate model except **`msg`**. `msg` is used by 11 direct rules (for example `rex field=msg` / `rex "msg=audit..."` to derive audit serials). Live checks confirmed raw `msg` exists on 26,997 of 26,997 records in the fixed window while both `msg` and `Auditd.msg` are absent from model searches. Those rules have not been rewritten to use `audit_event_id`/`audit_id` equivalents, so their conversion is blocked.

See [evidence/rule-summary.csv](evidence/rule-summary.csv), [evidence/rule-fields.csv](evidence/rule-fields.csv), [evidence/field-index.json](evidence/field-index.json), and [evidence/coverage-summary.json](evidence/coverage-summary.json).

## Lab environment and configuration snapshot

- Splunk Enterprise 10.4.2 (build `33c3bf42cd73`), server name `splunk`, Linux 5.15.0-191-generic, x86_64, 4 cores, 3875 MB RAM.
- Effective model: `Linux_Auditd_Compat` (display name `Linux Auditd Compatibility`), 1 root object, 121 declared fields; the REST import exposes 125 field entries including built-ins `_time`, `host`, `source`, `sourcetype`.
- Model acceleration: enabled; cron `*/5 * * * *`; earliest `-1h`; max concurrent `1`; allow old summaries `false`.
- TA: `TA_ixe_compat` installed with search-time props/transforms; ESCU local macro `linux_auditd` overrides `sourcetype="auditd"` to also match `(index=linux sourcetype="linux_audit")`.
- Collection path observed: the universal forwarder monitors `/var/log` through `Splunk_TA_nix/local/inputs.conf` (`index=linux`, enabled) and forwards to the Splunk receiver; the search head's own Splunk_TA_nix log inputs are disabled. Indexed sources include `/var/log/audit/audit.log` and rotated audit logs.
- License usage: about 3.22 GB of 200 GB quota (1.50%), state OK. Scheduler enabled (`saved_searches_disabled=false`).
- Disk: 58 GB filesystem, 28 GB used, 29 GB available (50%); `/var/log/audit` about 41 MB during rapid rotation.
- `btool check` returned exit status 1 with 79 output lines, all pre-existing SplunkEnterpriseSecuritySuite invalid-key lint warnings; filtering the output for `TA_ixe_compat`/`ixe_` returned 0 candidate lines. This warrants cleanup of the ES lint warnings separately, but no candidate-specific btool error was present.
- Lab change: kernel auditing was initially observed at `auditctl -s` = `enabled 0` while auditd was active (pid 60899, 207 rules). It was temporarily enabled with `auditctl -e 1` at 2026-12-27T06:02:52Z to generate the live extraction fixture. It was restored with `auditctl -e 0` at 2026-12-27T08:28:57Z; post-restore state verified `enabled 0`, `lost 0`, `backlog 0`, and temporary remote files removed. See [ROLLBACK.md](ROLLBACK.md).

Machine-readable sanitized snapshot: [evidence/environment-2026-12-27.json](evidence/environment-2026-12-27.json).

## Live closed-window parity

Interval: **[1798357800, 1798357860)** = 2026-12-27 07:50:00Z through 07:51:00Z (closed, fixed second-based range).

| Path | Total | CWD | EXECVE | PATH | PROCTITLE | SYSCALL |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw `index=linux sourcetype=linux_audit` | 26,997 | 4,749 | 351 | 11,597 | 5,150 | 5,150 |
| `datamodel Linux_Auditd_Compat Auditd search` | 26,997 | 4,749 | 351 | 11,597 | 5,150 | 5,150 |
| `tstats summariesonly=false` | 26,997 | 4,749 | 351 | 11,597 | 5,150 | 5,150 |
| `tstats summariesonly=true` | 26,997 | 4,749 | 351 | 11,597 | 5,150 | 5,150 |

Field presence counts were identical in all four paths: `type` 26,997; `audit_type` 26,997; `audit_event_key` 26,997; `execve_command` 351; `proctitle` 5,150; `comm`/`exe`/`syscall`/`uid` 5,150; `audit_id`/`audit_event_id` 26,997.

Validation over the same interval:

- `audit_type != type`: 0; missing `audit_type`: 0; malformed or missing `audit_event_key`: 0; missing `audit_event_id`/`audit_id`: 0.
- `EXECVE` records with `execve_command`: 351/351; non-`EXECVE` records with `execve_command`: 0.
- `PROCTITLE` records with `proctitle`: 5,150/5,150; non-`PROCTITLE` records with `proctitle`: 0.
- Blank `type`, blank/missing key, blank command and blank title counts: 0.
- Per-record identity comparison (host + audit event key + type, preserving multiplicity): **20,149** identity groups covering **26,997** records; **3,088** groups have multiplicity > 1 (repeated PATH records). Raw, datamodel search, `tstats summariesonly=false`, and `tstats summariesonly=true` had **0 missing, 0 extra, 0 count differences**, with identical sorted-identity SHA-256 digest `6b7c93da4dfc19a791f220bbe6a6a17c7102624a0b63b287171d5a6e08617354`.

Raw results: [evidence/lab-parity-2026-12-27.json](evidence/lab-parity-2026-12-27.json); identity/compare results: [evidence/lab-compare-2026-12-27.json](evidence/lab-compare-2026-12-27.json).

## Live extraction fixture

A benign, disposable live fixture was executed at 2026-12-27T08:12:23Z on host `splunk` as user `reza` (uid 1000), exit status 0, in a unique `/tmp` directory that was removed afterward. It exercised quoted and audit-hex arguments, spaces/quotes/tab/newline/UTF-8 bytes, repeated arguments (`one two one`), multiple arguments, multiple PATH items, and file create/read/rename/delete.

- Audit serials observed in the audit log: e.g. `1798359143.188:2504102` (touch with three path arguments), `1798359143.200:2504106` (Python with quoted and hex-encoded arguments), `1798359143.272:2504108` (echo with repeated arguments), `1798359143.284:2504112` (rename with PATH items 0–3), `1798359143.288:2504114` (rm).
- Splunk raw extraction produced the full ordered `execve_command` for the Python fixture (including the decoded UTF-8 and whitespace arguments) and preserved repeated `echo` arguments.
- The rename audit key grouped 4 PATH records (items 0–3) with their CWD/PROCTITLE/SYSCALL records; raw, datamodel search, and `tstats summariesonly=false` agreed on counts.
- The model search exposed the decoded command and key fields (`Auditd.execve_command`, `Auditd.audit_event_key`, etc.).
- `tstats summariesonly=true` initially returned 0 for the brand-new event key while the five-minute summary was pending; after the summary completed it returned 6, matching raw (6 records). This confirms pending summaries are distinguishable from loss.
- The long Python PROCTITLE value present in the source audit record was truncated by the source itself; the extracted proctitle matched the readable decoded prefix, while the full command was carried by EXECVE.

## Offline extraction fixtures

- 15 sanitized synthetic fixtures cover: mixed quoted/hex EXECVE arguments, repeated arguments, incomplete argc/args (`null` command), missing argc, wrong record type, hex NUL-separated proctitle, quoted proctitle, empty quoted proctitle, malformed hex proctitle, missing proctitle, fractional/non-fractional audit keys, missing key, malformed key, missing type.
- Offline semantic evaluator result: **15/15 passed**. These are offline synthetic checks only; they do not prove kernel collection or Splunk tokenization.
- See [fixtures/synthetic_audit_records.json](fixtures/synthetic_audit_records.json) and [fixtures/README.md](fixtures/README.md).

## Acceptance gate status

| Gate | Status | Evidence / blocker |
| --- | --- | --- |
| Scope reconciliation | PASS (with explicit open dependency) | 72 direct + 1 indirect cross-source in `evidence/rule-summary.csv`; indirect rule unresolved |
| Model raw-field coverage | FAIL | `msg` missing from model for 11 direct rules; raw `msg` exists (26,997/26,997) |
| Positive fixtures for all 72 direct rules | FAIL | 0/72 rule-branch positive fixtures; only extraction-layer fixtures |
| Near-miss negative fixtures for all rule branches | FAIL | 0/72 |
| Missing-field cases for all rule branches | FAIL | 0/72 |
| Live collection/extraction/model/tstats parity | PASS for fixed window | 26,997 records, 0 identity diffs, fields agree |
| Summary parity and pending-summary handling | PASS for chosen closed window | summariesonly=true = raw; fresh fixture summary caught up |
| Rule equivalence for claimed conversions | NOT CLAIMED / OPEN | no rule was converted to model/tstats; original ESCU logic not compared against a model equivalent |
| Zero unexplained loss/duplicates | PASS for fixed window (but overall collector lag/rotation stress remains) | fixed-window identities complete; rotation backlog observed |
| Package checksums/reproducibility | PASS (offline) | deterministic package built; SHA-256 file present |
| Clean install/upgrade/rollback in lab | NOT VERIFIED | new package not installed or rolled back in lab; no pre-install snapshot for package test |
| Secret/raw-event/proprietary-SPL exclusion | PASS for package | secret scan found 0 hits; no raw events or vendor SPL in package |
| Sizing/resource cost | NOT ESTABLISHED | no production load test; no queue age/backlog metrics (UF CLI auth unavailable); no summary size measurement |

## Decision and next reproducible checks

**NOT READY.** Do not promote this candidate as production-ready. A subsequent candidate must:

1. Resolve the 11 direct rules that depend on `msg` — either add an approved, bounded extraction/model equivalent (for example reuse `audit_id`/`audit_event_id` with a reviewed rewrite) or explicitly retire/rework those rules with owner approval.
2. Resolve the cross-source Risk dependency for `14e85a390ab7` and document whether the referenced Linux Auditd risk searches are part of the release.
3. Build and run positive, near-miss negative, and missing-field fixtures for every applicable direct rule branch, using benign disposable activity where safe and synthetic isolated fixtures otherwise; record actual-vs-expected results per field and rule.
4. Run baseline original ESCU searches and reviewed model-equivalent queries independently on identical fixtures, comparing identities, multiplicities, join keys, timestamps, grouping, duplicates, and exclusions; do not claim equivalence from empty result sets.
5. Complete lab package installation, upgrade, rollback, permissions, and post-rollback verification with a pre-change snapshot.
6. Measure UF/indexer backlog, queue age, rotation behavior, summary size/latency, and disk growth under an explicit capped load test; verify zero unexplained loss/duplicates over fixed intervals.
