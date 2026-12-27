# Linux ESCU compatibility with the Auditbeat to CIM Endpoint pipeline

[Research overview](README.md) · [Field coverage and load test](FIELD-COVERAGE.md) · [Verification, tests and rollback](VERIFICATION.md)

**Question.** Which Linux detections in the installed Splunk Enterprise Security Content Update (ESCU) can operate on the current Auditbeat to CIM Endpoint pipeline, which lose events or context, and what is the minimum change that restores them?

**Answer (v3 independent evaluation, retained by v4).** On the allowlisted 263-rule dependency input derived from original saved searches and macros, with predictions frozen before historical comparison and roles/operators independently parsed from SPL, the predicted outcomes are: **144** `predicted_group_collapse_without_fillnull` (ESCU `BY` fields that are empty/unknown on the Auditbeat-to-CIM path), **109** `not_compatible_as_written` (source not emitted by this pipeline), **7** `review_required` (unsupported syntax or unresolved dependencies), **1** `predicted_selection_loss`, **2** `windows_only_values`, and **0** predicted compatible or context-only passes. The dominant failure mode is not ingestion alone: ESCU `tstats BY` lists include CIM fields that `TA-ixe-endpoint` maps but Auditbeat does not populate, so groups collapse without a reviewed `fillnull_value`. The earlier 267-rule counts (148 lost-matches, 116 not-compatible-as-written, 2 windows-only-values, 1 context-loss-only, 0 fully-compatible; 3,255 edges, 318 fields) remain reconciliation references only and were not tuned to. **V4 update:** identity-level delivery reconciliation, Endpoint aggregate-only labeling, FIM controls, three repeated post-change 500-iteration bursts, temporary receive-buffer localization/restoration and updated reports are documented in §12 and [VERIFICATION.md](VERIFICATION.md); overall status is `INCOMPLETE` because the temporary buffer change was restored, Endpoint join coverage is unavailable, the benchmark remains partial, and historical v3 loss remains preserved as failed.

**Scope.** This is a read-only compatibility study. No detection was enabled or modified, no alert action was executed, no audit rules were changed, and `Linux_Auditd` remains the independent main release. Full private inventories, rule SPL and raw events are deliberately kept out of Git; only aggregate matrices and redacted representative examples are published here.

## 1. Environment and versions

| Component | Installed version / value |
| --- | --- |
| Splunk Enterprise | 10.4.2, build `33c3bf42cd73` |
| Host kernel | Linux 5.15.0-191-generic (Ubuntu 22.04), 4 cores, 3875 MB RAM |
| Splunk Enterprise Security | 8.3.0 |
| ESCU (`DA-ESS-ContentUpdate`) | 6.13.0, build `20261217212146` |
| CIM (`Splunk_SA_CIM`) | 6.4.0 |
| `Splunk_TA_nix` | 10.4.0 |
| Endpoint add-on | `TA-ixe-endpoint` (lab configuration in this directory) |
| Collector | Auditbeat 9.5.9, multicast auditd module, NDJSON spool, UF to `127.0.0.1:9998` |
| Index and sourcetype | `index=linux sourcetype=ixe:auditbeat` |

## 2. Official and installed sources

- Elastic Auditbeat reference: <https://www.elastic.co/docs/reference/beats/auditbeat>
- Elastic auditd module: <https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-auditd>
- Elastic file output: <https://www.elastic.co/docs/reference/beats/auditbeat/file-output>
- Installed CIM `Endpoint` model (`Splunk_SA_CIM/default/data/models/Endpoint.json`, retrieved through `eai:data`): authoritative definitions of `Processes` and `Filesystem`, including `fillnull` calculated fields that write the literal string `unknown`.
- Installed ESCU saved searches (`/servicesNS/-/DA-ESS-ContentUpdate/saved/searches`) and effective macros, eventtypes, tags, props and transforms from the management API.
- [Field coverage and test method](FIELD-COVERAGE.md) for the 2026-12-26 load-window ground truth.
- Splunk documentation for `tstats`, CIM and ESCU was not fetched in this session (web access was unavailable); statements about `tstats` behavior are verified directly against the installed server.

## 3. Methodology

1. **Inventory.** Enumerated every saved search in `/servicesNS/-/-/saved/searches` (2567) and in the ESCU namespace (2391), including disabled definitions, with app, owner, permissions, correlation flags and metadata. Reconciled ESCU-owned (`acl_app=DA-ESS-ContentUpdate`) 2309 rules with the other apps: `SplunkEnterpriseSecuritySuite` 69, `monitoringlinux` 8, `Splunk_SA_CIM` 5. No duplicate rule names across apps and no local overrides were found. All 2309 ESCU rules are disabled with admin/global permissions; 2268 have `correlationsearch.enabled=1`.
2. **Triage.** Classified the 2309 ESCU rules by metadata and effective SPL into `windows-only` 843, `other` 661, `windows-primary-endpoint-dm` 538, `linux` 254, `linux-and-other` 9 and `endpoint-dm-generic` 4. The Linux-relevant study population is **267 rules** (254 + 9 + 4), including generic Linux-capable detections with no "Linux" in the title and rules that query raw telemetry or other data models.
3. **Knowledge expansion.** Expanded nested macros with argument substitution in namespace order, plus eventtypes, tags and CIM calculated fields. Resolved `security_content_summariesonly` to `summariesonly=0 allow_old_summaries=1 fillnull_value=null` (unquoted), which does not replace missing values with a literal string. Tracked cycles and missing dependencies; unresolved dynamic names are reported as limitations rather than inferred.
4. **Dependency matrix.** Produced machine-readable rule-to-field and field-to-rule tables (`3255` rows, `318` unique fields) with dataset, dependency path, role (selection, grouping, aggregation, enrichment, display), negation, null/unknown behavior, coverage label and impact.
5. **Compatibility verdicts.** Classified each rule using effective SPL source and bounded live field evidence, never field presence alone:
   - `not-compatible-as-written`: effective SPL requires raw `auditd`, `sysmon:linux`, `osquery`, `linux_messages_syslog` or other telemetry not emitted by `ixe:auditbeat`.
   - `lost-matches`: CIM query whose `tstats BY` list or `WHERE` selection contains a zero-populated field, or whose exact `WHERE` match targets a field that CIM fills with literal `unknown`.
   - `windows-only-values`: CIM query whose selection values are exclusively Windows executables or Windows paths.
   - `context-loss-only`: populated BY/selection fields, but output or enrichment fields are `unknown` or partial.
   - `fully-compatible`: no empty, unknown or partial dependency.
6. **Live bounded verification.** Over the finalized 2026-12-26 load window (15:25:43–15:26:18 Tehran, epoch `1798286143`–`1798286178`) the pipeline produced `13,256` raw `ixe:auditbeat` events, `3558` `Endpoint.Processes` events and `2031` `Endpoint.Filesystem` events; `summariesonly=false` and `true` agreed at `3558/3558` and `2031/2031`. Acceleration is enabled (`cron 3-58/5 * * * *`, earliest `-1w`, `max_concurrent=1`). Field presence was measured with bounded `tstats` counts excluding literal `unknown`, and SPL semantics were tested with isolated `BY` field probes. All 151 CIM-endpoint rules were additionally executed in read-only `search/jobs/export` mode with `head 1 | stats count` and no alert actions: **0 parser errors**.

## 4. Inventory and verdict matrix

| Study layer | Count |
| --- | ---: |
| All saved searches across apps | 2567 |
| ESCU-namespace saved searches | 2391 |
| ESCU-owned detections | 2309 |
| Linux-relevant study population | 267 |
| CIM Endpoint effective SPL | 151 |
| Non-CIM / raw-telemetry effective SPL | 116 |
| Dependency matrix rows / unique fields | 3255 / 318 |

| Verdict | Rules | Share of 267 | Meaning |
| --- | ---: | ---: | --- |
| `lost-matches` | 148 | 55.4% | Zero-populated BY/WHERE fields drop rows or prevent exact matches |
| `not-compatible-as-written` | 116 | 43.4% | Telemetry source not produced by the Auditbeat pipeline |
| `windows-only-values` | 2 | 0.7% | Windows-only `.exe` or drive-path predicate |
| `context-loss-only` | 1 | 0.4% | Runs, but notable/event context is degraded |
| `fully-compatible` | 0 | 0.0% | No rule is free of empty, unknown or partial dependencies |

Effective SPL source of the 116 non-CIM rules: `auditd-raw` 72, `other` 31, `linux-syslog` 7, `sysmon-linux-raw` 4, `osquery-raw` 2. These require `sourcetype=auditd` key/value fields (`type`, `a0`..., `proctitle`, `audit_id`), `sysmon:linux`, `osquery` column fields, or raw syslog messages that are not present in ECS Auditbeat JSON.

Among the 148 `lost-matches` rules, 119 query `Endpoint.Processes` only, 28 query `Endpoint.Filesystem` only, and 1 queries both.

## 5. Field dependency and coverage matrix

Live coverage over the load window (`3558` Processes, `2031` Filesystem). `zero` means no non-null value, `unknown` means the CIM calculated field wrote the literal string `unknown`, `partial` means a real value exists only for a subset of events.

### 5.1 Processes

| Coverage | Fields | Measured evidence |
| --- | --- | --- |
| Populated | `action`, `dest`, `os`, `parent_process_id`, `process`, `process_current_directory`, `process_exec`, `process_id`, `process_name`, `process_path`, `tag`, `user`, `user_id`, `vendor_product` | 3558/3558 for each listed field; `tag` multivalue |
| Partial (whole-window) | `process_hash` 12/3558, `process_guid` 13/3558 | Mapped in `props.conf`, but ECS `process.hash.*` / `process.entity_id` rarely present; not safe for BY/grouping or exact selection |
| Empty throughout | `cpu_load_percent`, `mem_used`, `parent_process_exec`, `parent_process_hash`, `parent_process_guid`, `parent_process_path`, `process_guid`, `process_hash`, `process_integrity_level` | 0/3558; parent CIM fields mapped from absent `process.parent.*` and `process_integrity_level` is Windows-only |
| Literal `unknown` | `loaded_file`, `original_file_name`, `parent_process`, `parent_process_name`, `parent_user` | 3558/3558 literal `unknown` from CIM `fillnull` calculations |

### 5.2 Filesystem

| Coverage | Fields | Measured evidence |
| --- | --- | --- |
| Populated | `action`, `dest`, `file_path`, `vendor_product` | 2031/2031 |
| Partial | `file_name` 1031/2031, `file_hash` 1030/2031, `file_size` 1031/2031, `file_modify_time` 1032/2031 | Real on created/attributes_modified; empty or `unknown` on moved/deleted file_integrity events |
| Literal `unknown` | `file_acl`, `user` | 2031/2031 literal `unknown`; file owner must not be used as the acting user |
| Empty throughout | `file_access_time`, `file_create_time`, `image`, `process_guid`, `process_id`, `tag` | 0/2031 |

### 5.3 Highest-impact gap fields

Counts are rules in the 267-rule study population that reference the field (dependency matrix) and rules whose `BY` list contains the field (compatibility evaluation).

| Field | Coverage | Dependent rules | In `BY` | Primary impact |
| --- | --- | ---: | ---: | --- |
| `Processes.process_hash` | empty | 118 | 116 | Drops all `tstats` groups |
| `Processes.process_guid` | empty | 116 | 114 | Drops all `tstats` groups |
| `Processes.original_file_name` | unknown | 113 | 0 | False positives on wildcard matching; false negatives on exact name checks |
| `Processes.parent_process_name` | unknown | 109 | 0 | Parent-child correlation impossible |
| `Processes.parent_process` | unknown | 107 | 0 | Parent command-line correlation impossible |
| `Processes.parent_process_path` | empty | 107 | 103 | Drops all `tstats` groups |
| `Processes.parent_process_exec` | empty | 106 | 102 | Drops all `tstats` groups |
| `Processes.parent_process_guid` | empty | 105 | 103 | Drops all `tstats` groups |
| `Processes.process_integrity_level` | empty | 105 | 103 | Drops all `tstats` groups (Windows-only concept) |
| `Filesystem.file_name` | partial | 29 | 0 | ~49% unknown, concentrated in moved/deleted events |
| `Filesystem.process_guid` | empty | 29 | 28 | Drops all `tstats` groups |
| `Filesystem.process_id` | empty | 29 | 26 | Drops all `tstats` groups |
| `Filesystem.user` | unknown | 29 | 0 | File actor attribution unavailable |
| `Filesystem.file_access_time` | empty | 24 | 21 | Drops all `tstats` groups |
| `Filesystem.file_create_time` | empty | 24 | 21 | Drops all `tstats` groups |
| `Filesystem.file_acl` | unknown | 21 | 0 | Permission-change rules cannot match ACL values |

Additional shared empty CIM enrichment fields (`dest_bunit`, `dest_category`, `dest_priority`, `dest_requires_av`, `dest_should_timesync`, `dest_should_update`, `user_bunit`, `user_category`, `user_priority`, `cim_entity_zone`) come from asset/identity/zone lookup configuration, not from Auditbeat.

### 5.4 SPL semantics that drive the verdicts

- `tstats ... BY <fields>` excludes a group when any `BY` field is null. Because `security_content_summariesonly` expands with unquoted `fillnull_value=null`, the empty CIM fields remain null and **the entire query returns zero rows** as soon as one is listed in `BY`.
- CIM `fillnull` calculations write the literal string `unknown` for `original_file_name`, `parent_process`, `parent_process_name`, `parent_user`, `file_acl` and `Filesystem.user`. Wildcard predicates such as `*curl*` can match `unknown` (false-positive risk), while exact name or negation predicates cannot match real values.
- `summariesonly=false` and `true` both returned the same event counts in the finalized window, so the loss is not a delayed-summary artifact.

**Controlled proof (load window, read-only).**

| Probe | Result |
| --- | --- |
| ESCU-style 20-field `BY` list on `Endpoint.Processes`, with positive command predicate | `0` groups |
| Minimal covered-field `BY` list on the same predicate | `2501` groups / `2501` events |
| Minimal `BY` + `parent_process_exec` / `parent_process_guid` / `parent_process_path` / `process_guid` / `process_hash` / `process_integrity_level` individually | `0` groups for each |
| `Endpoint.Filesystem` minimal `BY` + `process_guid` / `process_id` / `tag` / `file_access_time` / `file_create_time` / `image` individually | `0` groups for each |
| `curl` executions grouped by covered `BY` fields, then with `process_guid` or `process_hash` added | `4` events vs `0` groups |

**Representative redacted examples** (detection names only, no proprietary SPL): `ESCU - Curl Execution with Percent Encoded URL - Rule`, `ESCU - Linux Ingress Tool Transfer Hunting - Rule` and `ESCU - Suspicious Linux Discovery Commands - Rule` all list `process_guid`, `process_hash`, `parent_process_guid`, `parent_process_path`, `parent_process_exec` and `process_integrity_level` in `BY`. `ESCU - Linux System Network Discovery - Rule` has populated `BY` fields but loses `original_file_name`, `parent_process`, `parent_process_name` and `parent_user` context.

## 6. Prioritized findings

| Priority | Finding | Affected rules | Root cause | Measured loss |
| --- | --- | ---: | --- | --- |
| P1 | Six `Processes` fields in ESCU `BY` lists are empty | 102–116 per field | `props.conf` maps `EVAL` fields that depend on ECS `process.entity_id`, `process.hash.*`, `process.parent.*` and Windows `process.integrity_level`, which Auditbeat does not emit | Every matching `tstats` query returns 0 rows |
| P2 | Six `Filesystem` fields in ESCU `BY` lists are empty | 21–28 per field | `file_integrity` events do not carry `file.atime`, `file.created`, `process.*` actor fields or `tag` in the CIM projection | Every matching `tstats` query returns 0 rows |
| P3 | Parent identity and original file name are literal `unknown` | 107–113 | CIM `fillnull` calculations; Auditbeat auditd module lacks parent command/name/hash correlation | Parent-child logic and exact-name predicates fail; wildcard predicates risk false positives |
| P4 | File actor, ACL and moved/deleted file metadata missing | 21–29 | `file_integrity` provides path, size, hash and mtime on create/modify, not acting user or ACL; moved/deleted events lack full metadata | Actor/permission rules cannot match; ~49% unknown name/hash |
| P5 | 116 rules query non-CIM raw telemetry | 116 | `auditd-raw`, `sysmon:linux`, `osquery`, `linux_messages_syslog`, other models | No match against `ixe:auditbeat` without a separate feed or reviewed conversion |
| P6 | Windows-only selection values and Windows-only CIM concepts | 2 + 103 `BY` uses | `.exe`, drive/UNC paths, `process_integrity_level` | Not applicable to Linux hosts |

## 7. Minimum changes to restore compatibility

Apply in this order. Prefer extraction and mapping over collection, and collection or verified enrichment over changing detections. Do **not** invent GUIDs or hashes, do **not** substitute file ownership for the acting user, do **not** use current file hashes for historical events, and do **not** fill missing evidence with placeholders just to make `BY` lists pass.

1. **Remove structurally impossible fields from ESCU `BY` lists first (largest immediate gain, 148 rules).** For local reviewed copies of ESCU detections, delete `process_guid`, `process_hash`, `parent_process_guid`, `parent_process_path`, `parent_process_exec`, `process_integrity_level` from `Endpoint.Processes` `BY` lists, and `process_guid`, `process_id`, `tag`, `file_access_time`, `file_create_time`, `image` from `Endpoint.Filesystem` `BY` lists. Keep the original selection predicates and use `values()` for context you still want to display instead of grouping on it. This addresses the proven zero-group failure without fabricating data.
2. **Supply genuine parent identity where the kernel and Auditbeat can provide it (P1/P3).** Review the Auditbeat auditd configuration and active audit rules to capture parent `EXECVE` context and `process.parent.*` / `process.entity_id` where available, then extend `TA-ixe-endpoint` `props.conf` mappings for the fields that actually appear. Correlate by host, audit serial/time and process lifetime; handle PID reuse. Keep `Linux_Auditd` as the independent main release and leave audit rule ownership with auditd.
3. **Derive safe context from indexed evidence only.** Populate `original_file_name` from a verified basename of `process_name`/`process_path` only if it does not break existing Windows semantics; do not leave CIM `fillnull` writing `unknown` into predicates that use wildcards. For `Filesystem`, map real `file.name` from `file.path` only where the path is unambiguous and never for moved/deleted placeholder rows.
4. **Resolve file actor and process attribution honestly (P4).** If actor attribution is required for detections, enable or add verified Linux audit `PROCTITLE`/`SYSCALL` context or a reviewed enrichment source rather than setting `Filesystem.user` from file owner. Treat ACL fields as unsupported until a source emits them.
5. **Handle non-CIM detections deliberately (P5).** Either keep the standalone `Linux_Auditd` model and its reviewed conversion candidates for `auditd-raw` rules, or plan reviewed conversions to CIM where the semantics hold. Do not point raw `auditd` rules at `ixe:auditbeat` without conversion. Sysmon for Linux, osquery and Linux syslog rules require their own telemetry.
6. **Retire Windows-only predicates (P6) on Linux scopes.** Exclude `mstsc.exe` and `cmd.exe /c` rules from Linux detection scopes; remove Windows-only `process_integrity_level` from Linux `BY` lists.

Configuration files in this directory (`auditbeat.yml`, `props.conf`, `eventtypes.conf`, `tags.conf`, `receiver.conf`, `uf.conf`, `ixe-rotate`) reproduce the lab setup. They are not release installation requirements and have not been changed by this study.

## 8. Before and after measurements

**Measured baseline (before any change).** Over the finalized load window: `3558` `Endpoint.Processes` and `2031` `Endpoint.Filesystem` events; `0/3558` for `parent_process_exec`, `parent_process_guid`, `parent_process_path`, `process_integrity_level`, `cpu_load_percent`, `mem_used`; `12/3558` `process_hash`; `13/3558` `process_guid`; `0/2031` for `file_access_time`, `file_create_time`, `image`, `process_guid`, `process_id`, `tag`; `1031/2031` `file_name`; `1030/2031` `file_hash`. All 151 CIM rules parsed and executed read-only with 0 parser errors, but 148 of 267 Linux-relevant rules are predicted to lose matches by the controlled `BY` probes.

**Expected after Step 1 only (not yet measured).** Removing zero-populated `BY` fields from local reviewed copies should convert most of the 148 `lost-matches` rules into matching queries, with context still degraded where parent/actor fields remain `unknown`. This projection must be verified by repeating the [live read-only checks](VERIFICATION.md) after the change; no post-change measurement is claimed in this report.

**Expected after Steps 1–4 (not yet measured).** Restoring genuine parent identity and file actor evidence would additionally recover parent-child correlation rules and reduce `unknown` context. Volume, backlog and detection quality must be measured before/after with a fresh bounded workload.

## 9. Remaining limitations and blocked checks

- **Access blockers resolved for this session:** SSH/sudo host checks and verified-TLS management API access succeeded, and host facts (`auditctl -s/-l`, clock/sync state, disk, services, spool/UF flow) were collected. Historical iteration 364 audit.log lines are no longer recoverable because audit.log retention rotated past the 2026-12-26 load window; a new-workload iteration 364 was traced from audit records to spool NDJSON.
- **Archived v3 500-iteration workload:** independent `/var/log/audit/audit.log*` ground truth is **2,500** target executions; the spool and index retained **2,487**; **13** unique auditd serials were absent from both spool and index (0.52%, collector-side observed loss under burst; `auditctl lost` remained 0 and Auditbeat monitoring showed nonzero/flux `reassembler_seq_gaps`). That archived run remains preserved as failed (`results/live-acceptance-20261227-full.json` hash unchanged). V4 identity-level trials and localization (including the temporary receive-buffer experiment and restoration) are in §12; they do not retroactively change the archived v3 verdict.
- **Management API TLS is verified:** the legacy v1 Splunk CA lacks X.509v3 basicConstraints, so Python `ssl` rejects it; OpenSSL `s_client -partial_chain -verify_return_error -verify_hostname <cn>` plus explicit CA and certificate CN establishes full signature, validity and hostname verification with no insecure fallback.
- **Static verdicts are conservative.** The 263-rule allowlist uses original authorized SPL, expanded macros and independently parsed roles/operators, not full per-rule positive/negative live fixtures for every rule. Rules with lookups, subsearches, joins/unions or dynamic macro arguments remain `review_required`; asset/identity/zone lookup fields (`dest_bunit`, `user_bunit`, `cim_entity_zone`, etc.) are outside this endpoint collector scope.
- **Historical negative BY/selection evidence from v2 is retained separately:** earlier counts and denominators are preserved as reconciliation references and are never used as the v3 evaluator input.
- **Performance and acceleration benchmark is partial/blocked:** lag, CPU/RSS, queue, disk, raw-byte volume and representative search latencies were measured on host; matched repeated index-lag runs, isolated Linux_Auditd resource attribution, actual license-accounting bytes, per-run acceleration attribution and steady-state behavior remain blocked/unmeasured and are never estimated.

## 9.1 V2 remediation/validation status (2026-12-27)

- Offline evaluator fixed: schema validation rejects inconsistent totals/duplicate classes/empty suites/malformed dependencies; fixtures carry numerator/denominator/scope/action/evidence ID; partial fields are treated as unsafe for BY/exact selection; OR/NOT/wildcard/unknown-literal regression cases added; same engine evaluated the recovered normalized 267-rule matrix (`148 lost_matches, 116 not_compatible_as_written, 2 windows_only_values, 1 compatible_with_context_loss`).
- Live runner fixed: verified TLS only (no insecure fallback), `index=linux sourcetype=ixe:auditbeat` on every primary probe including isolated BY fields, separate `index=main` leakage check, response completeness/API-error checks, explicit exit codes (`0` pass, `1` assertion failure, `2` blocked/incomplete), mocked self-test covering exit paths and contamination/failure cases.
- Sanitized machine-readable outputs are in `results/` (`manifest.json`, `rules.csv`, `dependencies.csv`, `fields.csv`, `checks.json`, `benchmark.csv`, `schema.json`). Rule IDs are anonymized; no proprietary SPL, host identifiers, raw events or credentials.
- Overall v2 status was **INCOMPLETE**; see §11 for v3 verified-TLS baseline/acceptance results. v3 proof does not retroactively change v2 artifacts.

## 10. Acceptance criteria and rollback

Acceptance criteria, offline and opt-in live test commands, fixtures and rollback procedure are documented in [VERIFICATION.md](VERIFICATION.md). In short: acceptance requires (1) zero parser errors, (2) matching tstats groups with covered `BY` lists and positive control, (3) no fabricated values for empty fields, (4) unchanged `Linux_Auditd` main release, and (5) no enabled or modified detections in the lab. Rollback restores the original props, UF outputs, inputs and rotation policy without discarding spooled data.


## 11. V3 independent evaluation and measured remediation status (archived 2026-12-27; v4 update in §12)

V3 separates software tests, independent inventory evaluation, live baseline reproduction, remediation acceptance and benchmarking. Machine-readable sanitized evidence is in `results/`: `rule_input.v1.json`, `measurements.v1.json`, `predictions.v1.json`, `rules.csv`, `dependencies.csv`, `fields.csv`, `verdict-diff.csv`, `gate1-self-test.json`, `live-baseline-20261226.json`, `live-acceptance-20261227-full.json`, `mapping-alternatives-20261227.json`, `benchmark.json`, `checks.json`, and `manifest.json`. The v3 failed acceptance below is preserved as the `archived_failed` role; current active v4 results are in §12 and `checks.json`.

| Gate / status | Result |
| --- | --- |
| Software tests (offline) | `PASS`: Gate 1 self-test 22/22 (strip/shuffle/invert label invariance, controlled predicate/distribution changes, OR, negation, missing vs literal unknown, partial BY, multivalue, unsupported syntax, malformed/empty, deterministic replay); Gate 2 validator and corruption tests pass; Gate 3 mock-only self-test passes all exit paths (`0/1/2`) and persistence checks |
| Real inventory evaluation | `PASS` as independent evaluation: 263 allowlisted rules, 3,260 dependency edges; predictions frozen with `input_fingerprint`/`coverage_fingerprint`; `observed_event_loss_included=false`; see §1 answer counts |
| Live baseline (verified TLS, read-only) | `baseline_defect_reproduced`: historical window `13256` raw, `3558` Processes both summary modes, `2031` Filesystem both modes, minimal BY control `2501` groups/events, full BY without fillnull `0` groups, with `fillnull_value=null` `2501` groups; `index=main` leakage `0`; no alert action/enablement |
| Mapping alternatives | Evidence-backed local reviewed copy only: FIM historical window has 2,031 events with `file.path`, 1,031 with `file.name`; search-time equivalent `coalesce('file.name', replace('file.path', "^.*/", ""))` produces 2,031 names and changes 0 existing values. Local `props.conf` documents this alternative; production `TA-ixe-endpoint` is unchanged. Original full BY collapses, isolated zero BY fields collapse, reduced BY yields groups, and `fillnull_value=null` exposes groups with artificial literals |
| Remediation acceptance (verified TLS) | **FAILED**: 500-iteration workload with independent audit.log ground truth 2,500; indexed target events `2487` (reduced BY `2487`, full BY with fillnull `2487`, Filesystem marker `0`, main leakage `0`). All 13 missing serials were absent from spool and index; see §9. |
| Benchmark | **PARTIAL_BLOCKED**: measured Auditbeat CPU ~3.26 cores average over the 30s workload interval, RSS peak ~71.9 MB (cgroup ~125.6 MB), spool 2.207 GB, output 38.2 MB/17,600 acked events in that interval, queue peak 1615/3200 (50.5%), e2e lag p50 5650.3 s / p95 5659.1 s / max 5660.9 s for 2,487 Auditbeat target events under UF maxKBps throttle; Linux_Auditd raw marker events retained lag p50 62.8 s / p95 72.1 s (incomplete cohort: 668 EXECVE lines). Representative search latency p50: Endpoint CIM raw tstats 2304 ms vs summary 754 ms (same 2497 groups/events on historical window). Actual license accounting, isolated Linux_Auditd CPU/RAM, repeat index-lag, per-run acceleration cost and steady-state are blocked; never estimated. |

**Residual blockers:** (1) Auditbeat spool/index lost 13 of 2,500 target events during the burst (collector-side); fixing requires a reviewed Auditbeat/UF configuration or resource-control change, which is not authorized here; (2) repeated short runs (25 iterations each) showed 125/125 events in spool for both Auditbeat repeat runs, while Linux_Auditd raw indexed 127 EXECVE lines for run 1 (including 2 scaffolding) and did not index run 2 within the bounded observation because of audit.log rotation/tail timing; (3) no production configuration was changed, no detections enabled/modified, no alert action fired, and `Linux_Auditd` remains the independent main release.

**Exact v3 offline rebuild/verification commands (no secrets):**

```bash
python3 tests/build_rule_input.py --saved-searches <private-originals.json> --dependency-matrix <private-matrix.json> --knowledge <private-macros.json>
python3 tests/build_measurements.py --canonical-probes <private-canonical-probes.json>
python3 tests/offline_field_audit.py --self-test --out results/gate1-self-test.json
python3 tests/offline_field_audit.py
python3 tests/build_reports.py --private-compat <private-compat_final.json> --out-corruption <out-corruption.json>
python3 tests/build_reports.py --verify
```

**Rollback:** unchanged from [VERIFICATION.md](VERIFICATION.md); no production change was made for v3, so rollback is limited to restoring any reviewed local copies before deployment.

## 12. V4 identity-level delivery, localization and updated status (2026-12-27)

V4 replaces count-only workload checks with a frozen independent `/var/log/audit/audit.log*` multiset, one execution per audit event (`salted_host|salted_boot|event_time_ms|serial`), bounded per-ID extraction across relevant spool rotations and a completion-/pagination-checked raw index query, separate Endpoint aggregate-only labeling, and known FIM positive/negative controls in a dedicated watched directory. Details, commands and regression coverage are in [VERIFICATION.md](VERIFICATION.md).

- **Predictions unchanged and independent:** 263 rules / 3,260 dependency rows; 144 predicted grouping-collapse-without-fillnull remain predictions, never promoted into measured per-rule test outcomes. Stable-ID reconciliation: 267 prior → 263 mapped current (0 prior-only/current-only stable IDs, 4 unmapped prior entries).
- **Archived v3 failure preserved:** `live-acceptance-20261227-full.json` remains unchanged (`2,500` expected, `2,487` observed, `13` missing; `missing_ids_published=false`), with original profile hash.
- **New v4 trials (`results/live-trial-reconciliation.json`, sanitized profiles/results in `results/v4-trials/`):**
  - Default buffer (`net.core.rmem_default=212992`, Auditbeat AUDIT multicast socket `rb=212992`): smoke 15/15 and paced 2,500/2,500 passed; burst 1 **failed** (2,497/2,500 spool and index, 3 missing); burst 2 **failed** (2,498/2,500, 2 missing) with the multicast socket kernel drop counter `fd8` increasing by **80** (`883366 → 883446`) while `auditctl lost=0` and independent audit.log was complete. FIM controls passed (5 positive, 0 negative) in all trials.
  - One reversible runtime-only change — `net.core.rmem_default=16777216`, `net.core.rmem_max=16777216`, Auditbeat restarted only — gave socket `rb=16777216` and drop counter 0. Smoke/paced passed; three repeated 500-iteration bursts (9.827 s, 9.533 s, 8.966 s) each matched **2,500/2,500** at both spool and index boundaries with 0 missing/unexpected/duplicate/ambiguous/payload-mismatch, FIM 5/5 and drop delta 0.
  - **Restored and verified:** sysctl values back to `212992/212992`, Auditbeat socket `rb=212992` drops 0, auditd PID unchanged, 207 rules loaded, services active, kernel auditing `enabled 0`, trial FIM directory removed. No config file, audit rule or detection was changed.
- **Localization:** the pre-change burst loss occurred before spool, correlated with Auditbeat's AUDIT multicast netlink socket kernel receive-drop counter, and disappeared when that socket's receive buffer was enlarged; it was not index pagination/filtering, CIM mapping or FIM. Passing under the temporary raised buffer does **not** prove the historical v3 13/2,500 loss had the same cause, and the restored default buffer remains a residual risk.
- **Status:** `checks.json` overall **INCOMPLETE** (not promoted to PASS). Current active acceptance identity multiset: `PASS` (2,500/2,500); ingestion `PASS` for the tested post-change burst; CIM summary `aggregate_only`; Endpoint reconciliation `NOT_JOINED` (aggregate-only); FIM `PASS`; archived failed acceptance preserved `failed`; benchmark `PARTIAL_BLOCKED`; software/Gate 1/Gate 2 self-tests `PASS`.

**V4 rollback (already verified):** restore `sysctl -w net.core.rmem_default=212992 net.core.rmem_max=212992`, restart Auditbeat, run `auditctl -e 0` (Auditbeat restart can re-enable kernel auditing), verify sysctl values, socket `rb212992`, auditd PID/rules 207, `enabled 0`, then remove the empty `/usr/local/bin/ixe-fim-control` directory. `Linux_Auditd` remains the independent main release; no production/detection change was made.
