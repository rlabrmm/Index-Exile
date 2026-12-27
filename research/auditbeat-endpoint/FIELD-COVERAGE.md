# Endpoint field coverage under load — 2026-12-26

[Auditbeat research overview](README.md) · [Project overview](../../README.md)

The two Endpoint datasets returned 4,526 matching events. The most consequential gaps were parent process identity and the user and process responsible for file changes.

## Workload and reconciliation

On Ubuntu 22.04 with Auditbeat 9.5.9 and Splunk Enterprise 10.4.2, 500 iterations ran touch, stat, mv, sha256sum and rm in a unique watched directory. The test removed its temporary files. The search covered 15:25:43–15:26:18 Tehran time (epoch 1798286143–1798286178). It selected the five commands by working directory and process name, and file changes by path below that directory. The source was ixe:auditbeat in linux. Helper commands and the directory itself were excluded. Whole-window raw/model totals (13,256 raw, 3,558 Processes, 2,031 Filesystem) are a different cohort than the target-command cohort (2,500 expected / 2,497 observed / 2,029 file events) and than the broader process-name predicate used in BY probes (2,501 minimal groups including curl); these cohorts must not be equated.

| Evidence | Count |
| --- | ---: |
| Local auditd EXECVE records for the five commands | 2,500 |
| Matching Auditbeat executions | 2,497 (99.88%) |
| Endpoint.Processes | 2,497 |
| Auditbeat file_integrity events below the directory | 2,029 |
| Endpoint.Filesystem | 2,029 |

The three missing executions were touch, stat and mv in iteration 364. The kernel lost counter stayed at zero. The cause remains unresolved. Matching totals alone do not prove event-level uniqueness.

The final model searches ran about 17 minutes after the workload began. The UF shared its queue with other inputs, including rotated audit logs. Its throughput limit temporarily rose from 256 to 2,048 KB/s and returned to 256 KB/s. This timing is not a steady-state benchmark. An intermediate summaries-only check confirmed 650 Processes and 496 Filesystem events. Full acceleration of all 4,526 events was not verified.

## Field results

The review compared the installed Endpoint definition, including calculated fields, with the output of each datamodel search. Empty includes missing columns, nulls and blank strings. Unknown means the normalized value contained the word unknown. A populated value does not establish semantic correctness. Counts apply to each listed field individually.

### Processes — 39 fields, 2,497 events

| Result | Fields |
| --- | --- |
| Populated throughout | action, dest, os, parent_process_id, process, process_current_directory, process_exec, process_id, process_name, process_path, tag, user, user_id, vendor_product |
| Unknown throughout | loaded_file, original_file_name, parent_process, parent_process_name, parent_user |
| Empty throughout | cpu_load_percent, mem_used, parent_process_exec, parent_process_hash, parent_process_guid, parent_process_path, process_hash, process_guid, process_integrity_level, dest_is_expected |
| Also empty throughout | All ten shared fields below |

### Filesystem — 26 fields, 2,029 events

| Result | Fields |
| --- | --- |
| Populated throughout | action, dest, file_path, vendor_product |
| Unknown throughout | file_acl, user |
| Empty throughout | file_access_time, file_create_time, image, process_guid, process_id, tag |
| Also empty throughout | All ten shared fields below |
| Unknown in 999 events (49.2%) | file_hash |
| Unknown in 998 events (49.2%) | file_name |
| Empty in 998 events (49.2%) | file_modify_time, file_size |

The Filesystem tag column was empty in the model output despite successful dataset selection. Verify the projected field separately from event tagging.

| Action | Events | Unknown name | Unknown hash | Empty size | Empty modification time |
| --- | ---: | ---: | ---: | ---: | ---: |
| created | 991 | 2 | 3 | 2 | 2 |
| moved | 500 | 500 | 500 | 500 | 500 |
| deleted | 493 | 493 | 493 | 493 | 493 |
| attributes_modified | 45 | 3 | 3 | 3 | 3 |
| Total | 2,029 | 998 | 999 | 998 | 998 |

### Shared empty fields

dest_bunit, dest_category, dest_priority, dest_requires_av, dest_should_timesync, dest_should_update, user_bunit, user_category, user_priority and cim_entity_zone. Check asset, identity and zone enrichment separately from collector coverage.

## Follow-up checks

1. Investigate the three execution gaps and UF backlog. Compare source records, indexed events and summaries over the same bounded interval.
2. Correlate parent and actor evidence using host, time and process identity. Do not substitute file ownership for the acting user.
3. Derive missing names from paths where possible. Check whether hashes and metadata were captured before moves and deletions. Preserve missing values when evidence is unavailable.
4. Repeat the [acceptance searches](README.md#acceptance-and-rollback) with a fresh test directory and compare both acceleration modes. This workload did not evaluate Ports, Services or Registry.
