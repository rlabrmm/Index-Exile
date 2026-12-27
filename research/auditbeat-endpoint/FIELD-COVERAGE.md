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


## V3 independent acceptance workload — 2026-12-27

The v3 500-iteration workload ran the same five commands (`touch`, `stat`, `mv`, `sha256sum`, `rm`) against unique marker paths in a dedicated temporary directory. Commands were executed as an unprivileged user and were independently counted from `/var/log/audit/audit.log*`, not from Auditbeat or Splunk.

| Evidence | Value |
| --- | ---: |
| Independent audit.log EXECVE target commands | 2,500 (500 per command) |
| Expected unique auditd serials | 2,500 |
| Indexed marker-scoped Auditbeat target events | 2,487 (99.48%) |
| Indexed `Endpoint.Processes` marker target events (raw/summary) | 2,487 / 2,487 |
| Missing target serials checked in retained spool files | 13 absent (0 found) |
| Missing target serials absent from index (all-day query) | 13 |
| `Endpoint.Filesystem` marker events | 0 (workload touched only `/tmp`, outside file_integrity watches) |
| `index=main` leakage | 0 |
| Linux_Auditd raw `linux_audit` marker EXECVE lines retained | 668 (plus 798 PATH lines) from rotated audit.log.1/.3, incomplete cohort |

Note: for the full workload the authoritative independent check is the serial-level comparison between audit.log and the index; 13 serials were absent from index and, on a later spool scan, also absent from the retained spool files. Auditbeat monitoring showed nonzero/flux `reassembler_seq_gaps` during the burst, while kernel `auditctl -s` reported `lost 0` and `backlog 0`; the gap metric value is not used as an exact loss count because it showed integer-overflow-like values. A separate 200-iteration diagnostic workload later showed all 1,000 expected serials in the spool after delayed flush, so the loss is not deterministic.

**Observed mapping behavior on the new workload:** reduced 8-field `BY` returned `2487` groups/events; full ESCU-style 20-field `BY` with `fillnull_value="null"` also returned `2487` groups/events; without `fillnull_value` the full `BY` would collapse groups as in baseline. No mapping change can recover the 13 missing collector events, and no placeholder values were fabricated.

**Evidence-backed local mapping alternative:** on the historical 2,031-event file_integrity cohort, `file.path` was present on all 2,031 events while `file.name` was present on 1,031. Search-time equivalent evaluation of `EVAL-file_name = coalesce('file.name', replace('file.path', "^.*/", ""))` produced 2,031 populated names with 0 existing values changed. This alternative is documented in the reviewed local `props.conf`; production `TA-ixe-endpoint` was not changed. Parent process identity, original file name, integrity level, file actor, ACL and hash-before-move/deletion remain unsupported without a genuine source.

## V4 identity-level delivery note — 2026-12-27

V4 re-checked the 500-iteration workload with independent `/var/log/audit/audit.log*` identities (host+boot+event_time+serial, one execution per audit event) rather than serial counts alone. The archived v3 2,487/2,500 result remains preserved. Two fresh default-buffer bursts failed with 3/2 missing identities at both spool and index boundaries while independent audit.log was complete; the instrumented run showed `fd8` AUDIT multicast netlink kernel drops increasing by 80 (`auditctl lost=0`). A temporary runtime receive-buffer increase to 16 MiB (restored afterwards and verified back at `rb=212992`) eliminated drops and passed smoke, paced and three repeated 500-iteration bursts at 2,500/2,500 identities each with FIM controls 5/5. This localizes the observed burst loss to the capture/socket boundary; it does not establish the patch as deployed or prove the historical v3 cause. See [VERIFICATION.md](VERIFICATION.md) §3–5 and §12 of [ESCU-COMPATIBILITY.md](ESCU-COMPATIBILITY.md).
