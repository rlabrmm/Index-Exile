# Simplifying Linux_Auditd for ESCU — 2026-12-26

[Project](../../README.md) · [Candidate model](Linux_Auditd_Study.json) · [Compat model](Linux_Auditd_Compat.json) · [Search matrix](matrix.csv) · [Inventory script](inventory.py) · [Production qualification](PRODUCTION-QUALIFICATION.md) · [Runner](RUNNER.md) · [Deployment](DEPLOYMENT.md) · [Release notes](RELEASE-NOTES.md) · [Sizing](SIZING.md) · [Known gaps](KNOWN-GAPS.md)

## Decision

2026-12-27 production qualification: **NOT READY**. Start with [PRODUCTION-QUALIFICATION.md](PRODUCTION-QUALIFICATION.md) for the acceptance gates, live evidence, and blockers, and [RUNNER.md](RUNNER.md) for reproducible offline/lab/compare/report commands. The earlier [compatibility follow-up](COMPATIBILITY.md) remains the historical baseline; the compatibility TA and macro override are in [TA_ixe_compat](TA_ixe_compat/) and [ESCU/local/macros.conf](ESCU/local/macros.conf). Use [DEPLOYMENT.md](DEPLOYMENT.md) and [ROLLBACK.md](ROLLBACK.md) for controlled staging, and [RELEASE-NOTES.md](RELEASE-NOTES.md) for the packaged release-candidate contents.

See [live validation](LIVE-VALIDATION.md) for measured results and the automated check.

Keep the released model intact. Pilot one BaseEvent root named Auditd in a separate Linux_Auditd_Study model. Replace the 44 child datasets with predicates on the record type. The 45 existing objects declare 135 fields including repetitions. The pilot retains all 121 distinct names; repeated fields agree on type and multiplicity. This is a compatibility inventory, not proof that accelerating every field is economical. Measure summary size and latency before promotion.

The old child constraint includes a record-specific tag. For example, ADD_USER requires both audit_type=ADD_USER and its tag. Filtering the new root on type=ADD_USER may include additional events. Compare keys and counts before removing any tag or redirecting consumers. Existing child references will not automatically migrate.

## Installed evidence

ESCU 6.13.0, app-scoped btool: 2,310 search assignments, 205 with Linux in the stanza name. The direct auditd scan returned 72 distinct stanza IDs, compared with 59 ESCU entries in the older 60-entry project inventory. These are different selection methods; do not interpret the difference as newly added rules. No Linux_Auditd.json was found under the lab apps directory.

| Observation | Design consequence |
| --- | --- |
| 23 searches showed uppercase type equality; 49 did not | Do not assign every search to a child by inferred type. |
| 12 SYSCALL, 5 SERVICE_STOP, one each ADD_USER, DAEMON_ABORT, DAEMON_END, DAEMON_START, EXECVE and combined CWD+PATH | Use record predicates for single-record logic. Review combined searches separately. |
| 15 first-stage proctitle selectors, 14 execve_command; 20 without detected selectors | Prioritize command extraction and review pipelines before conversion. |

Run the following in a protected shell. IDs are the first 12 hexadecimal characters of SHA-256 of the bracketed stanza header. Columns contain literal type hints, possible first-stage keys and pipeline commands. Blank means undetected. This line-oriented heuristic includes disabled definitions and can miss multiline SPL, transitive macros and other Linux data sources. Quoted or derived fields require manual verification. It does not certify 72 working detections.

~~~sh
$SPLUNK_HOME/bin/splunk btool savedsearches list --app=DA-ESS-ContentUpdate | python3 inventory.py > current.csv
~~~

## Live source gate

The installed linux_auditd macro selects sourcetype=auditd. A ten-minute search found zero events there. A separate five-minute sample returned 88,057 linux_audit records, each with type and none with audit_type or execve_command. The released model requires auditd plus tag=ix_auditd. Its source mismatch alone prevents matching this sample. Changing the model alone does not change ESCU searches.

In a ten-minute linux_audit sample all 30,601 SYSCALL records had comm, exe and syscall; 30,597 PROCTITLE records had proctitle; none of 3,029 EXECVE records had execve_command. No audit_event_key was observed in these groups. Presence does not establish correct command decoding.

## Pilot and acceptance

1. Use a separate lab app with acceleration initially off. Import the candidate JSON. Its explicit linux index and dual sourcetypes are for comparison only. Check duplicate ingestion by source and record identity. Do not change global ESCU macros during evaluation.
2. Test a scoped copy of the existing TA extractions against linux_audit. Validate type normalization, quoted and hex arguments, ordering, missing arguments and audit serial parsing. Confirm field values against original records. Do not concatenate unrelated events.
3. Run the searches below over identical closed intervals and compare by host, type and source. For actual rules compare identities, duplicates, group keys, exceptions and time boundaries against a source-corrected control. Zero on both sides is inconclusive.
4. For CWD/PATH or other cross-record logic use host, audit timestamp and serial with a bounded window; preserve repeated PATH items. Retain original SPL where equivalence is unproven. Do not group by optional fields unless that matches original semantics.
5. Verify acceleration separately with summariesonly=true. The lab pilot was installed and tested; no ESCU rule changed. Remove the isolated pilot to roll back.

~~~spl
index=linux (sourcetype=linux_audit OR sourcetype=auditd) | stats count count(audit_type) count(execve_command) by host sourcetype type
| datamodel Linux_Auditd_Study Auditd search | stats count by host sourcetype Auditd.type
| tstats summariesonly=false count from datamodel=Linux_Auditd_Study.Auditd by host sourcetype Auditd.type
~~~

Run each line independently. The live report compares counts grouped by record type.
