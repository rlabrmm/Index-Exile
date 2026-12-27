> 2026-12-27 follow-up: the production qualification decision is **NOT READY**; see [PRODUCTION-QUALIFICATION.md](PRODUCTION-QUALIFICATION.md) for the current gate matrix and evidence. This file remains the historical baseline.

# ESCU compatibility — 2026-12-27

This follow-up supersedes the source and field gaps in the initial pilot for the measured window. It does not certify every detection.

## Installation and rollback

Install TA_ixe_compat under the search head's etc/apps. Review its globally exported linux_audit extractions against local settings. Merge ESCU/local/macros.conf into DA-ESS-ContentUpdate/local/macros.conf, preserving other stanzas. Back up existing overrides first. The macro retains auditd and adds linux_audit in linux. The model limits both to linux; validate other indexes and duplicate ingestion separately. Run btool check and reload the affected search knowledge.

Import Linux_Auditd_Study.json under a fresh model identifier Linux_Auditd_Compat (change modelName and displayName before import). Share with administrators in Search. Build fresh one-hour summaries, concurrency one, five-minute schedule. Old summaries returned zero for newly extracted fields. The original Study was left unaccelerated. To revert, disable the new acceleration, remove the pilot and TA, restore the previous macro and reload.

## Live evidence

Splunk 10.4.2 and ESCU 6.13.0. For epoch [1798307210,1798307330), raw linux_audit and fresh summaries returned 35,382 records, all with audit_type and audit_event_key. All 692 EXECVE records had execve_command. All 6,580 PROCTITLE records had proctitle after handling quoted values before hex decoding. The absent command sentinel returned zero. Correlate by host plus key. Split or incomplete argument records are not reconstructed.

Run independently over the same closed interval:

~~~spl
index=linux sourcetype=linux_audit | stats count count(audit_type) count(audit_event_key) count(execve_command) count(proctitle)
| tstats summariesonly=true count count(Auditd.audit_type) count(Auditd.audit_event_key) count(Auditd.execve_command) count(Auditd.proctitle) from datamodel=Linux_Auditd_Compat.Auditd
~~~

All 72 direct linux_auditd searches in matrix.csv executed in the ESCU namespace with a final stats count and no scheduled actions. Sorted stanza ID sets matched. ID 6bbcb2ec498b returned four rows; the other 71 returned zero. These are output rows, not confirmed incidents. No positive fixtures for those 71 were established. Existing ESCU searches still use the source macro, not tstats. Results do not prove per-rule equivalence after rewriting. The separate cross-source Web Anomaly search was outside this matrix and its parser check was inconclusive.
