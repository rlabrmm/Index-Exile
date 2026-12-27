> 2026-12-27 follow-up: the production qualification decision is **NOT READY**; see [PRODUCTION-QUALIFICATION.md](PRODUCTION-QUALIFICATION.md) for the current gate matrix and evidence. This file remains the historical baseline.

# Live validation — 2026-12-26

The single-root pilot passed record retrieval and acceleration controls. It is not ready to replace the released model or ESCU searches.

## Fixed window

Splunk Enterprise 10.4.2, Search app, Linux_Auditd_Study.Auditd. Epoch interval [1798307020,1798307140). Existing lab events, no synthetic detections. The imported definition returned 126 field entries for 121 declared fields. Counts were identical in raw search, datamodel search, tstats with summariesonly=false, and tstats with summariesonly=true.

| Type | Count in each path |
| --- | ---: |
| PATH | 13,742 |
| SYSCALL | 5,914 |
| PROCTITLE | 5,914 |
| CWD | 5,198 |
| EXECVE | 593 |
| SOCKADDR | 3 |
| USER_LOGIN | 4 |
| USER_ERR | 1 |
| Total | 31,369 |

Raw versus datamodel: 31,369 distinct SHA-256 raw payload fingerprints and zero multiplicity differences. The summaries were compared by counts, not by fingerprint. SYSCALL with comm present returned 5,914; the absent comm sentinel returned zero in both tstats modes.

## Blocking findings

- The installed ESCU sourcetype=auditd selector matched zero. All records came through linux_audit. Test a scoped macro override before migrating consumers.
- All rows had type. None had audit_type, audit_event_key or execve_command. All 593 EXECVE rows had a0; it is not the complete command. All SYSCALL rows had comm, exe and syscall. All PROCTITLE rows had proctitle; decoding was not verified.
- Extracting the audit timestamp and serial from msg=audit(...) and grouping by host plus that pair linked 31,369 records to 5,920 groups. Of these, 5,914 contained multiple types and 3,560 contained repeated PATH records. Do not collapse repeated paths. This grouping is a diagnostic, not a deployed extraction.
- No equivalence verdict for individual ESCU detections, rare record types or the previous 44 children. The existing model and ESCU content were not changed.

## Reproduction

Import the candidate into Search. Private models cannot accelerate. Use app sharing restricted to administrators. Temporarily enable one hour of summaries with one concurrent job, wait for coverage and check scheduler logs. One run hit the concurrent summarization limit; a later run succeeded. The pilot remains installed with acceleration switched off after testing.

From Bash define q as an authenticated helper accepting one SPL argument and emitting CSV with a header. For example, use a protected curl config containing credentials and a trusted CA. Set SPLUNK_API to the verified management origin and SPLUNK_CONFIG to that config file.

~~~bash
q() {
  curl --fail --silent --show-error --config "$SPLUNK_CONFIG" \
    "$SPLUNK_API/servicesNS/admin/search/search/jobs/export" \
    --data-urlencode "search=$1" -d output_mode=csv \
    -d earliest_time="$start" -d latest_time="$end"
}
end=$(date -d '10 minutes ago' +%s)
start=$((end-120))
( source ./verify-live.sh )
~~~

Use a closed interval with positive SYSCALL evidence and completed summaries. [The test](verify-live.sh) checks grouped counts and controls. Run it in a subshell; any mismatch must return nonzero. Recheck null types separately since grouping excludes them. Disable temporary acceleration after testing.
