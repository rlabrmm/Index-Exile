# Troubleshooting

| Symptom | Likely cause | Check / remediation |
| --- | --- | --- |
| Model search returns 0 rows | Model not loaded/reloaded, wrong app context, or no events in window | Verify model via REST `/servicesNS/-/-/data/models/Linux_Auditd_Compat`, reload models/apps, check constraint `index=linux (sourcetype=linux_audit OR sourcetype=auditd)` |
| `summariesonly=true` returns 0 while raw >0 | New/changed model; summary pending or stale | Wait bounded for cron `*/5`; check scheduler job state and summary disk; do not treat pending as loss; stale old summaries lack new fields |
| Filtered fields absent after `\| datamodel ... search` | Data model returns fields prefixed `Auditd.*` | Add `\| rename "Auditd.*" as *` before search/stats on unprefixed names |
| Rule using `rex field=msg` misses | `msg` field absent on old model | Ensure model 2.0.0 with `msg` field; or use raw-equivalent regex on `_raw` (10 historical rules already do) |
| Raw `SYSCALL`/`UID`/`AUID` or EXECVE `a4`-`a8` missing | Old 121-field model | Install model 2.0.0 (130 fields); verify uppercase enriched suffix present in raw audit log |
| `sourcetype=auditd` search returns 0 | Lab data is `sourcetype=linux_audit`; legacy published model expects `auditd` + tags | Use new model or merge `[linux_auditd]` macro override; legacy query remains 0 on linux_audit |
| Model not visible to analyst role | Model ACL read only admin | Set model ACL `read=[admin,ess_analyst]`, `write=[admin]`; verify with a least-privilege role search |
| Duplicate ingestion / leakage | Overlapping monitors or wrong sourcetype | Verify UF `inputs.conf monitor:///var/log` and no duplicate monitor; confirm `index=main` count 0 and `sourcetype=auditd` duplicates 0 |
| Host rotated file attribution differs from indexed `source` | UF open file handle retains original monitor path during rotation | Use identity parity (host+boot+timestamp+serial+type+item) rather than per-file source labels; totals matched in lab |
| Audit `lost>0` or backlog at rest >0 | Kernel audit backlog overwhelmed or daemon stalled | Stop load, review `auditctl -s`, reduce enabled rules/burst rate, restore `auditctl -e 0` if lab |
| Package install btool warnings | Pre-existing ES lint warnings in other apps | Filter `btool check` for `TA_ixe_compat`/`ixe_`/`Linux_Auditd`; candidate-specific errors must be 0 |
| Macro override not effective | Cache not reloaded / wrong app context | Merge stanza into `DA-ESS-ContentUpdate/local/macros.conf`, reload configs or restart Splunk, verify `btool macros list linux_auditd` |
| Lab SSH/HTTP suddenly unreachable after VM event | Guest network interface renamed/lease lost, or WSL routing issue | Restore guest DHCP/static interface per netplan; use documented verified transport; confirm host route before retesting |
