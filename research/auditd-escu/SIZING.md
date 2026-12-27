# Sizing, volume, and operational limits — observed lab values

These are observations from the 2026-12-27 lab, not production capacity guarantees.

## Observed environment

- Splunk 10.4.2 search head: 4 CPU cores, 3875 MB RAM, 58 GB root filesystem with 29 GB available at check time (50% used).
- License quota 200 GB; observed usage about 3.22 GB (1.50%).
- `/var/log/audit` held about 41 MB while kernel auditing was temporarily enabled with the existing 207 rules; the 8 MB audit log rotation filled the five-file ring quickly (rotation observed repeatedly within minutes because the lab generates audit events for Splunk's own processes at high rate).
- Applied collection path: universal forwarder monitors `/var/log` via `Splunk_TA_nix/local/inputs.conf` with index `linux`; the search head's own Splunk_TA_nix log inputs are disabled. Sources observed under index=linux include `/var/log/audit/audit.log` and rotated files `.1` through `.4`.

## Load and stop limits

No production stop-limit test was run. For the next qualification iteration use explicit limits before load:

- Cap the lab interval and rule set; stop on any disk usage above the agreed threshold (recommend <=60% for the demo VM), new auditd `lost > 0`, any UF queue growth/backlog that does not drain, or sustained ingestion delay beyond the summary window.
- Monitor `auditctl -s` counters (`lost`, `backlog`, `backlog_wait_time`), disk for `/var/log/audit` and `/opt/splunk/var`, UF queues, indexer ingestion delay, and `tstats summariesonly=true` coverage separately from raw loss.
- Measure datamodel summary disk footprint and acceleration job duration/CPU with `max_concurrent=1` before enabling acceleration beyond the pilot.

## Current pilot settings

- Model `Linux_Auditd_Compat`: acceleration enabled, `*/5 * * * *`, earliest `-1h`, max concurrent `1`, allow old summaries `false`.
- Fixed-window parity was verified over 60 seconds: 26,997 records, 20,149 identity groups, 3,088 multiplicity groups. This does not establish long-run capacity.
