# Monitoring and operational checks

## Key signals

| Signal | Where | Healthy / action |
| --- | --- | --- |
| Auditd daemon and kernel audit state | `auditctl -s`, `auditctl -l`, `systemctl status auditd` | `enabled 1` during intended collection; `lost 0`; `backlog` draining to 0; rule count/hash stable unless approved change |
| Audit log rotation and disk | `/var/log/audit`, `df -P /`, auditd.conf rotation settings | Monitor free space; rotation files readable by forwarder; no unexplained gaps |
| Universal forwarder queues | UF `metrics.log` `group=queue` (tcpout, parsing, struct parsing) | Queue drains to baseline after bursts; sustained growth/backlog indicates downstream/ingest bottleneck |
| Freshness / ingestion lag | `_indextime - _time` on closed windows | Lab 2.0.1 measured online p95 <=2.56s / p99 <=2.68s (restart-outage recovery separately <=60s) |
| Record identity parity | Host rotated logs vs raw/model/`tstats summariesonly=false|true` keyed by host+boot+timestamp+serial+type+item | 0 missing/extra/count differences; per-record identity digest equal across paths |
| Model acceleration | REST model `acceleration`, scheduler `_ACCELERATE_DM_search_Linux_Auditd_Compat` | Summaries complete within cron window; `summariesonly=true` count/fields match raw; stale/pending summaries return less until completion |
| Disk / memory / CPU / license | `df`, `free`, `/proc/stat`, load, `/services/licenser/usage` | Predeclare thresholds; stop if audit `lost>0`, backlog at rest >0, disk growth, memory exhaustion, or lag budget exceeded |

## Acceleration behavior observed

- Scheduler cron `*/5 * * * *`, `earliest=-1h`, `max_concurrent=1`, `allow_old_summaries=false`.
- 2.0.1 fresh live window `live-2.0.1-r3`: 3445 records; summary finalized ~135.7s after window end,
  `tstats summariesonly=true` count/msg matched 3445/3445 after bounded wait (5-minute cron).
- Final bounded load run `load-2.0.1-r4`: combined raw 4271 records/messages; summary ready after poll
  107.9s; lag from combined window end 133.1s; within 900s budget.
- Acceleration of a changed 130-field model invalidates previous summaries; verify `msg`/new-field
  counts in `tstats summariesonly=true` before relying on summaries.

## Lab stop conditions used (final budgets v3)

`load_budgets.json` (predeclared): max records 120000; stop if audit `lost>0`, backlog>0 at rest,
disk use >=60%, free memory <150MB, online ingestion p95 >5s or p99 >10s, summary lag >900s,
lost/duplicate identity >0, UF queue at rest >10000, restart recovery >60s after forwarder start.
Prior budget versions and failed/aborted attempts are preserved in `load_budgets.v2.json` and
`reports/load-*`; see SIZING.md.
