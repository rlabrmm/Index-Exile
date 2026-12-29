# Sizing, resource budgets and observed limits

Values are bounded lab observations on a 4-core/3875 MB VM, not production capacity guarantees.
Missing/partial measurements are recorded as such, never as zero.

## Environment baseline

- Splunk Enterprise 10.4.2, 4 vCPU, 3875 MB RAM, ~58 GB root filesystem (~49-51% used).
- License quota 200 GB; earlier baseline snapshot usage ~3.22 GB (1.50%). Final load run
  `/services/licenser/usage` returned 0 at start and 13,068,990 bytes at end (asynchronous/partial
  measurement); treat production license sizing separately.
- Native auditd 207 rules; `/var/log/audit` rotated 8 MB x 5 ring; rotation observed during live capture
  (audit.log split 1002 + audit.log.1 2849 in 10s window) and during load.

## Predeclared budgets

- Current final file: `load_budgets.json` (version 3).
- Earlier versions preserved: `load_budgets.v2.json` (versions 1/2 text history).
- v3 budgets: max 120,000 records; stop on audit lost >0, backlog >0 at rest, disk >=60%, free memory
  <150 MB, online ingestion p95 >5s / p99 >10s, summary lag >900s, lost/duplicate identity >0, UF queue
  at rest >10,000, restart recovery >60s after forwarder start. Online ingestion SLO applies to normal
  stages; restart recovery measured separately from intentional forwarder outage.

## Final load result (`load-20261228T185000Z`)

- 5/5 stages passed; total 2,841 records; 0 lost/extra/count-diff identities, 0 duplicate groups;
  audit lost 0, backlog 0 at rest; disk 49%; summary coverage 2841/2841 and msg count 2841/2841, lag 150.9s;
  forwarder restart recovery 3.268s.
- Stage breakdown: smoke 129 records p95/p99 2.053/2.053s; paced 355 records 2.898/2.910s; bursts 379
  records 2.719/2.733s; sustained 1821 records 2.149/2.232s; restart_recovery 157 records (outage-inclusive
  lag 9.834s, recovery from forwarder start 3.268s).
- CPU busy per stage pulses: 8-48% (no sustained saturation); available memory ~1.7-2.2 GB; UF tcpout
  queue peak observed 574 and drained to 0 at rest.

## Acceleration sizing observations

- 130 declared fields including high-cardinality identifiers/commands; acceleration default in optional
  package config is disabled.
- Fresh capture window 3851 records: summary job scan 3851 events, run ~6.8s, disk usage ~466,944 bytes,
  observed lag ~352s bounded by 5-minute cron; `tstats summariesonly=true` matched raw after completion.
- Final load window 2841 records: summary lag 150.9s.
- Production enablement requires separate review of retention (`earliest_time`), scheduler concurrency,
  summary disk/IO and CPU; note high-cardinality fields increase summary size.

## Prior load attempts (preserved, not passing evidence)

| Run | Outcome / root cause |
| --- | --- |
| `load-20261227T180500Z` | Aborted: ambient ES/CIM scheduled summaries + pre-existing test alert flood caused query/SSH banner timeouts; harness poll error; not candidate failure |
| `load-20261227T182000Z` | Smoke/paced pass; bursts p99 26.1s because SSH activity extended enable duration beyond budget (pulses 2.69/4.68/3.25s vs 1.5s) under alert flood; harness switched to strictly bounded root pulse |
| `load-20261227T183000Z` | Aborted: poll query timed out under ambient scheduled load |
| `load-20261227T195000Z` | Stopped on UF tcpout queue-at-rest check using immediate post snapshot (31457 during active drain); harness waits bounded for queue to drain before measuring at rest |
| `load-20261227T200500Z` | Smoke/paced/bursts/sustained passed; restart_recovery failed online p95 because p95 was applied to events intentionally generated while forwarder was stopped; v3 separated recovery SLO (identity parity/no loss + <=60s after forwarder start) |
| `load-20261228T183000Z` | UF was not running after VM reboot so 26 host events not indexed; forwarder started and caught up, then load test rerun |
| `load-20261228T184000Z` | Passed with v3 budgets but activity command shell-variable quoting was broken so activity loop did not execute (low volume); harness quoting fixed and rerun |
| `load-20261228T185000Z` | **PASS** final with corrected bounded activity and v3 budgets |

All attempts showed 0 identity loss/duplicates when indexed; no unexplained loss was observed.
