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

## Final 2.0.1 load result (`load-2.0.1-r4`)

- 5/5 stages passed; total 4,271 records: smoke 239 (p95/p99 2.519/2.607s), paced 631 (2.187/2.228s),
  bursts 739 (2.556/2.682s), sustained 2027 (1.978/2.154s), restart_recovery 635 (outage-inclusive
  informational lag 12.655/12.791s; restart recovery from forwarder start 6.007s <=60s).
- 0 lost/extra/count-diff identities, 0 duplicate groups; audit lost 0, backlog 0 at rest; disk ~49%;
  summary coverage 4271/4271 and msg count 4271/4271, lag 133.1s <=900s; initial/final audit state
  unchanged; exact temp cleanup journal verified 9 resources.

## Acceleration sizing observations

- 130 declared fields including high-cardinality identifiers/commands; acceleration default in optional
  package config is disabled.
- 2.0.1 fresh capture window 3445 records (`live-2.0.1-r3`): summary lag 135.7s bounded by 5-minute cron;
  `tstats summariesonly=true` matched raw/model after completion.
- 2.0.1 final load window 4271 records (`load-2.0.1-r4`): summary lag 133.1s.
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

| `load-20261228T185000Z` (2.0.0) | Prior release PASS evidence preserved as history; not reused for 2.0.1 |
| `load-2.0.1-r2` | Temp journal resources not persisted/verification incomplete (fixed stage_temp_path save); excluded |
| `load-2.0.1-r3` | Passed before candidate config hash binding added; excluded from final bundle |
| `load-2.0.1-r4` | **PASS** final 2.0.1 with candidate config binding and verified temp cleanup |
