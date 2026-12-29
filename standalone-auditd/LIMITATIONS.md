# Limitations and residual risks (2.0.1)

- Rule-branch fixtures are sanitized synthetic records in an isolated index (`ixeqa_audit`) with QA
  model; frozen independent oracles assert returned values/aggregates/row counts, but fixtures do not
  represent production traffic distribution or attacker diversity. Live collection is evidenced
  separately (`live-2.0.1-r3`, 3445 records) and never conflated with synthetic fixtures.
- Shared branch `9b468f504e1d` requires Sysmon for Linux cross-source join; its positive fixture used
  an isolated synthetic Sysmon event via a temporary HEC token (removed after test). External Sysmon
  collection is outside this native auditd package.
- Indirect rule `14e85a390ab7` is an owner-disabled `Risk.All_Risk` data dependency, not a native
  auditd search; excluded from native branch parity with ID/reason. 53 direct rules have risk actions,
  distinct from that data dependency; no Risk pipeline was enabled or tested.
- Bounded lab load on a 4-core/3875 MB VM (`load-2.0.1-r4`, 4271 records) is not a production capacity
  guarantee. Predeclared budgets v3 passed; earlier failed/aborted attempts remain preserved in
  `reports/` and are not passing evidence.
- Data model acceleration summary lag is bounded by the 5-minute cron schedule (`live-2.0.1-r3`
  ~135.7s; `load-2.0.1-r4` combined summary ~133.1s). Acceleration of 130 fields has storage/CPU cost;
  package optional config defaults acceleration off and production enablement requires sizing approval.
- Live qualification ran with the candidate 2.0.1 configuration installed (TA/model/macro) and
  baseline acceleration config retained enabled; final lab was restored to baseline (125 REST fields,
  legacy package/TA, audit disabled 0). Production must install 2.0.1 explicitly and run preflight/canary.
- Restored disabled lab host `enabled 0` is **NOT OPERATIONAL** for audit collection; package
  qualification READY does not imply current host collection readiness.
- Rotation: in `live-2.0.1-r3` host rotated files and indexed `source` basename matched exactly
  (`audit.log.1` 3445). Under different rotation timing UF source-basename attribution can vary;
  reconcile by host/boot/audit timestamp/serial/type/item identity rather than basename alone.
- 76 observed raw fields remain unmodeled (vendor enrichment aliases/non-required observations); none
  required by in-scope rules; available in raw search.
- Recovery/journal testing used fake transport and disposable filesystems plus real lab rollback
  failures; live recovery requires access to the private journal/backups under `private transaction storage/`
  for the exact run ID on the same host context.
- No production deployment, Git commit or push performed. Private snapshots/logs remain ignored.
