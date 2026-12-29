# Limitations and residual risks

- Rule-branch fixtures are sanitized synthetic records in an isolated test index; they prove rule logic
  and original-vs-model equivalence, not production traffic distribution or attacker diversity.
- The shared branch `9b468f504e1d` requires a Sysmon for Linux source in addition to auditd; its positive
  fixture used an isolated synthetic Sysmon event via a temporary HEC token (removed after test). The
  external Sysmon collection path is outside this native auditd deliverable.
- Indirect rule `14e85a390ab7` (`Web Anomaly Followed by Server Process Execution`) is a Risk.All_Risk
  data dependency, owner-disabled, not a native auditd search; excluded from native branch parity with
  ID/reason. 53 direct rules declare `action.risk=1` (risk actions), distinct from that data dependency.
- Load testing is bounded lab evidence on a 4-core/3875 MB VM, not a production capacity guarantee.
  Final budgets v3 passed; earlier predeclared attempts were invalidated by unrelated lab webhook alert
  flooding, unbounded harness enablement and an online-SLO measurement applied to intentional forwarder
  outage; all failed/aborted runs remain preserved in `reports/load-*`.
- License usage endpoint readings were asynchronous/partial (0 at stage start, 13,068,990 bytes at end
  in final run); size production license impact separately.
- Data model acceleration summary lag is bounded by the 5-minute cron (observed ~142-352 seconds).
  Acceleration of all 130 fields has storage/CPU cost; optional package datamodels.conf defaults
  acceleration off; production enablement requires separate sizing approval.
- Per-file `source` attribution during `audit.log` rotation can differ between host rotated files and UF
  metadata; record identity and totals matched, so use identity-based reconciliation.
- 76 observed raw fields remain unmodeled (vendor CIM/enrichment aliases and non-required raw fields);
  no required in-scope rule dependency is unmodeled. They remain available in raw search.
- A pre-existing unrelated lab saved search (`this is a test` webhook alert) was temporarily disabled for
  stable measurement and restored to its original baseline file content during final restoration.
- No production deployment, Git commit or push was performed. Private snapshots and evidence stay in
  restricted private qualification storage (not included in public artifacts); public mirror contains only reviewed sanitized deliverables.
