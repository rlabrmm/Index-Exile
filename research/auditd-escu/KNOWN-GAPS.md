# Known gaps and residual limitations (2.0.1)

Status date: 2026-12-29. Decision **READY** on tested bytes **2.0.1**; no production deployment.
Residual limits/risks below are documented; none blocks the qualified package gates.

| Item | Status / impact | Next check / owner |
| --- | --- | --- |
| Host readiness after lab restore | Lab audit restored `enabled 0` — host is **NOT OPERATIONAL** for collection despite package READY. | Run `PREFLIGHT.md` read-only checks + authorized temporary enablement + post-install canary in target environment. |
| Indirect cross-source Risk rule `14e85a390ab7` | Excluded with ID/reason: owner-disabled `Risk.All_Risk` data dependency; no native auditd search/Risk pipeline; 53 direct rules have risk actions. | Validate separately if Risk detections enabled. |
| Shared branch `9b468f504e1d` | Tested with isolated synthetic Sysmon for Linux HEC event; cross-source Sysmon input outside native auditd package. | Validate site Sysmon collection if enabling rule. |
| Synthetic rule fixtures | 240/240 cases across 73 rules with independent frozen oracle; proves logic/oracle parity, not production traffic. | Re-run `build_rule_fixtures.py`/`run_rule_fixtures.py` when ESCU/model changes. |
| Live/load scope | Live `live-2.0.1-r3` 3445 records closed window; load `load-2.0.1-r4` 4271 records on 4-core/3875 MB lab host. | Production sizing review and representative load test. |
| Acceleration lag/sizing | Summary lag ~133-136s bounded by 5-min cron; 130-field summary cost requires review; optional package default off. | Size retention/backfill before enabling production acceleration. |
| Rotation metadata | Live window matched host/indexed basename exactly; UF basename attribution can vary under different rotation timing. | Reconcile identity keys (host+boot+timestamp+serial+type+item). |
| Unmodeled raw fields | 76 observed raw fields unmodeled (vendor aliases/non-required); none required by in-scope rules. | Add only on consumer need + acceleration cost review. |
| Recovery requires private journal | `restore_lab.py` needs existing run ID + private journal/backups under `private transaction storage/<run_id>` on matching host context. | Preserve protections/retention; restore unaffected by lab restore. |
| No commits/push/deployment | Per instruction; local working trees updated only. | Release owner decides commit/deploy. |
