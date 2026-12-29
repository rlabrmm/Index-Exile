# Known gaps and residual limitations

Status date: 2026-12-28. Decision READY on tested bytes 2.0.0; production deployment not performed.
These are residual limits/risks, not open blocking gates under the frozen qualification scope.

| Item | Status / impact | Next check / owner |
| --- | --- | --- |
| Indirect cross-source Risk rule `14e85a390ab7` | Excluded from native auditd branch scope with ID/reason: owner-disabled `Risk.All_Risk` data dependency, no native auditd search; no Risk pipeline enabled. Distinct from 53 direct rules with `action.risk=1` risk actions. | If Risk detections are later enabled, validate in isolated Risk pipeline with upstream rule ownership. |
| Shared branch `9b468f504e1d` | Included and tested with isolated synthetic Sysmon for Linux HEC event; its cross-source Sysmon input path is outside this native auditd package. | Validate site Sysmon for Linux collection separately if enabling this rule. |
| Rule branch fixtures synthetic | 240/240 cases across 73 rules passed on sanitized isolated records; proves logic/equivalence, not real-world distribution. | Re-run fixtures when ESCU/model versions change. |
| Live/load evidence scope | Single closed live window 3851 records, bounded load 2841 records on 4-core/3875 MB lab host; not production capacity. | Production sizing review and representative load test before wide enablement. |
| Acceleration sizing/lag | 130-field summary lag observed ~150-352s bounded by 5-min cron; summary storage/CPU cost needs production review; optional package defaults acceleration off. | Measure production retention/backfill/disk before enabling; re-validate summaries after model change. |
| Rotation source attribution | UF indexed `source` basename can show audit.log for rotated content; totals and per-record identities matched host rotated logs. | Use identity reconciliation (host+boot+timestamp+serial+type+item) rather than per-file source labels. |
| Unmodeled raw fields | 76 observed raw fields not modeled (vendor/CIM aliases, non-required observations); none required by in-scope rules. | Add only after consumer need + acceleration cost review. |
| Lab pre-existing test webhook alert | Temporarily disabled during stable measurements; restored to original baseline savedsearches file during final baseline restore. | Owner should remove/repair unrelated test alert if it floods outside qualification. |
| No commits/pushes/production deployment | Per instruction; Git diffs inspected only. | Release owner decides commit/deploy. |
