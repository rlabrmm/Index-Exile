# Known gaps and blockers

Status date: 2026-12-27. Owners are proposed roles for the next iteration; no production owner sign-off has been recorded.

| Blocker | Impact | Proposed owner | Next reproducible check |
| --- | --- | --- | --- |
| `msg` absent from model for 11 direct rules | Rules using `rex field=msg` / `msg=audit...` cannot be converted without a reviewed replacement using `audit_event_id`/`audit_id` or a bounded model extraction. | Detection Engineering + Model Owner | Add/rewrite reviewed extraction; rerun offline matrix and live fixture; compare each of 11 rule outputs on identical events. |
| Indirect cross-source rule `14e85a390ab7` | Risk-based Web Anomaly logic depends on upstream Linux Auditd risk searches; equivalence not established. | Detection Engineering / SOC | Build an isolated risk-event fixture, run original and candidate logic, compare identities/aggregations. |
| 0/72 direct rule branches have positive fixtures | No rule-level detection coverage proven; historical 72 runs (71 empty, one 4-row output) are not evidence of correctness. | Detection Engineering | Construct per-rule/branch benign live or isolated synthetic fixtures; record expected vs actual per field/rule and missing-field behavior. |
| 0/72 near-miss negative and missing-field cases | False-positive and null-handling behavior unproven. | Detection Engineering + QA | Add near-miss and missing-field fixtures per branch and assert exclusions/null outcomes. |
| Rule equivalence not claimed/proven | No conversion from raw SPL to model/tstats has been reviewed or proven; two empty searches never prove equivalence. | Detection Engineering | Compare original and proposed model logic independently on identical fixtures; retain raw SPL where unsupported. |
| Package install/upgrade/rollback not lab-verified | Candidate may fail packaging, permissions, or rollback checks. | Splunk Platform Owner | Snapshot lab; clean install, upgrade, rollback, btool check, permission review, and post-rollback parity. |
| UF queue/backlog/queue-age and summary resource metrics incomplete | Loss risk and sizing unknown. | Platform/Infrastructure | Authenticated UF monitoring/metrics, controlled load with explicit stop limits, summary size/latency measurement. |
| High log rotation under existing audit rules | Rotation stress can delay indexing and complicate fixed-window testing. | Security Platform | Review audit rule volume for test vs production; configure bounded test workloads and monitor ingestion delay. |
| Live collection at start had `auditctl -s enabled 0` | Without enabling, no new syscall evidence was generated; live positive tests were temporarily enabled and must be rolled back. | Lab Owner | Confirm restored `enabled 0` and record cleanup in private memory; design a repeatable approved lab enable/disable procedure. |
