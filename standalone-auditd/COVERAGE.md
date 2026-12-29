# Detection coverage and field contract (2.0.1)

## Scope (refreshed from effective lab ESCU 6.13.0 configuration)

| Category | Count | Notes |
| --- | ---: | --- |
| Direct Linux auditd ESCU rules | 72 | All use `linux_auditd` selector; matches `matrix.csv` IDs with no additions/removals/metadata drift |
| Applicable shared Linux auditd branch | 1 | `9b468f504e1d` Linux Suspicious Namespace Creation (no scoped selector; Auditd + Sysmon for Linux cross-source join) |
| Indirect cross-source Risk dependency | 1 | `14e85a390ab7` reads `Risk.All_Risk`; no native auditd search; owner-disabled Risk pipeline; excluded from native branch parity with ID/reason |
| Windows-only ESCU rules excluded | 1266 | Windows/Windows-Sysmon only; see `exclusions.csv` |
| Owner-disabled Risk data-dependency rules excluded | 17 | Risk.All_Risk data dependency, disabled by owner; see `exclusions.csv` |
| Linux other-source rules excluded | 146 | Sysmon for Linux / syslog / other non-auditd sources; see `exclusions.csv` |
| Other non-Linux-auditd ESCU rules excluded | 807 | See `exclusions.csv` |
| Direct rules with `action.risk=1` | 53 | Risk actions (not Risk data dependencies) |

Reconciliation remains 72 direct + 1 shared = 73 applicable rules; 0 drift vs `matrix.csv`; exclusions
inventoried with IDs/reasons. All searches remain disabled; no actions triggered.

## Field contract (2.0.1 / live window `[1798529265,1798529278)`)

- Model declares **130** fields; `field-contract.csv` lists lineage, rule references, live presence,
  null/blank counts and parity status from fresh 2.0.1 candidate-installed live evidence (3445 records),
  not reused from 2.0.0.
- Resolved required fields: `msg`, `SYSCALL`, `UID`, `AUID`, `a4`-`a8`.
- The 11 historical `msg` references: 10 use `rex "msg=audit(...)"` against raw `_raw` (no extracted
  field dependency); 1 (`963787394eeb`) uses `rex field=msg` and is resolved by model field `msg`.
- Fresh live window (`live-2.0.1-r3`, 3445 records):
  - 47 model fields checked for presence counts: raw = model = `tstats false` = `tstats true` (0 diffs).
  - 12 key fields checked for non-null value distributions: identical across all four paths (0 diffs).
  - Independent field audit raw vs model: present/null/blank counts match for all 47 fields, including
    raw blank `a3` = 3 matching model blank `a3` = 3, and `msg` present 3445/3445; 0 mismatches.
  - 76 observed raw fields remain unmodeled (vendor enrichment aliases or non-required raw fields);
    none is a required in-scope rule dependency (`evidence/raw-unmodeled-fields.csv`).

## Rule-branch fixtures (`fixtures-2.0.1-r4`)

All fixtures are sanitized synthetic records in isolated index `ixeqa_audit`, host `ixeqa-fixture`,
QA model constrained to that index; they are **not** live capture and are labelled `synthetic_isolated`.

| Type | Cases | Passed |
| --- | ---: | ---: |
| Positive branch cases | 88 | 88 |
| Near-miss negative cases | 73 | 73 |
| Missing-required-input cases | 73 | 73 |
| Boundary/time/threshold cases | 6 | 6 |
| **Total** | **240** | **240** |

- Independent frozen oracle: `fixtures/rule_expected_oracle.json` (sha256
  `db9359d06b2fc51aab7bd64120014ad17fcbc85984e300a0a1b922fb59d0251f`) and per-case
  `cases.csv.expected_result` contain rule-specific machine-checkable expected row counts, returned
  identity/group values and exact aggregate values derived from fixture inputs before either search ran;
  descriptive `expected_identity` marker strings were removed.
- `run_rule_fixtures.py` compares original read-only SPL and model-equivalent SPL independently against
  the frozen oracle AND against each other (order-independent canonical multiset, multiplicity, values,
  null semantics, boundary/time thresholds). Positive: 240/240 oracle pass for original and model;
  original/model equal 240/240; negative/missing/boundary return 0 as expected.
- Equal-count/wrong-host, substituted identity, duplicate-replacing-different-row, wrong aggregate and
  both-searches-same-wrong-result are rejected by oracle checks (regression test design).
- Coverage includes OR branches, threshold boundaries (`c2f40` 3 vs 4, `e1c10a` 9 vs 10, `0a9b` 49 vs
  50, `78a244` 2 vs 3), time windows/exceptions, multi-record PATH/CWD/SYSCALL correlation,
  join/streamstats/bucket rules and cross-source shared branch (temporary HEC token removed).
- Isolated resources (QA model file, test index, HEC token, temp fixture file) are journaled and
  rolled back with absence checks; earlier failed fixture attempts r2/r3 are preserved and excluded.
- Artifacts: `cases.csv`, `fixtures/rule_fixture_events.json`, `fixtures/rule_expected_oracle.json`,
  `evidence/fixtures-latest.json`, `reports/fixtures-2.0.1-r4/fixtures-results.json`.
