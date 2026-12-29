# Detection coverage and field contract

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

## Field contract

- Model declares **130** fields; `field-contract.csv` lists lineage, rule references, live presence,
  null/blank counts and parity status.
- v2 resolved missing required columns: `msg`, `SYSCALL`, `UID`, `AUID`, `a4`, `a5`, `a6`, `a7`, `a8`.
- The 11 historical `msg` references: 10 use `rex "msg=audit(...)"` against raw `_raw` (no `msg` field
  dependency), 1 (`963787394eeb`) uses `rex field=msg`; model field `msg` was added. See
  `evidence/msg-dependency-audit.json`.
- Fresh closed-window live audit (`[1798394630,1798394640)`, 3851 records):
  - 47 model fields checked for presence counts: raw = model = tstats false = tstats true (0 diffs).
  - 12 key fields checked for non-null value distributions: identical across all four paths.
  - null/blank audit: 0 unknown columns, 0 incorrect values; `a3` blank value (1) matches raw and model.
  - 76 observed raw fields remain unmodeled (vendor enrichment aliases or non-required raw fields);
    none is a required in-scope rule dependency (`evidence/raw-unmodeled-fields.csv`).

## Rule-branch fixtures (`fixtures-20261228T190000Z`)

All fixtures are sanitized synthetic audit records in an isolated test index (`ixeqa_audit`), host
`ixeqa-fixture`, QA model constrained to that index; they are **not** live capture and are clearly
labelled `synthetic_isolated`.

| Type | Cases | Passed |
| --- | ---: | ---: |
| Positive branch cases | 88 | 88 |
| Near-miss negative cases | 73 | 73 |
| Missing-required-input cases | 73 | 73 |
| Boundary/time/threshold cases | 6 | 6 |
| **Total** | **240** | **240** |

- 73/73 applicable rules (72 direct + 1 shared) have positive + near-miss/boundary + missing-input cases.
- Every case compares original read-only SPL and the model-equivalent SPL on identical inputs; all
  output tables (columns, row multiplicity, values) matched; positive cases produced >0 rows and
  negative/missing/boundary cases produced 0 rows.
- Coverage includes threshold boundaries (`c2f40` 3 vs 4, `e1c10a` 9 vs 10, `0a9b` 49 vs 50,
  `78a244` 2 vs 3), time windows (`f153dc` 0s/2s/61s, `43699` crash counts), exceptions
  (`75a7` successful-auth suppression, `f14452` daemon UID, `8835` opasswd, `963787` nessus),
  multi-record correlations (PATH/CWD/SYSCALL by key, join, streamstats, bucket/span) and
  cross-source shared branch (isolated Sysmon event via temporary HEC token removed after test).
- Fixture-level audit: sanitized `cases.csv` (frozen expected outcomes and rationale), aggregate
  `evidence/fixtures-latest.json`, and summarized fixture results.
  An earlier unsuccessful fixture run (`fixtures-20261227T172500Z`) is preserved with its failure record.
