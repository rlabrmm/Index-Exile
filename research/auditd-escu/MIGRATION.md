# Migration from published Linux_Auditd to Linux_Auditd_Compat.Auditd

No prior operational installation of `Linux_Auditd` existed in the lab; the lab exercise is a
**simulated migration from the published layout** (not an in-place production upgrade).

## Legacy layout (published 1.0.1)

- `SA_index_exile_auditd` model `Linux_Auditd`: 1 root `Auditd` + 43 named type children + `Unmapped` (45 objects).
- Root constraint: `` (`ix_auditd_indexes`) sourcetype=auditd tag=ix_auditd ``; root 46 fields.
- Each child constraint: `audit_type="<TYPE>" tag=ix_auditd_<type>`; child-specific fields declared only on that child.
- `datamodels.conf`: acceleration disabled (`acceleration=false`, earliest `-7d`).
- `macros.conf`: `[ix_auditd_indexes] definition = index=linux`.
- `metadata/default.meta`: `read = [*]`, `write = [admin]`, `export = system`.
- Type tags/eventtypes `ix_auditd*` came from the published `Splunk_TA_nix` extension.
- No dashboards or saved searches referencing `Linux_Auditd` were present in the published app.

## Target layout (2.0.0)

- `Linux_Auditd_Compat` root `Auditd`: single object, 130 declared fields,
  constraint `index=linux (sourcetype=linux_audit OR sourcetype=auditd)`.
- All legacy child fields are inherited by the root; new fields `msg`, `SYSCALL`, `UID`, `AUID`,
  and `a4`-`a8` support actual ESCU rule predicates and EXECVE arguments.
- Record-type filters are predicates on `Auditd.type` / `Auditd.audit_type` in SPL, not child dataset names.
- Model ACL for least-privilege operation: `read = [admin, ess_analyst]`, `write = [admin]`, sharing `app`
  (set during deployment; baseline restricted to admin is restored on rollback in the lab).

## Consumer mapping

| Legacy consumer | Target equivalent | Notes |
| --- | --- | --- |
| `\| datamodel Linux_Auditd Auditd search` | `\| datamodel Linux_Auditd_Compat Auditd search \| rename "Auditd.*" as *` | Adds `linux_audit` source and 9 fields; legacy `sourcetype=auditd tag=...` equivalent is retained in `migration.csv` |
| Legacy child `<TYPE>` | `\| datamodel Linux_Auditd_Compat Auditd search \| rename "Auditd.*" as * \| search audit_type="<TYPE>"` | Legacy equivalent requires `sourcetype="auditd"` + non-null `audit_event_key` to match old tag semantics |
| `Unmapped` | `... \| search NOT audit_type IN (<43 types>)` | Preserves unknown-type coverage |
| `ix_auditd_indexes` macro | No macro dependency (constraint contains `index=linux`) | Keep legacy macro during dual-run |
| Old type tags | Not required by new model | Old tags/extension remain untouched until consumers migrate |

## Lab side-by-side result (`pkgtest-final-20261228T191000Z`)

Legacy `Linux_Auditd` (45 objects) returned **0** on the linux_audit-only lab data because it requires
`sourcetype=auditd` and type tags. Target model matched raw counts for all representative types in the
closed window `[1798394630, 1798394640)`:

| Type | Raw | Target model | Legacy `sourcetype=auditd` control |
| --- | ---: | ---: | ---: |
| SYSCALL | 714 | 714 | 0 |
| EXECVE | 171 | 171 | 0 |
| PATH | 1574 | 1574 | 0 |
| CWD | 639 | 639 | 0 |
| PROCTITLE | 714 | 714 | 0 |
| All types (root) | 3851 | 3851 | 0 |

`migration.csv` contains all 45 legacy objects with legacy constraints, equivalent SPL, target SPL,
breaking changes, expected results and rollback guidance.

## Cutover and reversal

1. Back up `DA-ESS-ContentUpdate/local/macros.conf`, existing models and TA directory.
2. Install package 2.0.0 (see DEPLOYMENT.md), set model ACL, reload models/apps.
3. Run legacy and target queries side by side on fixed windows; compare identities and counts.
4. Redirect consumers; do not delete legacy `Linux_Auditd`/tags until consumers are migrated.
5. Reversal: restore backups, remove package TA/model changes, reload, verify baseline and counts.
