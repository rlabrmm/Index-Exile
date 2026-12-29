# Release notes — Linux_Auditd_ESCompatibility_2.0.0

Date: 2026-12-28. Decision: **READY** on tested bytes (no production deployment performed).

## Included

- `TA_ixe_compat/` 2.0.0 app tree (`default/app.conf`, `default/props.conf`, `default/transforms.conf`,
  `metadata/default.meta`).
- `model/Linux_Auditd_Compat.json` — single-root `Auditd` model, 130 declared fields, constraint
  `index=linux (sourcetype=linux_audit OR sourcetype=auditd)`.
- `model/datamodels.conf.optional` — optional acceleration settings (default disabled; sizing approval required).
- `ESCU/linux_auditd_local_macros.conf` — separately mergeable `[linux_auditd]` macro override.
- `MANIFEST.json` with explicit `install_map`, content hashes, versions and decision snapshot.
- `SHA256SUMS`, `INSTALL.md`, `README.md`, `decision.json`.
- Package contains no credentials, host keys, raw events, private evidence, internal paths or vendor ESCU SPL.

## Checksums (two clean builds identical)

- `TA_ixe_compat-2.0.0.tgz` — `e5d654a831bf340a04e34847e814dc58b12436350ad0874b73ed03c73becb9a2`
- `Linux_Auditd_ESCompatibility_2.0.0.tar.gz` — `5e1166169e2fab924a3c34d5921793599024c7736b7203ca12a92a15500e5504`
- Stage `SHA256SUMS` — `3e25271e184936cf1b9a25011ed663b7faeb0d47e03308ee2ce898255a93e968`
- Stage `MANIFEST.json` — `f522cfd0de800f2c286ad81580db951e2df8fc84aca7d22bb2e3520fccdb1ed7`

## Qualification highlights

- Scope: 72 direct rules + 1 shared branch applicable; 1 owner-disabled cross-source Risk dependency
  (`14e85a390ab7`) excluded with reason; 1266 Windows-only + 17 owner-disabled Risk rules excluded with IDs.
- Field contract: added `msg`, `SYSCALL`, `UID`, `AUID`, `a4`-`a8`; missing required columns none;
  47 field presence counts and 12 value distributions matched across raw/model/`tstats false/true`;
  unknown 0, incorrect 0; blank `a3` matches.
- Branch fixtures: 73/73 rules, 240/240 cases (88 positive, 73 near-miss, 73 missing-input, 6 boundary);
  original read-only SPL vs model equivalent identical on identical inputs.
- Live capture (`live-20261227T174500Z`, window `[1798394630,1798394640)`): 3851 records; independent host
  rotated logs, raw, model search, `tstats false`, `tstats true` all identical identity digest
  `8020cccb...cdeda12` and fields; 18 tagged marker records verified; summary finalized after bounded wait
  (~352s lag).
- Load (final budgets v3, `load-20261228T185000Z`): 2841 records across smoke/paced/3 bursts/sustained/
  restart-recovery; all stages passed; 0 loss/duplicates; online p95/p99 <=2.9s; summary lag 150.9s;
  restart recovery 3.268s; queue drained; disk 49%.
- Package lab (`pkgtest-final-20261228T191000Z`): fresh install, ownership/ACL, btool, search visibility,
  least-privilege `ess_analyst` read + write denied, simulated legacy migration side-by-side counts,
  reinstall idempotence, rollback and baseline restoration all passed.
- Independent baseline restore (`restore-final-20261228T193000Z`) passed all checks.

## Open/ongoing limitations

See `LIMITATIONS.md` and `KNOWN-GAPS.md`. Synthetic fixtures are not production traffic; shared branch
needs Sysmon for Linux for its cross-source join; cross-source Risk rule excluded; lab load is not a
production capacity guarantee; acceleration summary lag bounded by cron; rotation source-basename metadata
ambiguous though identity parity holds; no production deployment, commits or pushes.

## Upgrade notes

From 1.0.0 RC or legacy `Linux_Auditd`: install TA 2.0.0, model 130-field source, merge `[linux_auditd]`
macro override, set model ACL as reviewed, reload models/apps. Existing standalone `Linux_Auditd` and
tags are preserved; migration table in `MIGRATION.md` / `migration.csv`. Roll back by restoring backups;
see `ROLLBACK.md` / `DEPLOYMENT.md`.
