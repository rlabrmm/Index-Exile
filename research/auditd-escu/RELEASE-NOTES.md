# Release notes — Linux_Auditd_ESCompatibility_2026-12-27 (RC 1.0.0)

Status: **RELEASE CANDIDATE — NOT READY**. Built for reproducible staging and further evidence work; not approved for production promotion.

## Included

- Clean `TA_ixe_compat` 1.0.0 app tree with `app.conf`, search-time `props.conf`, and ordered-argument transform.
- Clean single-root `Linux_Auditd_Compat` model source (121 declared fields, `Auditd` root, index=linux plus `linux_audit`/`auditd` note).
- Separately mergeable ESCU local macro override (`ESCU/linux_auditd_local_macros.conf`).
- Deterministic package manifest and SHA-256 checksums under `dist/Linux_Auditd_ESCompatibility_2026-12-27/`.
- Qualification runner, 15 synthetic extraction fixtures, scope/field evidence matrices, and this production qualification report.

## Evidence highlights

- Fixed closed interval [1798357800, 1798357860): 26,997 records; raw, datamodel search, `tstats summariesonly=false`, and `tstats summariesonly=true` matched by type, field counts, and 20,149 identity groups (26,997 total; 3,088 repeated-PATH multiplicity groups).
- 15/15 offline synthetic extraction fixtures passed.
- Live benign fixture verified quoted/hex EXECVE decoding, repeated arguments, multi-PATH events, audit key correlation, and pending-summary behavior.

## Open blockers (must clear before promotion)

1. 11 direct rules depend on `msg`, which is absent from the model search output; resolve via reviewed model/extraction change or rule rewrite.
2. Indirect cross-source rule `14e85a390ab7` has an unresolved Risk dependency.
3. 0/72 direct rules have constructed positive, near-miss negative, and missing-field branch fixtures/results.
4. No rule conversion equivalence has been claimed or proven.
5. Clean install, upgrade, rollback, permission, and post-rollback checks were not performed in the lab for this package.
6. UF queue/backlog/latency, summary size, and production sizing/stop-limit measurements are incomplete.

## Checksums

Verified by two consecutive builds producing byte-identical files and by `sha256sum -c` on both checksum files:

- `TA_ixe_compat-1.0.0.tgz` — `1e6b77161110044200546e3eece7ad00c1de3efd53c097416ef5bf24ff967ebd`
- `Linux_Auditd_ESCompatibility_2026-12-27.tar.gz` — `cf41af026f45b6976718e157a3083f7fa099df6a08c5f84ccd7476975a0041ca`
- Stage `SHA256SUMS` — `eb0e53405136dea6a93ddc184b9e593b7c884968837cea36b6120ae234c7d561`
- Stage `MANIFEST.json` — `b92f4068c84277354e0c21fc58ad6dc6a0f8dae363e1dec5b636638eb6cb42b8`

Reproduce with `python3 build_package.py`; the package secret scan found no credential patterns or private keys.
