# Deployment and rollback (research release candidate)

Status: **NOT READY**. Do not deploy as production-ready. These steps document the reviewed candidate and a safe staging path for the next qualification iteration.

## Package contents

Built by `build_package.py` under `dist/Linux_Auditd_ESCompatibility_2026-12-27/`:

- `TA_ixe_compat/` — search-time extraction app (`default/props.conf`, `default/transforms.conf`, `default/app.conf`, `metadata/default.meta`).
- `model/Linux_Auditd_Compat.json` — clean single-root model (`modelName=Linux_Auditd_Compat`, 121 declared fields).
- `ESCU/linux_auditd_local_macros.conf` — separately mergeable macro override `[linux_auditd]`.
- `MANIFEST.json`, `SHA256SUMS`, `README.md`, `COMPATIBILITY.md`.
- Tarballs: `TA_ixe_compat-1.0.0.tgz` and `Linux_Auditd_ESCompatibility_2026-12-27.tar.gz`.

The package does not include credentials, host keys, raw events, or vendor ESCU SPL. The released standalone `Linux_Auditd` model and existing local configurations are not overwritten by this tree.

## Pre-deployment snapshot (mandatory)

On the search head, before any change:

```sh
# Private backup location, not in the repository
sudo cp -a /opt/splunk/etc/apps/DA-ESS-ContentUpdate/local/macros.conf \
  /path/private/DA-ESS-ContentUpdate.local.macros.conf.pre-2026-12-27
sudo cp -a /opt/splunk/etc/apps/search/local/data/models \
  /path/private/search-local-data-models.pre-2026-12-27
sudo tar -C /opt/splunk/etc/apps -czf /path/private/TA_ixe_compat.pre-2026-12-27.tgz TA_ixe_compat 2>/dev/null || true
```

Record `splunk version`, model state, app permissions, and the existing `linux_auditd` macro output. Do not put the snapshot in Git or a public artifact directory.

## Staging deployment outline

1. Extract the release candidate tarball to a fresh staging directory; verify SHA-256 values in `SHA256SUMS` and verify `MANIFEST.json` file hashes.
2. Install `TA_ixe_compat/` as a clean app under the SH `etc/apps` (or review the changed files against the currently installed TA first). Set `metadata/default.meta` permissions as reviewed; keep app visibility restricted to administrators for a pilot.
3. Merge only the `[linux_auditd]` stanza from `ESCU/linux_auditd_local_macros.conf` into `DA-ESS-ContentUpdate/local/macros.conf`, preserving all other stanzas and comments. Back up the previous file first.
4. Import `model/Linux_Auditd_Compat.json` into the Search app or a dedicated research app; keep the existing model intact. Verify model name, root object `Auditd`, field count (121 declared fields; 125 entries after import when built-ins are included), and scope `index=linux` with `(sourcetype=linux_audit OR sourcetype=auditd)`.
5. Run `btool check` and confirm no candidate-specific errors. Do not enable saved searches or alerts during staging.
6. Validate with read-only fixed-window checks (`escu_runner.py --mode lab/compare`) and only enable acceleration after a separate sizing/review decision.

## Rollback

1. Disable/remove the staged `TA_ixe_compat` app or restore the prior app archive; do not leave extracted search-time props active.
2. Restore the prior `DA-ESS-ContentUpdate/local/macros.conf` from the private snapshot, then reload search knowledge (`splunk reload search` or the supported management operation for the deployment).
3. Remove or disable the `Linux_Auditd_Compat` research model/acceleration and restore the prior model files if the model location was changed.
4. Verify `btool macros list linux_auditd --debug`, `btool props list linux_audit --debug`, model listing, and a closed-window raw count against the pre-change baseline.
5. Remove any temporary staging directories and confirm no credentials or snapshots were left in public release directories.

See [ROLLBACK.md](ROLLBACK.md) for the lab-state rollback record.
