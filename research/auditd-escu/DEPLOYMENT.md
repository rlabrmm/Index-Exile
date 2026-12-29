# Deployment guide — Linux_Auditd_ESCompatibility_2.0.0

Status: READY on tested bytes; no production deployment performed here. All steps are for an approved
Splunk search head/standalone environment using native auditd collection. Never enable ESCU saved searches
or alert actions from this package.

## Package contents and explicit destinations

See `dist/Linux_Auditd_ESCompatibility_2.0.0/INSTALL.md` and `MANIFEST.json` (`install_map`):

| Package path | Destination / action |
| --- | --- |
| `TA_ixe_compat/` | Extract to `$SPLUNK_HOME/etc/apps/TA_ixe_compat/` (preserve existing `local/` if upgrading) |
| `model/Linux_Auditd_Compat.json` | Install as `$SPLUNK_HOME/etc/apps/search/local/data/models/Linux_Auditd_Compat.json` (or import as data model `Linux_Auditd_Compat` in Search app); reload data models/apps |
| `model/datamodels.conf.optional` | Optional acceleration settings; merge `[Linux_Auditd_Compat]` into local `datamodels.conf` only after sizing approval (default `acceleration = false`) |
| `ESCU/linux_auditd_local_macros.conf` | Merge only the `[linux_auditd]` stanza into `$SPLUNK_HOME/etc/apps/DA-ESS-ContentUpdate/local/macros.conf` after backup; preserve all other stanzas |

Package hashes must match `dist/SHA256SUMS`; internal `sha256sum -c SHA256SUMS` must pass before installation.

## Pre-deployment snapshot (mandatory)

Store privately (not in Git/public artifacts), restricted permissions:

```sh
sudo cp -a $SPLUNK_HOME/etc/apps/DA-ESS-ContentUpdate/local/macros.conf  <private>/DA-ESS.macros.conf.bak
sudo cp -a $SPLUNK_HOME/etc/apps/search/local/data/models                  <private>/search-models.bak
sudo cp -a $SPLUNK_HOME/etc/apps/search/local/datamodels.conf             <private>/search-datamodels.conf.bak
sudo cp -a $SPLUNK_HOME/etc/apps/search/local/savedsearches.conf          <private>/search-savedsearches.conf.bak
sudo tar -C $SPLUNK_HOME/etc/apps -czf <private>/TA_ixe_compat.bak.tgz TA_ixe_compat 2>/dev/null || true
```

Record `auditctl -s`, `auditctl -l | sha256sum`, model REST metadata/ACL, btool effective props/macros and a
closed-window baseline count. Preserve immutable audit settings.

## Staging installation

1. Verify archive and internal checksums; extract to a staging directory.
2. Extract `TA_ixe_compat-2.0.0.tgz` into `$SPLUNK_HOME/etc/apps/`; set ownership/modes (dirs 755, files
   644, config files readable by Splunk) and confirm `default/app.conf` version `2.0.0`.
3. Install `model/Linux_Auditd_Compat.json` as above (130 declared fields). Splunk adds built-in BaseEvent
   fields implicitly at query time; model search returns fields with `Auditd.` prefix.
4. Merge `[linux_auditd]` macro override into DA-ESS local `macros.conf` without overwriting other stanzas.
   Merge is idempotent (replace existing `[linux_auditd]` stanza only).
5. Optionally install acceleration config only after sizing review (default disabled). If enabling, set
   `acceleration=true`, `earliest_time=-1h`, `cron_schedule=*/5 * * * *`, `max_concurrent=1`,
   `allow_old_summaries=false` as reviewed baseline.
6. Reload models, apps and macros (or restart Splunk through approved change procedure).
7. Set model ACL for least-privilege analysts (verified: `ess_analyst` read, admin write):
   `read = [admin, ess_analyst]`, `write = [admin]`, sharing `app` (apply via Splunk ACL or local.meta per
   site policy).
8. Verify `btool check` has 0 candidate-specific error lines; `btool props list linux_audit --app=TA_ixe_compat`,
   `btool transforms list ixe_ordered_args --app=TA_ixe_compat`, `btool macros list linux_auditd`.
9. Search visibility: run raw vs model counts over a closed window; confirm `msg`, `execve_command`,
   `proctitle`, `a4`-`a8`, `SYSCALL`, `UID`, `AUID`, and macro selector counts match. Test with a
   least-privilege role user (model read allowed, write denied). Do not enable detections or actions.

## Upgrade from published Linux_Auditd / 1.0.0

See `MIGRATION.md` and `migration.csv`. Keep legacy model and tags until consumers are migrated; test
side-by-side on fixed windows. For 1.0.0 RC installed layout, replace TA app with 2.0.0 and update model
source/acceleration as above; verify baseline snapshots.

## Verification and rollback

Run read-only closed-window checks; on failure restore the private snapshot (see `ROLLBACK.md`), reload
search knowledge, and verify baseline model/TA hashes, btool, ACL, audit state and counts.

## Collector prerequisites

- Native `/var/log/audit/audit.log` collected by existing UF (`Splunk_TA_nix`) into `index=linux`,
  `sourcetype=linux_audit`; monitor `/var/log` avoids per-file duplicates and includes rotated logs.
- `TA_ixe_compat` search-time props/transforms apply to `linux_audit` and preserve vendor defaults.
- Do not add duplicate monitors or route audit logs to main. No Auditbeat/Endpoint dependency.
