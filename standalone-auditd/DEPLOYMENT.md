# Deployment guide — Linux_Auditd_ESCompatibility_2.0.1

Status: **READY** on tested package bytes 2.0.1 (2026-12-29); no production deployment performed.
All steps are for an approved Splunk search head/standalone environment using native auditd collection.
Never enable ESCU saved searches or alert actions from this package. Read `PREFLIGHT.md` and
`RECOVERY.md` before touching a host.

## Package contents and explicit destinations

See `dist/Linux_Auditd_ESCompatibility_2.0.1/INSTALL.md` and `MANIFEST.json` (`install_map`):

| Package path | Destination / action |
| --- | --- |
| `TA_ixe_compat/` | Extract to `$SPLUNK_HOME/etc/apps/TA_ixe_compat/` (preserve existing `local/` if upgrading); app version 2.0.1 |
| `model/Linux_Auditd_Compat.json` | Install as `$SPLUNK_HOME/etc/apps/search/local/data/models/Linux_Auditd_Compat.json` (or import as data model `Linux_Auditd_Compat` in Search app); reload models/apps |
| `model/datamodels.conf.optional` | Optional acceleration settings; merge `[Linux_Auditd_Compat]` stanza only into local `datamodels.conf` after sizing approval (default `acceleration = false`; lab qualification retained baseline acceleration during live/load) |
| `ESCU/linux_auditd_local_macros.conf` | Merge only `[linux_auditd]` stanza into `$SPLUNK_HOME/etc/apps/DA-ESS-ContentUpdate/local/macros.conf` after backup; preserve all other stanzas |

Package hashes must match `dist/SHA256SUMS`; internal `sha256sum -c SHA256SUMS` must pass before
installation:
`TA_ixe_compat-2.0.1.tgz` `b5ab9e0f...589a1e10c`, `Linux_Auditd_ESCompatibility_2.0.1.tar.gz`
`901632f7...6b987e4710` (full values in `RELEASE-NOTES.md`/`dist/SHA256SUMS`).

## Pre-deployment preflight + snapshot (mandatory)

1. Run the read-only preflight in `PREFLIGHT.md`: capture host identity, `auditctl -s` (including
   enabled state/pid/lost/backlog/immutable), rules count/hash, service/forwarder, queues/disk,
   model metadata/ACL, btool effective config and closed-window baseline count. If audit is disabled 0
   and live validation is needed, obtain explicit authorization for bounded temporary enablement;
   never alter immutable state 2 or force audit off.
2. Store private backups (not Git/public artifacts), restricted permissions: TA dir, model files,
   only the `[linux_auditd]` stanza/file backup, datamodels.conf, savedsearches.conf, model ACL via
   REST. Do not replace whole shared config files during installation; merge owned stanzas only.
3. Prefer journaled transactions (`safe_lab.py` / `lab_candidate.py`) in lab/change automation so every
   exact resource/backup/expected state is recorded before writes.

## Staging installation

1. Verify archive and internal checksums; extract to a staging directory.
2. Extract `TA_ixe_compat-2.0.1.tgz` into `$SPLUNK_HOME/etc/apps/`; set ownership/modes per site
   (`splunk:splunk`, dirs 755, files 644, config readable/suitable) and confirm `default/app.conf`
   version `2.0.1`.
3. Install `model/Linux_Auditd_Compat.json` (130 declared fields) as above. Splunk adds built-in
   BaseEvent fields implicitly; model search returns fields with `Auditd.` prefix (use rename for
   unprefixed predicates/SLO queries).
4. Merge only `[linux_auditd]` into DA-ESS local `macros.conf` without overwriting other stanzas.
5. Optionally install acceleration config after sizing review (package default disabled). Lab baseline
   used acceleration enabled `-1h`, cron `*/5`, max_concurrent 1, summaries verified finalized.
6. Reload models/apps/macros (or approved restart).
7. Set model ACL for least-privilege analysts (verified `ess_analyst` read, admin write; see
   `DEPLOYMENT.md`/lab report), sharing app as policy requires.
8. Verify `btool check` candidate error lines 0; `btool props list linux_audit --app=TA_ixe_compat`,
   `btool transforms list ixe_ordered_args --app=TA_ixe_compat`, `btool macros list linux_auditd`.
9. Run closed-window search visibility checks and the benign post-install canary from `PREFLIGHT.md`;
   confirm raw/model/tstats false/true parity, no main leakage/duplicates, cleanup exact, audit state
   restored and no rules/pid drift. Do not enable detections/actions.

## Upgrade / migration from published Linux_Auditd / 1.0.0 / 2.0.0

See `MIGRATION.md` and `migration.csv` (72 direct rules etc unchanged). Keep legacy model/tags until
consumers migrate; test side-by-side on closed windows. For 2.0.0 installations the TA props/transforms
and 130-field model contract are unchanged; 2.0.1 updates package/TA version and safety/evidence tooling,
so replace TA archive and reload, preserving unrelated local files/stanzas. If a prior operational
installation exists, distinguish actual upgrade from simulated migration; package lab used simulated
legacy `SA_index_exile_auditd` side-by-side (45 objects; legacy root 0 on auditd sourcetype; target
type counts matched raw).

## Rollback / recovery

Use the safe journaled procedure in `ROLLBACK.md`/`RECOVERY.md` (plan first with existing run ID;
apply only with explicit lab opt-in; verify live baseline). A restored disabled host remains **NOT
OPERATIONAL** for audit collection even when package qualification is READY.

## Collector prerequisites

- Native `/var/log/audit/audit.log*` collected by existing UF (`Splunk_TA_nix`) into `index=linux`,
  `sourcetype=linux_audit`; monitor `/var/log` prevents duplicate monitors and includes rotated logs.
- `TA_ixe_compat` search-time props/transforms apply to `linux_audit` and preserve vendor defaults.
- Do not route audit logs to main or add duplicate monitors. No Auditbeat/Endpoint dependency.
