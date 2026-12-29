# Rollback and lab restoration record

## Package rollback (tested in isolated lab)

Tested with final archives in `pkgtest-final-20261228T191000Z` and independent `restore-final-20261228T193000Z`:

1. Disable/remove staged `TA_ixe_compat` and restore pre-change TA archive (baseline layout had TA
   props/transforms/metadata without `app.conf`).
2. Restore pre-change `DA-ESS-ContentUpdate/local/macros.conf` (baseline `[linux_auditd]` override).
3. Restore pre-change `search/local/data/models/` (baseline `Linux_Auditd_Compat.json` 125 REST fields
   = 121 declared + 4 built-ins, plus Study) and remove QA/test model.
4. Restore `datamodels.conf` and `savedsearches.conf` baseline contents.
5. Restore model ACL baseline (`read=[admin]`, `write=[admin]`), remove legacy temporary app and QA index
   `ixeqa_audit`, reload models/apps/macros/saved searches.
6. Verify `btool check` candidate error lines 0, baseline props/transforms hashes, baseline macro, model
   fields 125, baseline model search 3851 over `[1798394630,1798394640)`, `auditctl` enabled 0/lost 0/
   backlog 0, universal forwarder running, temp files removed.

## Lab changes made and restoration status

- **Kernel auditing**: initially `enabled 0` (daemon pid 60899, 207 rules). Temporarily enabled with
  `auditctl -e 1` only for bounded live/load windows and accompanied by `auditctl -e 0` in `finally`
  blocks; no rules added/removed/flushed, no immutable changes. No audit rule deltas were proposed.
  After a lab VM reboot, boot default auditing came up `enabled 1`; reset to `enabled 0` and verified.
  Final verified: `enabled 0`, `lost 0`, `backlog 0`; rules count/hash unchanged from baseline.
- **Model/TA/macro/package**: candidate v2 installed temporarily for live/load/package tests; baseline
  restored from private pre-change snapshot at end of final package test and again by independent restore
  run. QA model `Linux_Auditd_QA` and test index `ixeqa_audit` removed. Baseline model 125 fields,
  admin-only ACL, TA hashes, macro, datamodels and savedsearches baseline hashes verified.
- **Pre-existing unrelated lab test alert** (`[this is a test]` in `search/local/savedsearches.conf`,
  webhook action every minute) generated severe alert-error flooding and host contention during early
  attempts. It was temporarily disabled for stable measurement and its original baseline file was restored
  during final baseline restoration (matching baseline hash). It was not created or used by this track.
- **Forwarder**: restarted after VM reboot; recovery test stopped/restarted it within bounded stage;
  final process running and caught up.
- **Temporary files**: `/tmp/ixeqa_*`, `/tmp/ixe_*`, uploaded package/restore files, HEC test token, temp
  fixture index/model and activity directories removed/cleaned.

## Failure handling

All scripts restore `auditctl -e 0` in `finally` blocks even on exception. If package/gate failure occurs,
restore the private snapshot as above and confirm baseline model search and audit state before re-testing.
