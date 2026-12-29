# Rollback and recovery guide (2.0.1 / v4)

No production deployment was performed. Rollback uses the journaled transaction created by the exact
run being reversed; old blanket commands (`rm -rf`, wildcards, recursive chown/chmod, whole shared-config
replacement, unconditional `auditctl -e 0`) are forbidden and have been removed.

## Plan first (read-only, existing run ID required)

```sh
python3 standalone-auditd/restore_lab.py --run-id <existing-run-id>
```

The plan validates the snapshot manifest against the target host/boot id and run ID, validates every
backup hash and allowlisted path, checks expected post-change state and reports drift or unexpected
unrelated targets; it performs **no** writes. Fresh restoration IDs and implicit "latest snapshot"
selection are refused.

## Apply rollback (explicit lab opt-in only)

```sh
python3 standalone-auditd/restore_lab.py --run-id <existing-run-id> \
  --apply --lab-opt-in --verify-live
```

`safe_lab.py` restores only exact run-owned resources:

- files restored from validated backups via temp+fsync+rename with original mode/owner and verified
  content hash; run-created files removed only if they still match expected post-state;
- shared configs edited per owned stanza only (`[linux_auditd]`, `[Linux_Auditd_Compat]`); unrelated
  stanzas and concurrent unrelated edits preserved; owned-stanza drift rejects restore;
- created directories removed only when empty; temp paths cleaned exact; no recursive permission changes;
- journaled REST objects (model ACL copy, created test user/index/HEC token) restored/deleted only when
  created by the run;
- repeat apply after `rolled_back` is idempotent and re-verifies; failure mid-restore leaves
  `rollback_incomplete` and the same command resumes safely.

`--verify-live` reloads Splunk knowledge read-only and checks effective `btool`, model fields/ACL,
baseline search counts over `[1798394630,1798394640)`, sentinel hashes, forwarder/auditd processes and
audit state against the journaled initial state; immutable mode is verified unchanged.

## What was tested in the lab

- Package lab rollback (`pkgtest-2.0.1-candidate3`): exact 2.0.1 archives installed, reinstall and
  legacy migration tested, then journaled rollback restored baseline model 125 fields/ACL, TA file
  hashes/no app.conf, owned macro/datamodel stanzas, watched savedsearches/Study sentinels content+perms,
  deleted legacy app/created files, removed temp user and restored ACL; all 46 package checks and
  restore-verification checks passed.
- Candidate install session (`qual-install-2.0.1-r2`) used for live/load/fixtures: restored with
  `--apply --lab-opt-in --verify-live`; all 29 live baseline checks passed.
- Real interrupted recovery: `pkgtest-2.0.1-candidate2` failed mid-apply and mid-rollback (large write
  transport limit); fixed large-payload transport then resumed rollback through journal validation;
  baseline verified before clean candidate3 qualification.
- Offline regression: wrong host/run, corrupt/missing backup, symlink/path escape, interrupted change,
  failure mid-restore, repeat restore, unrelated sentinel preservation, concurrent unrelated edit,
  owned drift rejection (see `RECOVERY.md` and `workspace/tests/test_v4_safe_recovery.py`).

## Final lab state

`standalone-auditd/reports/final-state-2.0.1.json`: baseline restored, audit `enabled 0`, `pid 673`,
`lost 0`, `backlog 0`, 207 rules/rules hash unchanged, `loginuid_immutable 0 unlocked`, QA model/index/
legacy app absent, forwarder/auditd running. **Restored disabled host is NOT OPERATIONAL for audit
collection**; package READY is separate from host readiness. Run `PREFLIGHT.md` before production use.

## Failure handling

If a run/rollback crashes, keep the private journal untouched and rerun the plan then apply with the
same explicit run ID. Never delete `private transaction storage/<run_id>` backups before a verified
`rolled_back` state and successful `--verify-live`.
