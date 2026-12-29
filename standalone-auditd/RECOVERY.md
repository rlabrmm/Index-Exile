# Safe journaled recovery (v4 / 2.0.1)

The previous blanket restore path was removed. No script runs recursive directory deletion,
wildcard cleanup, recursive chmod/chown, whole shared-config replacement or unconditional
`auditctl -e 0`.

## Journal and snapshot model

`standalone-auditd/safe_lab.py` implements `LabTransaction`:

- **Explicit run ID**: a run is bound to a non-empty existing run ID; recovery never generates a
  fresh restoration ID and never picks the "latest" snapshot.
- **Host/run binding**: journal + `snapshot-manifest.json` record verified target hostname/boot id,
  run ID, allowlisted paths and backup hashes. Wrong host, wrong run, tampered journal, missing or
  corrupt backups and path escapes/symlinks are rejected before any mutation.
- **Pre-write journal**: exact path, original existence/type/content hash/mode/owner/group (and
  ACL hash when `getfacl` is available), local private backup bytes/hash, and expected post-change
  state are written before writes. Shared config files are managed per stanza only
  (`[linux_auditd]`, `[Linux_Auditd_Compat]`); unrelated stanzas are preserved.
- **Atomic writes**: temp file in same directory + fsync + mode/owner + `os.replace`; remote helper
  validates paths/symlinks and removes temp files. Large payloads use a unique upload temp path.
- **Exact cleanup**: only paths created/owned by the run are removed; newly created directories
  are removed only when empty; unrelated files/models/alerts/macros are watched and verified.

## Recovery modes and commands

Default is a **read-only plan**. Applying requires explicit `--lab-opt-in` and an existing run ID:

```sh
# read-only plan (validates manifest, backups, paths and drift; no writes)
python3 standalone-auditd/restore_lab.py --run-id <existing-run-id>

# apply rollback only after plan review + explicit lab opt-in
python3 standalone-auditd/restore_lab.py --run-id <existing-run-id> \
  --apply --lab-opt-in --verify-live
```

`restore_lab.py` restores files from validated backups atomically, restores or removes only owned
stanzas, removes only run-created resources, verifies resource metadata/content equals original,
verifies watched unrelated objects, and rejects unexpected drift in managed resources. A failed
mid-restore leaves state `rollback_incomplete`; repeating the same command resumes safely.
Repeating after `rolled_back` is idempotent and re-verifies original state. Optional
`--verify-live` reloads Splunk knowledge and checks effective `btool`, model fields/ACL, baseline
search counts, sentinels and audit state.

Transaction journals and backups remain private under `private transaction storage/<run_id>/`
(ignored, mode-restricted). Runtime scripts (`live_capture.py`, `load_test.py`,
`run_rule_fixtures.py`, `package_lab_test.py`, `lab_candidate.py`) journal their own temp paths,
REST objects, ACLs, audit state and selected files/stanzas through the same model.

## Offline regression cases (all passing)

`workspace/tests/test_v4_safe_recovery.py` and `workspace/tests/test_v4_verifier.py` cover:

- default plan is read-only; apply without `--lab-opt-in` refused; wrong host, wrong/unknown run ID,
  tampered journal, corrupt/missing backup and symlink/escape/unrelated target rejected;
- interrupted apply, failure mid-restore with resume, idempotent repeated restore;
- unrelated sentinel objects/stanzas preserved, concurrent unrelated edit preserved, owned-stanza
  drift rejected, created files/dirs removed only when run-owned;
- audit states 0/1/2 with mock transport: state 0 requires explicit authorization; state 1/2 are
  observed without toggling; concurrent drift refuses `auditctl -e 0`;
- verifier fixed-role inventory, missing-section/file/malformed cases, empty file lists with PASS
  flags, failed inner check with passing outer flag, refreshed mismatched package hashes, duplicate
  evidence, mock-as-live, blocked runs, stale `decision.json` from verify/report CLI paths;
- 22/22 mutation tests on the known control bundle (`tests/control_bundle/`).

Live failure demonstration during 2.0.1 qualification: an initial package-lab run
(`pkgtest-2.0.1-candidate2`) failed during apply at a duplicate mkdir and then mid-rollback on a
large write; the journal remained resumable (`rollback_incomplete`/drift validation) and was
recovered with `restore_lab.py --apply --verify-live`, with every baseline check passing before
re-running package qualification cleanly on the final candidate (`pkgtest-2.0.1-candidate3`).
