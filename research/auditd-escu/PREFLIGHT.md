# Preflight and post-install canary (v4 / 2.0.1)

Package qualification is **not** host operational readiness. A lab host restored to its captured
disabled audit state (`enabled 0`) is **NOT OPERATIONAL** for audit collection even when all package
gates are READY. Run this preflight before any production enablement and run the canary after install.

## Read-only preflight (no mutation)

1. Verify target identity (pinned SSH host key against `pinned known-host file`; `hostname` and boot id).
2. Capture current kernel audit state without toggling immutable settings:
   `auditctl -s; systemctl is-active auditd; auditctl -l | wc -l; auditctl -l | sha256sum`.
   Record `enabled`, `pid`, `lost`, `backlog`, `loginuid_immutable`, rule count/hash.
   - `enabled 0`: live checks require explicit authorization for bounded temporary enablement;
     otherwise mark live gates BLOCKED. Never set `enabled 0` when the captured state was 1 or 2.
   - `enabled 2` (locked/immutable): observe only; never alter immutable mode or toggle.
3. Verify `auditd` active and `/var/log/audit/audit.log` rotation configuration; confirm universal
   forwarder (`splunkd -p 8079`) is running and its input monitors `/var/log` with `index=linux`.
4. Record disk headroom, memory, UF queue sizes, license usage and current boot id.
5. Read model metadata/ACL, TA app/files hashes, effective `btool` for `linux_audit`,
   `ixe_ordered_args`, `linux_auditd` macro, and a closed-window baseline raw/model count.
6. Capture a per-run journaled snapshot (transaction) before any lab change; backups are private,
   restricted and hash-validated. Prefer the journaled transaction tools over manual edits.

## Post-install canary (benign, bounded, isolated)

1. With approved temporary enablement (initial state 0) or existing state 1/2, generate only benign
   tagged activity under a unique `/tmp/ixe_run_<run_id>` directory (mkdir, create/read/chmod/rename,
   tagged python printf, delete exact files and rmdir). No rule changes, no flush, no immutable toggle.
2. Restore only the state changed by this run after verifying rules/pid did not drift; if drift is
   detected, do **not** force audit off — stop and report.
3. Verify in a closed window that fresh audit records reached UF, `index=linux`,
   `sourcetype=linux_audit` and the dedicated model; marker records visible; no leakage to
   `index=main` and no duplicate `sourcetype=auditd`.
4. Wait boundedly for accelerated summaries to finalize (5-minute cron in lab); require
   `tstats summariesonly=false` and `summariesonly=true` to match raw counts/fields. Reject stale
   summaries instead of treating lag as loss.
5. Clean up the exact temporary files/directories, verify absence, and record initial/test/final
   audit states. If final `enabled 0`, mark host readiness `NOT OPERATIONAL` even when the package
   qualification decision is READY.

Reference implementation: `standalone-auditd/live_capture.py` and `load_test.py`. Recorded 2.0.1
evidence: `live-2.0.1-r3` (3445 records, summary finalized 135.7s after window end) and
`load-2.0.1-r4` (4271 records across 5 stages, summary latency 133.1s).
