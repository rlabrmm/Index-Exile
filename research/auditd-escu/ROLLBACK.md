# Rollback record — lab changes made during qualification

Date: 2026-12-27 (UTC)

## Kernel auditing change

- Pre-change observation: `auditctl -s` reported `enabled 0`; auditd service active (`Main PID 60899`); 207 loaded rules (`auditctl -l | wc -l`); `/var/log/audit/audit.log` present and receiving some audit records.
- Temporary change: `auditctl -e 1` executed at approximately 2026-12-27T06:02:52Z to permit live positive extraction testing. No audit rules were added, removed, or weakened; no rule flush or immutable-mode action was taken.
- Verification after enable: `auditctl -s` reported `enabled 1`.
- Cleanup completed: `auditctl -e 0` executed at 2026-12-27T08:28:57Z. Verified `auditctl -s` reports `enabled 0`, `lost 0`, `backlog 0`; `/tmp` helper scripts and fixture directories removed (no leftovers); `/var/log/audit` about 40 MB; root filesystem 28 GB available (50% used).

## Other lab state

- The existing `Linux_Auditd_Compat` model acceleration was already enabled with `*/5 * * * *`, `-1h`, `max_concurrent=1` before the fixed-window checks; it was not changed during this run. It remains a research pilot and must be reviewed before production.
- No ESCU saved searches were enabled, disabled, or modified. No alerts were dispatched.
- No package was installed, upgraded, or rolled back in the lab during this run; those gates remain unverified.
- No production deployment was performed.

## Rollback of the release candidate package

Follow [DEPLOYMENT.md](DEPLOYMENT.md#rollback): restore the saved `DA-ESS-ContentUpdate/local/macros.conf`, restore/remove the pilot TA and model from the private pre-change snapshot, reload search knowledge, verify btool precedence and fixed-window counts, and remove staging directories.
