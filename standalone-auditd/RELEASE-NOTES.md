# Release notes — Linux_Auditd_ESCompatibility_2.0.1

Date: 2026-12-29. Decision: **READY** on tested bytes 2.0.1 (no production deployment performed).
Prior 2.0.0 release/qualification is preserved in `HISTORY-2.0.0.md` and local Git history and was not
reused as fresh 2.0.1 evidence.

## Included

- `TA_ixe_compat/` 2.0.1 app tree (`default/app.conf` version 2.0.1, `default/props.conf`,
  `default/transforms.conf`, `metadata/default.meta`; props/transforms unchanged from 1.0.0/2.0.0).
- `model/Linux_Auditd_Compat.json` — single-root `Auditd` model, 130 declared fields, constraint
  `index=linux (sourcetype=linux_audit OR sourcetype=auditd)`.
- `model/datamodels.conf.optional` — optional acceleration settings (default disabled; sizing approval required).
- `ESCU/linux_auditd_local_macros.conf` — separately mergeable `[linux_auditd]` macro override.
- `MANIFEST.json` with explicit `install_map`, content hashes, versions; fixed `PACKAGE_CANDIDATE`
  marker in `decision.json`; authoritative release decision external to archives.
- `SHA256SUMS`, `INSTALL.md`, `README.md`, `decision.json`.
- Package contains no credentials, host keys, raw events, private evidence, internal paths or vendor ESCU SPL.

## Checksums (two clean builds identical)

- `TA_ixe_compat-2.0.1.tgz` — `b5ab9e0fb23b17da8b5e12a81953e47b60fd04a4300aa10fc32be9f589a1e10c`
- `Linux_Auditd_ESCompatibility_2.0.1.tar.gz` — `901632f7f9de1f63afb68860a5c23841b874d8bf5f1a1de904a5266b987e4710`
- Stage `SHA256SUMS` — `ccbe5958fc333a063b90463d33e0b6ee471c334fd51f0dee1cc96e05ffa959d5`
- Stage `MANIFEST.json` — `4aa75d75df37142421a31cfdec985363c65e33a14fea18ab4887df3ad3bbc1a6`

## v4 remediation and qualification highlights

- Safe recovery: plan-by-default journaled rollback (`restore_lab.py` + `safe_lab.py`), validated
  host/run snapshot manifest and backup hashes, path/symlink/escape guards, per-owned-stanza config
  edits preserving unrelated stanzas/models/alerts, exact owned cleanup, drift detection, resumable/
  idempotent restore; audit state guard (0 requires authorization, 1/2 observed only, immutable never
  altered, no forced off on drift). Old blanket restore removed.
- Evidence verifier: fixed artifact-role inventory independent of submitted file list; recomputed
  underlying outcomes; binds phase run IDs, archive/config hashes, scope, budgets and windows; rejects
  duplicate/stale/mock/mismatched hashes even when refreshed; shared offline computed decision for
  verify/report; 22/22 required mutation tests on independent known control bundle, independently
  re-run by final verification; empty file lists with PASS flags fail nonzero with specific reasons.
- Detection fixtures: `fixtures-2.0.1-r4` 73/73 rules, 240/240 cases (88 positive, 73 near-miss,
  73 missing-input, 6 boundary); frozen rule-specific machine oracle (values + exact aggregates)
  derived from inputs before searches; original and model each 240/240 against oracle and equal.
- Live capture/parity (`live-2.0.1-r3`, closed window `[1798529265,1798529278)`): 3445 records,
  15 marker records; host rotated logs (`audit.log.1`, `.2`, `.2.gz`, `.3`, `.3.gz`, `.4`, `.4.gz`, `.5.gz`),
  raw, model, `tstats false`, `tstats true` identical identity digest/fields (0 diffs); summary
  finalized 135.7s after window end; activity/temp cleanup verified; state restored to 0; no leakage
  to main, no duplicate sourcetype auditd.
- Load (`load-2.0.1-r4`, budgets v3): smoke 239 + paced 631 + bursts 739 + sustained 2027 +
  restart_recovery 635 = 4271 records; 0 lost/extra/count-diff/duplicates; online p95 ≤2.56s,
  p99 ≤2.68s; restart recovery 6.007s ≤60s; audit lost 0/backlog 0; 9 exact temp journal resources
  cleaned; summary 4271/4271 and msg 4271/4271, lag 133.1s ≤900s; initial/final audit state unchanged.
- Package lab (`pkgtest-2.0.1-candidate3`) on exact 2.0.1 archives: fresh install/version 2.0.1/130
  fields/ownership, btool 0 candidate errors, visibility counts 3851/fields match, ACL + `ess_analyst`
  read/write denied, simulated legacy migration 45 objects, reinstall idempotence preserving unrelated
  stanza, journaled rollback + REST/sentinel verification, baseline btool/search/ACL/model 125/audit
  checks pass (`restore-verification.json`). Fresh candidate install session restored with live
  verification; final host state check `final-state-2.0.1.json` all baseline checks true.
- Host readiness: lab audit restored **enabled 0**; restored disabled host is **NOT OPERATIONAL** for
  audit collection. Package qualification READY is separate; run `PREFLIGHT.md` preflight/canary before
  production enablement.

## Residual limitations

See `LIMITATIONS.md`, `KNOWN-GAPS.md`, `PREFLIGHT.md`, `PRODUCTION-QUALIFICATION.md`. No production
deployment, commit or push performed.
