# Index Exile 1.0.1 — Linux_Auditd

This research and documentation update keeps the [1.0.1 extraction fix](RELEASE-1.0.1.md) and production apps unchanged. It adds [native auditd qualification results](../research/README.md) alongside the Auditbeat study. Neither prototype is approved for deployment.

## Release assets

Attach `SA_index_exile_auditd.tgz` and `SHA256SUMS`. Verify with `sha256sum -c SHA256SUMS` in the download directory. The model requires the compatible Linux TA described in [Installation](INSTALL.md). Obtain the TA separately. Acceleration starts disabled; no converted searches are enabled.

The model-only download excludes vendor files, candidate detections and lab overrides. Before publishing the full repository or its automatic source archives, review [third-party redistribution terms](THIRD_PARTY.md), including the bundled TA and detection candidates.

## Verification — 2026-12-27

From the repository root, run `python scripts/package.py --build build`, then `python scripts/validate.py --build build` and `python -m unittest discover -s tests`. The local snapshot passed 17 package checks and 27 tests. No new live Splunk or AppInspect run was performed. Follow the [validation guide](VALIDATION.md) before rollout.
