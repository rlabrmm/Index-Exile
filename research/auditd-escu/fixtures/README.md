# Fixtures

`fixtures/synthetic_audit_records.json` contains 15 sanitized synthetic audit records for offline extraction-layer tests. They are not raw lab events and do not prove kernel collection. They test the committed `TA_ixe_compat` expressions for:

- audit event identity/key extraction (fractional and non-fractional timestamps, missing/malformed headers)
- type normalization (`audit_type`)
- ordered EXECVE command assembly with quoted, hex-encoded, repeated and incomplete arguments
- proctitle handling for quoted, NUL-separated hex, malformed hex, empty and missing values

The runner's `offline` mode evaluates these fixtures with a Python semantic mirror of the committed TA expressions and reports per-case pass/fail. Live Splunk validation is performed separately in `lab`/`compare` modes; the 2026-12-27 live benign fixture is documented in `PRODUCTION-QUALIFICATION.md`.
