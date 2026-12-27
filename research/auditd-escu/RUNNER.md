# Evidence runner

`escu_runner.py` is a read-only qualification runner. It never enables saved searches, dispatches alerts, writes lookups, or modifies the lab. Secrets are accepted only through `SPLUNK_USER` / `SPLUNK_PASSWORD` (or command-line arguments that are not persisted) and are never included in output.

## Modes

| Mode | Requires lab opt-in | Purpose |
| --- | --- | --- |
| `offline` | no | Validate model/TA/macro source, evidence matrices, and 15 synthetic extraction fixtures. |
| `lab` | yes (`--lab-opt-in`) | Read-only server/model metadata and closed-window raw vs datamodel vs `tstats` field/type parity. |
| `compare` | yes (`--lab-opt-in`) | Strong per-identity comparison (host + audit event key + record type, preserving multiplicity) across raw, datamodel search, `tstats summariesonly=false`, and `tstats summariesonly=true`. |
| `report` | no | Read the last sanitized lab/compare JSON and coverage artifacts; prints `READY`/`NOT READY` and exits nonzero unless all gates pass. |

## Commands used for the 2026-12-27 evidence

Set credentials only in the current shell; do not save them in files:

```sh
export SPLUNK_USER=admin
export SPLUNK_PASSWORD='<from approved secret source>'

python3 escu_runner.py --mode offline

# Verified TLS using the lab certificate chain and CN resolution:
python3 escu_runner.py --mode lab --lab-opt-in \
  --server https://SplunkServerDefaultCert:8089 \
  --ca-cert /path/to/splunk-cert-chain.pem \
  --resolve SplunkServerDefaultCert:8089:192.0.2.10 \
  --start 1798357800 --end 1798357860 --timeout 60 \
  --output evidence/lab-parity-2026-12-27.json

python3 escu_runner.py --mode compare --lab-opt-in \
  --server https://SplunkServerDefaultCert:8089 \
  --ca-cert /path/to/splunk-cert-chain.pem \
  --resolve SplunkServerDefaultCert:8089:192.0.2.10 \
  --start 1798357800 --end 1798357860 --timeout 120 \
  --output evidence/lab-compare-2026-12-27.json

python3 escu_runner.py --mode report \
  --report-json evidence/lab-compare-2026-12-27.json
```

`--allow-insecure` exists only for explicitly acknowledged non-production debugging; it was not used for the recorded evidence. The management API certificate in the lab has CN `SplunkServerDefaultCert` with issuer `SplunkCommonCA`; the recorded run used the certificate chain plus curl `--resolve` with full hostname verification.

## Safety rules implemented

- SPL must start with `search` or `|`; destructive or action-bearing commands (`collect`, `delete`, `outputlookup`, `outputcsv`, `sendemail`, `sendalert`, `script`, `run`, `dispatch`, `savedsearch`, `map`, `mcollect`, `mevent`, `tscollect`, `close`, `refresh`, `summarize`) are rejected before dispatch.
- Only `/services/search/jobs/export` is used for reads. No saved-search actions or enablement endpoints are called.
- Intervals are explicit closed ranges (`--start`, `--end`); open-ended live windows are rejected.
- Results contain only aggregate counts, field names, identity digests, and error strings; raw events and credentials are not written.
- Each curl call has a bounded timeout; failures return nonzero.

## Exit codes

- `0`: mode checks passed; for `report`, readiness is `READY`.
- `1`: gate failure, validation error, missing report input, or `NOT READY` readiness.
- `2`: CLI/connection/gate precondition error.
