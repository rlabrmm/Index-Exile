# Qualification runner and verification commands

The development qualification workspace provides an automated runner (`escu_runner.py`) and
lab-side scripts for offline validation, live capture/parity, evidence verification, deterministic
packaging and baseline restoration. Lab-side tooling and private evidence snapshots are not distributed
in this public tree; the release package and summary evidence are included here.

## Public/offline commands

Run from the repository root (`Index-Exile`) or the development `Dev` workspace as appropriate:

```sh
# Offline source/schema/fixture-summary validation (no network)
python3 research/auditd-escu/escu_runner.py --mode offline

# Deterministic package build: builds twice and compares SHA-256 (requires build decision snapshot)
python3 research/auditd-escu/escu_runner.py --mode build --twice

# Decision report
python3 research/auditd-escu/escu_runner.py --mode report
```

## Development/lab commands (development workspace only)

The following modes are implemented in the development runner and were used for the recorded evidence
(`PRODUCTION-QUALIFICATION.md` summarizes results):

```sh
python3 research/auditd-escu/escu_runner.py --mode live --lab-opt-in --enable-seconds 7
python3 research/auditd-escu/escu_runner.py --mode verify --lab-opt-in
python3 research/auditd-escu/escu_runner.py --mode restore --lab-opt-in
```

- `live`: bounded fresh capture and closed-window parity; credentials only from environment; verified
  SSH host key and TLS; temporary `auditctl -e 0/1` restored even on failure.
- `verify`: validates evidence hashes, run-ID coherence, scope/branch completeness and negative verifier
  self-tests; exits nonzero unless decision is READY.
- `restore`: restores private pre-change baseline snapshot and verifies baseline hashes/counts/ACL.
- `build`: deterministic archives; `--twice` fails if two clean builds differ.
- Exit codes: 0 success/READY, 1 gate/validation failure, 2 CLI/precondition failure. Secrets are never
  stored in outputs or files.

## Package verification

```sh
cd research/auditd-escu/dist
sha256sum -c SHA256SUMS --ignore-missing
# verify internal stage checksums after extracting the archive
```
