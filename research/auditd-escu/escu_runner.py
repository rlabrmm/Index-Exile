#!/usr/bin/env python3
"""Standalone Linux_Auditd_Compat qualification runner (v4 / package 2.0.1).

Modes:
  offline  Validate model/TA/macro/oracle sources and frozen scope/cases; no network.
  live     Require --lab-opt-in (+ --authorize-temporary-enable if initially disabled):
           bounded fresh capture + closed-window parity + finalized summaries.
  verify   Validate the evidence bundle with fixed-role verifier; require computed READY.
  build    Build deterministic release package (--twice compares two clean builds).
  restore  Read-only rollback plan by default; --lab-opt-in applies rollback for an
           explicitly existing journaled --run-id (never generates/latest).
  report   Compute decision offline from evidence bundle (never trusts stale decision.json).

Secrets are read only from environment (SPLUNK_USER, SPLUNK_PASSWORD,
LAB_SSH_PASSWORD); they are never written.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
import subprocess
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEV = HERE.parent.parent
STANDALONE = DEV / "standalone-auditd"
MODEL = HERE / "Linux_Auditd_Compat.json"
TA = HERE / "TA_ixe_compat"
MACROS = HERE / "ESCU" / "local" / "macros.conf"
VERSION = "2.0.1"


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_sub(cmd, timeout):
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        sys.stderr.write(p.stdout[-4000:] + p.stderr[-4000:])
    return p.returncode, p.stdout, p.stderr


def offline():
    errors = []
    checks = {}
    try:
        m = json.loads(MODEL.read_text(encoding="utf-8"))
        obj = m["objects"][0]
        fields = [f["fieldName"] for f in obj["fields"]]
        checks["model"] = {"modelName": m.get("modelName"), "objects": len(m["objects"]), "fields": len(fields),
                           "duplicate_fields": sorted({f for f in fields if fields.count(f) > 1}),
                           "constraint": "; ".join(c.get("search", "") for c in obj.get("constraints", []))}
        if m.get("modelName") != "Linux_Auditd_Compat": errors.append("modelName != Linux_Auditd_Compat")
        if len(m.get("objects", [])) != 1: errors.append("model must have exactly one Root object")
        if len(fields) != 130: errors.append(f"model field count {len(fields)} != 130")
        for req in ("msg", "SYSCALL", "UID", "AUID", "a4", "a5", "a6", "a7", "a8", "execve_command", "proctitle", "audit_event_key"):
            if req not in fields: errors.append(f"missing model field {req}")
        if "index=linux" not in checks["model"]["constraint"] or "linux_audit" not in checks["model"]["constraint"]:
            errors.append("model constraint missing index=linux / linux_audit")
        props = (TA / "default" / "props.conf").read_text(encoding="utf-8")
        trans = (TA / "default" / "transforms.conf").read_text(encoding="utf-8")
        appconf = (TA / "default" / "app.conf").read_text(encoding="utf-8")
        macros = MACROS.read_text(encoding="utf-8")
        checks["ta"] = {"props_sha256": sha(TA / "default" / "props.conf"), "transforms_sha256": sha(TA / "default" / "transforms.conf"),
                        "app_version": VERSION, "app_conf_ok": f"version = {VERSION}" in appconf}
        if f"version = {VERSION}" not in appconf: errors.append(f"TA app.conf version != {VERSION}")
        if "EVAL-audit_type = type" not in props or "EVAL-execve_command" not in props or "EVAL-proctitle" not in props:
            errors.append("TA props extraction checks failed")
        if "ixe_ordered_args" not in trans or "MV_ADD = true" not in trans:
            errors.append("TA ordered args transform missing")
        if 'sourcetype="auditd"' not in macros or 'sourcetype="linux_audit"' not in macros or "index=linux" not in macros:
            errors.append("ESCU linux_auditd macro override incomplete")
        checks["macro_sha256"] = sha(MACROS)
        # frozen scope/cases/evidence
        import csv
        scope = list(csv.DictReader((STANDALONE / "scope.csv").open(encoding="utf-8")))
        cases = list(csv.DictReader((STANDALONE / "cases.csv").open(encoding="utf-8")))
        direct = [r for r in scope if r.get("scope") == "direct_linux_auditd"]
        shared = [r for r in scope if r.get("scope") == "shared_linux_auditd_branch"]
        indirect = [r for r in scope if r.get("scope") == "indirect_cross_source_risk"]
        checks["scope"] = {"direct": len(direct), "shared": len(shared), "indirect": len(indirect), "cases": len(cases)}
        if len(direct) != 72: errors.append(f"direct rules {len(direct)} != 72")
        if len(shared) != 1: errors.append(f"shared branches {len(shared)} != 1")
        if len(indirect) != 1: errors.append("indirect rule not reconciled")
        if len(cases) != 240: errors.append(f"fixture cases {len(cases)} != 240")
        if len({c["fixture_id"] for c in cases}) != len(cases): errors.append("duplicate fixture IDs in cases.csv")
        if "expected_result" not in (cases[0].keys() if cases else {}):
            errors.append("cases.csv missing expected_result oracle")
        oracle_path = STANDALONE / "fixtures" / "rule_expected_oracle.json"
        if not oracle_path.exists():
            errors.append("rule_expected_oracle.json missing")
        else:
            oracle = json.loads(oracle_path.read_text(encoding="utf-8"))
            checks["oracle"] = {"fixtures": len(oracle.get("cases", {})), "sha256": sha(oracle_path)}
            if set(oracle.get("cases", {}).keys()) != {c["fixture_id"] for c in cases}:
                errors.append("oracle fixture IDs mismatch cases.csv")
            if any("expected_result" not in c for c in cases):
                errors.append("cases missing expected_result")
        for rid in [r["id"] for r in direct + shared]:
            rc = [c for c in cases if c["rule_id"] == rid]
            if not any(c["branch_type"] == "positive" for c in rc): errors.append(f"{rid} missing positive case")
            if not any(c["branch_type"] in ("near_miss", "boundary") for c in rc): errors.append(f"{rid} missing negative/boundary case")
            if not any(c["branch_type"] == "missing_input" for c in rc): errors.append(f"{rid} missing missing_input case")
            for c in rc:
                try:
                    o = json.loads(c["expected_result"])
                    if int(o["expected_rows"]) != int(c["expected_rows"]): errors.append(f"{c['fixture_id']} oracle rows mismatch")
                    if c["branch_type"] == "positive" and not (o.get("expected_values") or o.get("expected_aggregates")):
                        errors.append(f"{c['fixture_id']} oracle has no machine-checkable expectations")
                except Exception as e:
                    errors.append(f"{c['fixture_id']} invalid expected_result: {e}")
        # extraction fixtures present
        ext = HERE / "fixtures" / "synthetic_audit_records.json"
        if ext.exists():
            ec = json.loads(ext.read_text(encoding="utf-8"))
            checks["extraction_fixtures_present"] = len(ec.get("cases", []))
            if len(ec.get("cases", [])) < 15: errors.append("extraction fixtures < 15")
    except Exception as e:
        errors.append(f"offline validation exception: {e}")
    res = {"mode": "offline", "ok": not errors, "errors": errors, "checks": checks}
    print(json.dumps(res, indent=2))
    return 0 if not errors else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", required=True, choices=["offline", "live", "verify", "build", "restore", "report"])
    ap.add_argument("--lab-opt-in", action="store_true")
    ap.add_argument("--authorize-temporary-enable", action="store_true")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--timeout", type=int, default=1200)
    ap.add_argument("--twice", action="store_true", help="build mode: build twice and compare hashes")
    ap.add_argument("--enable-seconds", type=float, default=7.0)
    ap.add_argument("--bundle", default=str(STANDALONE / "evidence-bundle.json"))
    ap.add_argument("--decision-json", default=str(STANDALONE / "decision.json"))
    args = ap.parse_args(argv)
    rid = args.run_id or f"{args.mode}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{uuid.uuid4().hex[:6]}"
    if args.mode == "offline":
        return offline()
    if args.mode == "report":
        cmd = [sys.executable, str(STANDALONE / "verify_evidence.py"), "--report",
               "--bundle", args.bundle, "--base-dir", str(DEV), "--decision-json", args.decision_json]
        rc, out, err = run_sub(cmd, 300)
        print(out)
        return rc
    if args.mode == "verify":
        cmd = [sys.executable, str(STANDALONE / "verify_evidence.py"), "--bundle", args.bundle,
               "--base-dir", str(DEV), "--require-ready"]
        rc, out, err = run_sub(cmd, 600)
        print(out[-8000:])
        return rc
    if args.mode == "build":
        cmd = [sys.executable, str(HERE / "build_package.py")]
        rc, out, err = run_sub(cmd, max(600, args.timeout))
        if rc != 0:
            print(out); print(err, file=sys.stderr); return rc
        first = json.loads(out)
        result = {"mode": "build", "twice": bool(args.twice), "first": first}
        if args.twice:
            rc2, out2, err2 = run_sub(cmd, max(600, args.timeout))
            if rc2 != 0:
                print(out2); print(err2, file=sys.stderr); return rc2
            second = json.loads(out2)
            same = (first["all_tgz"]["sha256"] == second["all_tgz"]["sha256"]
                    and first["ta_tgz"]["sha256"] == second["ta_tgz"]["sha256"]
                    and first["manifest_sha256"] == second["manifest_sha256"]
                    and first["stage_sums_sha256"] == second["stage_sums_sha256"])
            result.update({"identical": same, "second": second})
            outdir = STANDALONE / "reports" / "build-reproducibility"
            outdir.mkdir(parents=True, exist_ok=True)
            builds = {"builds": [
                {k: first.get(k) for k in ("all_tgz", "ta_tgz", "manifest_sha256", "stage_sums_sha256", "files", "model_fields", "secret_scan_hits", "decision", "stage")},
                {k: second.get(k) for k in ("all_tgz", "ta_tgz", "manifest_sha256", "stage_sums_sha256", "files", "model_fields", "secret_scan_hits", "decision", "stage")},
            ], "identical": same}
            (outdir / "builds.json").write_text(json.dumps(builds, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(result, indent=2))
            return 0 if same else 1
        print(json.dumps(result, indent=2))
        return 0
    if args.mode == "restore":
        if not args.run_id:
            print("restore mode requires an explicit existing --run-id (fresh restoration IDs are not generated)", file=sys.stderr)
            return 2
        cmd = [sys.executable, str(STANDALONE / "restore_lab.py"), "--run-id", args.run_id]
        if args.lab_opt_in:
            cmd += ["--apply", "--lab-opt-in", "--verify-live"]
        rc, out, err = run_sub(cmd, args.timeout)
        print(out[-8000:]); return rc
    if args.mode == "live":
        if not args.lab_opt_in:
            print("live mode requires explicit --lab-opt-in", file=sys.stderr); return 2
        cmd = [sys.executable, str(STANDALONE / "live_capture.py"), "--run-id", rid,
               "--enable-seconds", str(args.enable_seconds), "--lab-opt-in"]
        if args.authorize_temporary_enable:
            cmd.append("--authorize-temporary-enable")
        rc, out, err = run_sub(cmd, args.timeout)
        if rc != 0:
            print(out[-4000:]); print(err[-3000:], file=sys.stderr); return rc
        cap_path = STANDALONE / "reports" / rid / "live-capture.json"
        cap = json.loads(cap_path.read_text(encoding="utf-8"))
        w = cap["window"]
        scan_path = DEV / "private" / "lab-snapshot" / f"host-scan-{rid}.json"
        so_path = STANDALONE / "reports" / rid / "summary-observation.json"
        cmd = [sys.executable, str(STANDALONE / "live_parity.py"), "--run-id", rid,
               "--start", str(w["earliest"]), "--end", str(w["latest"]),
               "--host-scan", str(scan_path), "--live-capture-file", str(cap_path),
               "--summary-observation", str(so_path),
               "--out", str(STANDALONE / "reports" / rid / "parity.json"), "--boot-id", cap.get("boot_id", "")]
        rc2, out2, err2 = run_sub(cmd, args.timeout)
        print(out2[-4000:])
        if rc2 != 0: print(err2[-2000:], file=sys.stderr)
        return rc2
    return 2


if __name__ == "__main__":
    sys.exit(main())
