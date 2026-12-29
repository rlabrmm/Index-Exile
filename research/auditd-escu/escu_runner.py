#!/usr/bin/env python3
"""Standalone Linux_Auditd_Compat qualification runner (v2.0.0).

Modes:
  offline  Validate model/TA/macro sources and frozen scope/case/evidence summaries; no network.
  live     Require --lab-opt-in: run bounded fresh-capture + closed-window parity in lab.
  verify   Validate the evidence bundle and negative self-tests; require READY decision.
  build    Build deterministic release package (optionally twice and compare SHA-256).
  restore  Restore lab baseline from private pre-change snapshot and verify.
  report   Print decision.json and exit nonzero unless READY.

Secrets are only read from environment (SPLUNK_USER, SPLUNK_PASSWORD,
LAB_SSH_PASSWORD) or approved local secret handling; they are never written.
All lab operations are read-only except explicit documented temporary
auditctl -e 0/1 capture/load/restore commands in the standalone scripts.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEV = HERE.parent.parent
STANDALONE = DEV / "standalone-auditd"
MODEL = HERE / "Linux_Auditd_Compat.json"
TA = HERE / "TA_ixe_compat"
MACROS = HERE / "ESCU" / "local" / "macros.conf"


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
        macros = MACROS.read_text(encoding="utf-8")
        checks["ta"] = {"props_sha256": sha(TA / "default" / "props.conf"), "transforms_sha256": sha(TA / "default" / "transforms.conf"),
                        "app_version_2_0_0": "version = 2.0.0" in (TA / "default" / "app.conf").read_text(encoding="utf-8")}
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
        for rid in [r["id"] for r in direct + shared]:
            rc = [c for c in cases if c["rule_id"] == rid]
            if not any(c["branch_type"] == "positive" for c in rc): errors.append(f"{rid} missing positive case")
            if not any(c["branch_type"] in ("near_miss", "boundary") for c in rc): errors.append(f"{rid} missing negative/boundary case")
            if not any(c["branch_type"] == "missing_input" for c in rc): errors.append(f"{rid} missing missing_input case")
        fx = json.loads((STANDALONE / "evidence" / "fixtures-latest.json").read_text(encoding="utf-8"))
        checks["fixtures_latest"] = {"run_id": fx.get("summary", {}).get("run_id"), "failed": fx.get("summary", {}).get("failed"),
                                     "cases": fx.get("summary", {}).get("cases"), "passed": fx.get("summary", {}).get("passed")}
        if fx.get("summary", {}).get("failed") != 0 or fx.get("summary", {}).get("cases") != 240:
            errors.append("fixtures-latest not fully passed 240/240")
        # extraction fixtures present
        ext = HERE / "fixtures" / "synthetic_audit_records.json"
        if ext.exists():
            ec = json.loads(ext.read_text(encoding="utf-8"))
            checks["extraction_fixtures_present"] = len(ec.get("cases", []))
            if len(ec.get("cases", [])) < 15: errors.append("extraction fixtures < 15")
    except Exception as e:
        errors.append(f"offline validation exception: {e}")
    res = {"mode": "offline", "ok": not errors, "errors": errors, "checks": checks}
    print(json.dumps({"mode": "offline", "ok": res["ok"], "errors": errors, "checks": checks}, indent=2))
    return 0 if not errors else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", required=True, choices=["offline", "live", "verify", "build", "restore", "report"])
    ap.add_argument("--lab-opt-in", action="store_true")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--timeout", type=int, default=1200)
    ap.add_argument("--twice", action="store_true", help="build mode: build twice and compare hashes")
    ap.add_argument("--enable-seconds", type=float, default=7.0)
    ap.add_argument("--bundle", default=str(STANDALONE / "evidence-bundle.json"))
    args = ap.parse_args()
    rid = args.run_id or f"{args.mode}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{uuid.uuid4().hex[:6]}"
    if args.mode == "offline":
        return offline()
    if args.mode == "report":
        dec = json.loads((STANDALONE / "decision.json").read_text(encoding="utf-8"))
        print(json.dumps({"decision": dec.get("decision"), "status": dec.get("status"), "blockers": dec.get("blockers", [])}, indent=2))
        return 0 if dec.get("decision") == "READY" else 1
    if args.mode == "verify":
        cmd = [sys.executable, str(STANDALONE / "verify_evidence.py"), "--bundle", args.bundle, "--require-ready"]
        rc, out, err = run_sub(cmd, 600)
        print(out[-6000:])
        return rc
    if args.mode == "build":
        rc, out, err = run_sub([sys.executable, str(HERE / "build_package.py")], max(600, args.timeout))
        if rc != 0:
            print(out); print(err, file=sys.stderr); return rc
        first = json.loads(out)
        if args.twice:
            rc2, out2, err2 = run_sub([sys.executable, str(HERE / "build_package.py")], max(600, args.timeout))
            if rc2 != 0:
                return rc2
            second = json.loads(out2)
            same = (first["all_tgz"]["sha256"] == second["all_tgz"]["sha256"] and first["ta_tgz"]["sha256"] == second["ta_tgz"]["sha256"]
                    and first["manifest_sha256"] == second["manifest_sha256"])
            print(json.dumps({"mode": "build", "twice": True, "identical": same, "first": first, "second": second}, indent=2))
            return 0 if same else 1
        print(json.dumps({"mode": "build", "result": first}, indent=2))
        return 0
    if args.mode == "restore":
        rc, out, err = run_sub([sys.executable, str(STANDALONE / "restore_lab.py"), "--run-id", rid], args.timeout)
        print(out[-6000:]); return rc
    if args.mode == "live":
        if not args.lab_opt_in:
            print("live mode requires explicit --lab-opt-in", file=sys.stderr); return 2
        rc, out, err = run_sub([sys.executable, str(STANDALONE / "live_capture.py"), "--run-id", rid, "--enable-seconds", str(args.enable_seconds)], args.timeout)
        if rc != 0:
            print(out[-3000:]); print(err[-3000:], file=sys.stderr); return rc
        cap_path = STANDALONE / "reports" / rid / "live-capture.json"
        cap = json.loads(cap_path.read_text(encoding="utf-8"))
        w = cap["window"]
        scan_path = STANDALONE.parent / "private" / "baseline" / f"host-scan-{rid}.json"
        cmd = [sys.executable, str(STANDALONE / "live_parity.py"), "--run-id", rid,
               "--start", str(w["earliest"]), "--end", str(w["latest"]),
               "--host-scan", str(scan_path), "--live-capture-file", str(cap_path),
               "--out", str(STANDALONE / "reports" / rid / "parity.json"), "--boot-id", cap.get("boot_id", "")]
        rc2, out2, err2 = run_sub(cmd, args.timeout)
        print(out2[-4000:]); 
        if rc2 != 0: print(err2[-2000:], file=sys.stderr)
        return rc2
    return 2


if __name__ == "__main__":
    sys.exit(main())
