#!/usr/bin/env python3
"""Controlled lab workload + FIM controls for v4 trials (no config changes).

Runs on the authorized lab host. Creates a unique-marker bounded workload
(touch/stat/mv/sha256sum/rm) and positive/negative FIM controls in the
dedicated watched directory, then writes a sanitized trial metadata JSON.
It never reads credentials, changes Auditbeat/UF/auditd configuration, or
touches production data. Auditbeat/auditd enable/disable is handled separately
and reversibly by the caller.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

FIM_DIR = Path("/usr/local/bin/ixe-fim-control")
TARGETS = ["touch", "stat", "mv", "sha256sum", "rm"]


def run_quiet(cmd: list[str]) -> int:
    p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return p.returncode


def fim_token(run_id: str) -> str:
    return "IXEV4FIM" + hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:12]


def fim_controls(token: str) -> dict:
    FIM_DIR.mkdir(parents=True, exist_ok=True)
    pos = FIM_DIR / f"ixe-fim-positive-{token}.txt"
    ren = FIM_DIR / f"ixe-fim-renamed-{token}.txt"
    neg = FIM_DIR / f"ixe-fim-negative-{token}.swp"
    for p in (pos, ren, neg):
        if p.exists():
            p.unlink()
    steps = []
    with pos.open("w", encoding="utf-8") as f:
        f.write("a\n")
    steps.append("created_positive")
    time.sleep(1.0)
    with pos.open("a", encoding="utf-8") as f:
        f.write("b\n")
    steps.append("updated_positive")
    time.sleep(1.0)
    os.rename(pos, ren)
    steps.append("renamed_positive")
    time.sleep(1.0)
    ren.unlink()
    steps.append("deleted_renamed")
    time.sleep(1.0)
    with neg.open("w", encoding="utf-8") as f:
        f.write("negative-excluded\n")
    steps.append("created_negative_excluded")
    time.sleep(1.0)
    neg.unlink()
    steps.append("deleted_negative_excluded")
    time.sleep(1.0)
    return {
        "watched_directory": str(FIM_DIR),
        "positive": str(pos), "renamed": str(ren), "negative": str(neg),
        "steps": steps,
    }


def workload(mode: str, marker: str, iterations: int, pace_s: float,
             work_root: Path) -> dict:
    base = work_root / marker
    base.mkdir(parents=True, exist_ok=True)
    commands = []
    t0 = time.time()
    for i in range(1, iterations + 1):
        tag = f"{marker}-i{i:04d}"
        src = base / f"{tag}.dat"
        dst = base / f"{tag}.moved"
        for cmd in (
            ["touch", str(src)],
            ["stat", str(src)],
            ["mv", str(src), str(dst)],
            ["sha256sum", str(dst)],
            ["rm", str(dst)],
        ):
            rc = run_quiet(cmd)
            commands.append({"iteration": i, "name": cmd[0], "rc": rc})
        if pace_s > 0:
            time.sleep(pace_s)
    t1 = time.time()
    nonzero = [c for c in commands if c["rc"] != 0]
    return {
        "mode": mode, "marker": marker, "iterations": iterations,
        "targets": TARGETS, "expected_target_commands": iterations * len(TARGETS),
        "start_epoch": t0, "end_epoch": t1, "duration_s": round(t1 - t0, 3),
        "pace_s": pace_s, "workdir": str(base),
        "nonzero_rc_count": len(nonzero),
        "nonzero_rc_sample": nonzero[:10],
        "commands_sha256": hashlib.sha256(
            json.dumps(commands, sort_keys=True).encode()).hexdigest(),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--marker", required=True)
    ap.add_argument("--mode", choices=["smoke", "paced", "burst"], required=True)
    ap.add_argument("--iterations", type=int, required=True)
    ap.add_argument("--pace-s", type=float, default=0.0)
    ap.add_argument("--work-root", default="/tmp/opencode/ixe-v4-workload")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if not args.marker.replace("-", "").isalnum():
        raise SystemExit("marker must be alphanumeric (hyphen allowed)")
    if args.iterations <= 0 or args.pace_s < 0:
        raise SystemExit("iterations must be >0 and pace >=0")
    for c in TARGETS:
        if not shutil.which(c):
            raise SystemExit(f"missing target command: {c}")
    wl = workload(args.mode, args.marker, args.iterations, args.pace_s,
                  Path(args.work_root))
    # FIM controls occur after the workload so all control events fall inside
    # the evidence window's trailing FIM acceptance interval [end, end+120s].
    fim = fim_controls(fim_token(args.run_id))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    meta = {"run_id": args.run_id, "marker": args.marker, "mode": args.mode,
            "fim_controls": fim, "workload": wl,
            "completed_at_epoch": time.time()}
    out.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"run_id": args.run_id, "marker": args.marker, "mode": args.mode,
                      "iterations": args.iterations,
                      "start_epoch": wl["start_epoch"], "end_epoch": wl["end_epoch"],
                      "duration_s": wl["duration_s"],
                      "nonzero_rc_count": wl["nonzero_rc_count"],
                      "workload_file": str(out)}))
    return 0 if wl["nonzero_rc_count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
