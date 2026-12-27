#!/usr/bin/env python3
"""Read-only lab host evidence freezer/extractor for v4 identity reconciliation.

Runs on the authorized lab host with sudo; contains NO credentials and makes NO
configuration changes. Private outputs (raw host/boot/serials) stay in --output-dir
outside the repository; only the salted acceptance profile is copied into Git.

Workflow:
  1. After a bounded workload completes, run --mode freeze BEFORE reading Splunk.
  2. Pass the frozen profile and private evidence bundles to live_readonly_check.py.
  3. --mode counters samples per-stage deltas for safe root-cause localization.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_readonly_check as v4

SPOOL_DIR = Path("/var/spool/ixe")
AUDIT_DIR = Path("/var/log/audit")
MSG_RE = re.compile(r"^type=([A-Z0-9_]+) msg=audit\((\d+\.\d+):(\d+)\): (.*)$")
EXE_RE = re.compile(r'\bexe="([^"]+)"')
SUCCESS_RE = re.compile(r"\bsuccess=(\w+)")
ARG_RE = re.compile(r'\ba(\d+)="([^"]*)"')
FIM_WATCHED = "/usr/local/bin/ixe-fim-control"


def fim_token(run_id: str) -> str:
    """FIM control token deliberately excludes the workload marker substring."""
    return "IXEV4FIM" + hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:12]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_lines(p: Path):
    if p.name.endswith(".gz"):
        with gzip.open(p, "rt", errors="replace") as f:
            yield from f
    else:
        with p.open("r", errors="replace") as f:
            yield from f


def shell(cmd: str) -> str:
    return subprocess.check_output(cmd, shell=True, text=True, errors="replace").strip()


def host_facts() -> dict:
    boot_id = shell("cat /proc/sys/kernel/random/boot_id")
    btime = int(shell("awk '/^btime /{print $2}' /proc/stat"))
    hostname = shell("hostname")
    return {"boot_id": boot_id, "boot_start_epoch": btime, "host_source": hostname,
            "captured_epoch": time.time()}


def resolve_expected_executables(target_commands: list[str]) -> dict[str, str]:
    """Resolve expected absolute executables from the lab host PATH (not delivery)."""
    out = {}
    for c in target_commands:
        path = shutil.which(c)
        if not path:
            raise SystemExit(f"BLOCKED: expected executable not found on host: {c}")
        out[c] = v4.normalize_executable(path)
    return out


def freeze_audit_reference(run_id: str, marker: str, iterations: int,
                           target_commands: list[str], window_start: float,
                           window_end: float, facts: dict,
                           expected_map: dict[str, str]) -> dict:
    """Freeze one execution per successful target audit event.

    An audit event is keyed by host (boot), event time and serial; SYSCALL
    exe is authoritative and EXECVE args supply the marker/iteration. Failed
    PATH-search attempts (success=no / helper executable) are excluded, never
    counted as target executions. Serial reuse is disambiguated by event time.
    """
    start_ms = int((window_start - 5) * 1000)
    end_ms = int((window_end + 120) * 1000)
    files = []
    for p in sorted(AUDIT_DIR.glob("audit.log*")):
        files.append({"name": p.name, "sha256": sha256_file(p), "size_bytes": p.stat().st_size})
    syscalls: dict[tuple[int, str], dict] = {}
    execves: dict[tuple[int, str], list[str]] = defaultdict(list)
    records_in_window = 0
    unresolved = []
    for p in sorted(AUDIT_DIR.glob("audit.log*")):
        for line in iter_lines(p):
            m = MSG_RE.match(line)
            if not m:
                continue
            typ, ts, serial, rest = m.groups()
            tms = v4.normalize_time_ms(float(ts))
            if tms < start_ms or tms > end_ms:
                continue
            records_in_window += 1
            key = (tms, v4.normalize_serial(serial))
            if typ == "SYSCALL":
                ex = EXE_RE.search(rest)
                succ = SUCCESS_RE.search(rest)
                syscalls[key] = {
                    "exe": v4.normalize_executable(ex.group(1)) if ex else "",
                    "success": succ.group(1) if succ else "",
                }
            elif typ == "EXECVE" and marker in rest:
                vals = [a.group(2) for a in ARG_RE.finditer(rest)]
                if vals:
                    execves[key].extend(vals)
    identities = []
    errors = []
    for key in sorted(execves):
        tms, serial = key
        sc = syscalls.get(key)
        if sc is None:
            unresolved.append((tms, serial))
            continue
        exe = sc["exe"]
        name = exe.rsplit("/", 1)[-1]
        if name not in target_commands:
            # Helper executable (python3) or non-target scaffolding.
            continue
        if sc["success"] != "yes":
            # Failed PATH-search execve attempts never executed a target command.
            continue
        expected_exe = expected_map[name]
        if exe != expected_exe:
            errors.append(f"unexpected executable path for {name}: {exe} != {expected_exe}")
            continue
        iters = set()
        for v in execves[key]:
            if marker in v:
                for h in re.findall(re.escape(marker) + r"-i(\d+)", v):
                    iters.add(int(h))
        if len(iters) != 1:
            errors.append(f"iteration missing/ambiguous in audit event {serial}")
            continue
        it = next(iter(iters))
        if it < 1 or it > iterations:
            errors.append(f"iteration out of range in audit event {serial}: {it}")
            continue
        identities.append({
            "host": facts["host_source"], "boot": facts["boot_id"],
            "event_time_ms": tms, "serial": serial, "executable": exe,
            "iteration": it, "marker": marker,
        })
    if unresolved:
        raise SystemExit(
            f"BLOCKED: {len(unresolved)} marker EXECVE events lack SYSCALL in audit.log")
    if errors:
        raise SystemExit("BLOCKED: independent reference validation failed: " + "; ".join(errors[:5]))
    seen_keys = set()
    got_pairs = set()
    for e in identities:
        k = (e["event_time_ms"], e["serial"])
        if k in seen_keys:
            raise SystemExit("BLOCKED: duplicate audit event identity in reference")
        seen_keys.add(k)
        got_pairs.add((e["iteration"], e["executable"].rsplit("/", 1)[-1]))
    expected_pairs = {(i, c) for i in range(1, iterations + 1) for c in target_commands}
    if len(identities) != iterations * len(target_commands) or got_pairs != expected_pairs:
        raise SystemExit(
            f"BLOCKED: incomplete independent audit.log target set: got {len(identities)} "
            f"identities / {len(got_pairs)} unique (iteration,command) pairs; "
            f"expected {iterations * len(target_commands)}")
    identities.sort(key=lambda e: (e["event_time_ms"], int(e["serial"])))
    return {
        "schema_version": 4, "frozen_at_epoch": time.time(), "run_id": run_id,
        "marker": marker, "host_source": facts["host_source"],
        "boot_id": facts["boot_id"], "boot_start_epoch": facts["boot_start_epoch"],
        "source": "independent /var/log/audit/audit.log*",
        "audit_log_files": files,
        "expected_executables": sorted(set(expected_map.values())),
        "audit_record_count": records_in_window,
        "identities": identities,
    }


def scan_spool(run_id: str, marker: str, target_commands: list[str],
               window_start: float, window_end: float, salt: str,
               expected_host_digest: str, expected_boot_digest: str,
               fim_positive_path: str, fim_renamed_path: str, fim_negative_path: str,
               line_budget_per_file: int = 400000,
               byte_budget_per_file: int = 256 * 1024 * 1024) -> dict:
    """Bounded, paginated scan of all relevant spool rotations."""
    start_ms, end_ms = int(window_start * 1000), int(window_end * 1000)
    rotations = []
    counts: Counter = Counter()
    payloads: dict[str, dict] = {}
    fim_pos, fim_neg = [], []
    endpoint_ids = []
    parse_errors = 0
    files = sorted(SPOOL_DIR.glob("endpoint-*.ndjson"))
    windows = []
    for p in files:
        size = p.stat().st_size
        mtime = p.stat().st_mtime
        if mtime < window_start - 600:
            continue
        sha = sha256_file(p)
        first_ms, last_ms = None, None
        lines = 0
        offset = 0
        completed = True
        budget_exceeded = False
        with p.open("rb") as fh:
            while True:
                raw = fh.readline()
                if not raw:
                    break
                offset += len(raw)
                if lines >= line_budget_per_file or offset > byte_budget_per_file:
                    budget_exceeded = True
                    completed = False
                    break
                lines += 1
                try:
                    d = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parse_errors += 1
                    continue
                ts = v4.normalize_time_ms(d.get("@timestamp"))
                first_ms = ts if first_ms is None else min(first_ms, ts)
                last_ms = ts if last_ms is None else max(last_ms, ts)
                if ts < start_ms - 5000 or ts > end_ms + 120000:
                    continue
                ev = d.get("event") or {}
                proc = d.get("process") or {}
                mod = ev.get("module")
                if mod == "auditd" and ev.get("action") == "executed" and marker in json.dumps(d):
                    name = str(proc.get("name") or "")
                    if name not in target_commands:
                        continue
                    h_raw = (d.get("host") or {}).get("name")
                    try:
                        h = v4.normalize_host(h_raw, salt)
                    except v4.CheckBlocked:
                        continue
                    if h != expected_host_digest:
                        continue
                    try:
                        canon = v4.canonical_identity(
                            h, expected_boot_digest, ts,
                            v4.normalize_serial((d.get("auditd") or {}).get("sequence")))
                        exe = v4.normalize_executable(proc.get("executable"))
                        blob = f"{proc.get('title') or ''} {' '.join(proc.get('args') or [])}"
                        it = v4.extract_iteration(blob, marker, 10000)
                    except (v4.CheckBlocked, ValueError, TypeError):
                        continue
                    pl = {"executable": exe, "iteration": it, "marker": marker}
                    if canon in payloads and payloads[canon] != pl:
                        continue
                    payloads[canon] = pl
                    counts[canon] += 1
                    endpoint_ids.append(canon)
                elif mod == "file_integrity":
                    fobj = d.get("file") or {}
                    path = str(fobj.get("path") or "")
                    if path not in (fim_positive_path, fim_renamed_path, fim_negative_path):
                        continue
                    act = ev.get("action") or []
                    act = act if isinstance(act, list) else [act]
                    item = {"file.path": path, "file.name": str(fobj.get("name") or ""),
                            "event.action": [str(a) for a in act], "@timestamp": ts / 1000.0}
                    if path in (fim_positive_path, fim_renamed_path):
                        fim_pos.append(item)
                    elif path == fim_negative_path:
                        fim_neg.append(item)
        # Truncation check: last byte must be newline and last line valid JSON.
        truncated = False
        if size:
            with p.open("rb") as fh:
                fh.seek(-1, 2)
                truncated = fh.read(1) != b"\n"
        rotations.append({
            "name": p.name, "sha256": sha, "size_bytes": size, "mtime_epoch": mtime,
            "first_event_time_ms": first_ms, "last_event_time_ms": last_ms,
            "lines_scanned": lines, "lines_complete": not budget_exceeded and parse_errors == 0,
            "budget_exceeded": budget_exceeded, "completed": completed and not truncated,
            "truncated": truncated, "parse_errors": parse_errors,
        })
        if first_ms is not None and last_ms is not None:
            windows.append((first_ms, last_ms))
    windows.sort()
    all_gaps = [(a[1], b[0]) for a, b in zip(windows, windows[1:]) if b[0] > a[1] + 10000]
    # Only gaps overlapping the trial window matter for target coverage; a
    # restart gap in an older rotation entirely before window_start is out of scope.
    relevant_gaps = [g for g in all_gaps if g[0] < end_ms and g[1] > start_ms]
    covered_start = min((w[0] for w in windows), default=None)
    covered_end = max((w[1] for w in windows), default=None)
    coverage = {
        "window_start_ms": start_ms, "window_end_ms": end_ms,
        "covered_start_ms": covered_start, "covered_end_ms": covered_end,
        "gap_count": len(all_gaps), "relevant_gap_count": len(relevant_gaps),
        "irrelevant_gaps_outside_window": len(all_gaps) - len(relevant_gaps),
        "completed": bool(rotations) and all(r["completed"] for r in rotations)
                     and len(relevant_gaps) == 0,
        "truncation": any(r["truncated"] for r in rotations),
    }
    spool = {"schema_version": 4, "run_id": run_id, "marker": marker,
             "rotations": rotations, "coverage": coverage,
             "identities": [{"identity_canonical": c, "count": n, **payloads.get(c, {})}
                            for c, n in sorted(counts.items())]}
    return {"spool": spool, "fim": {"positive_events": fim_pos, "negative_events": fim_neg},
            "endpoint": {"verified_join_key_coverage": 0, "identity_canonicals": endpoint_ids},
            "parse_errors": parse_errors}


def counter_snapshot() -> dict:
    def try_cmd(cmd):
        try:
            return shell(cmd)
        except Exception as exc:
            return f"ERROR: {exc}"
    return {
        "epoch": time.time(),
        "auditctl_status": try_cmd("auditctl -s"),
        "audit_log_bytes": sum(p.stat().st_size for p in AUDIT_DIR.glob("audit.log*")),
        "spool_bytes": sum(p.stat().st_size for p in SPOOL_DIR.glob("endpoint-*.ndjson")),
        "spool_files": len(list(SPOOL_DIR.glob("endpoint-*.ndjson"))),
        "filesystem_avail_bytes": int(shell("df -B1 --output=avail / | tail -1")),
        "auditbeat_active": try_cmd("systemctl is-active auditbeat"),
        "uf_active": try_cmd("systemctl is-active splunkforwarder"),
        "uf_throttle_lines": try_cmd("grep 'ThruputProcessor' /opt/splunkforwarder/var/log/splunk/splunkd.log | tail -3 | cut -c1-220"),
        "auditbeat_monitoring": try_cmd("curl -s http://127.0.0.1:5066/state | head -c 2000"),
    }


def make_profile(run_id: str, marker: str, iterations: int, target_commands: list[str],
                 salt: str, facts: dict, ref: dict, window_start: float, window_end: float,
                 execution_count: int, group_count: int, fim_control: dict) -> dict:
    hk = v4.normalize_host(facts["host_source"], salt)
    bk = v4.normalize_boot(facts["boot_id"], salt)
    canonicals = [v4.canonical_identity(hk, bk, e["event_time_ms"], e["serial"])
                  for e in ref["identities"]]
    return {
        "mode": "acceptance", "reproduces_defect": False, "run_id": run_id,
        "description": "v4 bounded workload with frozen independent audit.log identity multiset, spool/index boundary checks, FIM positive/negative controls and verified join-key reconciliation.",
        "window": {"start": int(math.floor(window_start)) - 2,
                   "end": int(math.ceil(window_end)) + 2},
        "host_scope": "lab-host", "index": "linux", "sourcetype": "ixe:auditbeat",
        "expectations": {"main_index_leakage": {"count": "0"}},
        "endpoint_join_key": {"key": "auditd.sequence+host+boot+event_time",
                              "verified_coverage_required": True},
        "fim_controls": fim_control,
        "ground_truth": {
            "run_id": run_id, "marker": marker, "target_commands": target_commands,
            "expected_ids_sha256": [v4.per_id_digest(c, salt) for c in canonicals],
            "expected_ids_digest_sha256": v4.canonical_list_digest(canonicals),
            "expected_process_events": execution_count,
            "expected_filesystem_events": 0,
            "expected_reduced_by_groups": group_count,
            "expected_full_by_fillnull_groups": execution_count,
            "exclusions": ["python3 PATH-search failed execve scaffolding",
                           "background target-name commands outside marker scope"],
            "identity_salt": salt,
            "expected_host_digest": hk, "expected_boot_digest": bk,
            "expected_executables": list(ref["expected_executables"]),
            "iterations": iterations, "iteration_pattern": f"{marker}-i<iteration>",
            "workload_start_epoch": window_start, "workload_end_epoch": window_end,
            "source": "independent /var/log/audit/audit.log*",
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["freeze", "counters"], required=True)
    ap.add_argument("--run-id")
    ap.add_argument("--marker")
    ap.add_argument("--iterations", type=int, default=500)
    ap.add_argument("--target-commands", default="touch,stat,mv,sha256sum,rm")
    ap.add_argument("--window-start", type=float)
    ap.add_argument("--window-end", type=float)
    ap.add_argument("--output-dir", required=True)
    ap.add_argument("--profile-out")
    ap.add_argument("--fim-positive", help="Positive FIM control path (default uses run marker)")
    ap.add_argument("--fim-renamed", help="Renamed FIM control path (default uses run marker)")
    ap.add_argument("--fim-negative", help="Negative excluded FIM control path (default uses run marker)")
    ap.add_argument("--reduced-groups", type=int)
    args = ap.parse_args()
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    if args.mode == "counters":
        snap = counter_snapshot()
        p = out / f"counters-{int(snap['epoch'])}.json"
        p.write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"file": str(p), "epoch": snap["epoch"],
                          "audit_enabled": "enabled 1" in snap["auditctl_status"]}))
        return 0
    if not (args.run_id and args.marker and args.window_start and args.window_end):
        ap.error("freeze requires --run-id --marker --window-start --window-end")
    targets = [x.strip() for x in args.target_commands.split(",") if x.strip()]
    salt = args.run_id
    marker = args.marker
    ftoken = fim_token(args.run_id)
    fim_positive = args.fim_positive or f"{FIM_WATCHED}/ixe-fim-positive-{ftoken}.txt"
    fim_renamed = args.fim_renamed or f"{FIM_WATCHED}/ixe-fim-renamed-{ftoken}.txt"
    fim_negative = args.fim_negative or f"{FIM_WATCHED}/ixe-fim-negative-{ftoken}.swp"
    facts = host_facts()
    expected_map = resolve_expected_executables(targets)
    ref = freeze_audit_reference(args.run_id, marker, args.iterations, targets,
                                 args.window_start, args.window_end, facts, expected_map)
    # Fail closed: freeze must be complete before any Splunk read.
    if not ref["identities"]:
        raise SystemExit("BLOCKED: zero independent audit.log executions; auditing may be disabled or rotation expired")
    (out / "ground-truth.json").write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
    hk = v4.normalize_host(facts["host_source"], salt)
    bk = v4.normalize_boot(facts["boot_id"], salt)
    scan = scan_spool(args.run_id, marker, targets, args.window_start,
                      args.window_end, salt, hk, bk,
                      fim_positive, fim_renamed, fim_negative)
    for name, key in (("spool-evidence.json", "spool"), ("fim-evidence.json", "fim"),
                      ("endpoint-evidence.json", "endpoint")):
        (out / name).write_text(json.dumps(scan[key], indent=2) + "\n", encoding="utf-8")
    fim_control = {
        "watched_directory": FIM_WATCHED,
        "positive_control": {
            "file": fim_positive.rsplit("/", 1)[-1],
            "renamed_to": fim_renamed.rsplit("/", 1)[-1],
            "required_actions": ["created", "updated", "moved", "deleted"],
        },
        "negative_control": {"file": fim_negative.rsplit("/", 1)[-1]},
        "expected_positive_events": 5, "expected_negative_events": 0,
    }
    groups = args.reduced_groups if args.reduced_groups is not None else len(ref["identities"])
    profile = make_profile(args.run_id, args.marker, args.iterations, targets, salt,
                           facts, ref, args.window_start, args.window_end,
                           len(ref["identities"]), groups, fim_control)
    errs = v4.validate_profile(profile, "acceptance")
    if errs:
        raise SystemExit("BLOCKED: generated profile invalid: " + "; ".join(errs))
    if args.profile_out:
        Path(args.profile_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.profile_out).write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "run_id": args.run_id, "frozen_at_epoch": ref["frozen_at_epoch"],
        "execution_count": len(ref["identities"]),
        "canonical_list_digest_sha256": profile["ground_truth"]["expected_ids_digest_sha256"],
        "spool_identities": len(scan["spool"]["identities"]),
        "spool_coverage": scan["spool"]["coverage"],
        "fim_positive": len(scan["fim"]["positive_events"]),
        "fim_negative": len(scan["fim"]["negative_events"]),
        "spool_parse_errors": scan["parse_errors"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
