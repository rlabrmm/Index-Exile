#!/usr/bin/env python3
"""Bounded, read-only Splunk REST verification — Gate 3 (baseline vs acceptance).

Verified TLS only: OpenSSL validates the certificate chain against an explicit CA
file with -verify_return_error -verify_hostname; no insecure fallback and no
CERT_NONE. Legacy Splunk CAs without X.509v3 basicConstraints use -partial_chain,
which still performs full signature, validity and hostname verification.

Mandatory --mode baseline|acceptance with exactly one --expect profile. Prompt for
the password interactively (session-only; never written to disk, logs or Git).
Persists a sanitized structured result on every exit:
  0 = all requested checks passed in the requested mode
  1 = assertion/check failure
  2 = blocked/incomplete execution
Mock self-test results are marked mock_only and never count as live evidence.
"""
from __future__ import annotations
import argparse
import base64
import getpass
import json
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

IDX = "index=linux sourcetype=ixe:auditbeat"
PROC_ZERO = [
    "parent_process_exec", "parent_process_guid", "parent_process_path",
    "process_guid", "process_hash", "process_integrity_level",
]
FS_ZERO = [
    "file_access_time", "file_create_time", "image",
    "process_guid", "process_id", "tag",
]
PROC_BY_MIN = ("Processes.action Processes.dest Processes.process Processes.process_exec "
               "Processes.process_id Processes.process_name Processes.process_path Processes.user")
PROC_BY_FULL = PROC_BY_MIN + (
    " Processes.original_file_name Processes.parent_process Processes.parent_process_exec"
    " Processes.parent_process_guid Processes.parent_process_id Processes.parent_process_name"
    " Processes.parent_process_path Processes.process_guid Processes.process_hash"
    " Processes.process_integrity_level Processes.user_id Processes.vendor_product"
)
PROC_PRED = 'Processes.process_name IN ("touch","stat","mv","sha256sum","rm","curl","wget")'
FS_BY_MIN = "Filesystem.action Filesystem.dest Filesystem.file_path"


class CheckBlocked(Exception):
    pass


class VerifiedSplunkClient:
    """HTTPS transport using OpenSSL verified TLS with hostname and CA checks."""

    def __init__(self, base: str, user: str, password: str, ca_pem: str,
                 tls_cn: str, timeout: int = 60, pinned_sha256: str | None = None):
        if not base.lower().startswith("https://"):
            raise ValueError("HTTPS is required; verified TLS only")
        parsed = urllib.parse.urlparse(base)
        if not parsed.hostname or not parsed.port:
            raise ValueError("--base must include host and port, e.g. https://host:8089")
        ca = Path(ca_pem)
        if not ca.is_file():
            raise ValueError(f"CA file not found: {ca_pem}")
        if not tls_cn:
            raise ValueError("--tls-cn is required for hostname verification")
        self.host = parsed.hostname
        self.port = parsed.port
        self.base = base.rstrip("/")
        self.cn = tls_cn
        self.timeout = timeout
        self.pinned_sha256 = pinned_sha256.lower() if pinned_sha256 else None
        self.cred = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.tls_cmd = [
            "openssl", "s_client", "-quiet",
            "-connect", f"{self.host}:{self.port}",
            "-CAfile", str(ca.resolve()),
            "-partial_chain", "-verify_return_error",
            "-verify_hostname", self.cn, "-servername", self.cn,
        ]

    def _http(self, path: str, params: dict | None = None) -> list[dict]:
        body = urllib.parse.urlencode(params or {}).encode()
        host_header = self.cn
        head = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Authorization: Basic {self.cred}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        try:
            proc = subprocess.run(self.tls_cmd, input=head + body,
                                  capture_output=True, timeout=self.timeout)
        except subprocess.TimeoutExpired as exc:
            raise CheckBlocked(f"TLS/HTTP timeout after {self.timeout}s") from exc
        if proc.returncode != 0:
            tail = proc.stderr.decode(errors="replace").strip().splitlines()[-1:]
            raise CheckBlocked("verified TLS failed: " + (tail[0] if tail else f"rc={proc.returncode}"))
        raw = proc.stdout.decode(errors="replace")
        status_line, sep, payload = raw.partition("\r\n\r\n")
        if not sep:
            raise CheckBlocked("incomplete HTTP response (no header/body separator)")
        if "HTTP/1.1 200" not in status_line:
            raise CheckBlocked("HTTP " + status_line.splitlines()[0])
        if self.pinned_sha256:
            # verify peer certificate fingerprint using a separate verified handshake
            p = subprocess.run(self.tls_cmd[:-2] + ["-showcerts"], input=b"",
                               capture_output=True, timeout=self.timeout)
            import hashlib
            m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                          p.stdout.decode(errors="replace"), re.S)
            if not m or hashlib.sha256(m.group(0).encode()).hexdigest() != self.pinned_sha256:
                raise CheckBlocked("pinned certificate fingerprint mismatch")
        rows = []
        lines = [ln for ln in payload.splitlines() if ln.strip()]
        if not lines:
            raise CheckBlocked("empty response body (incomplete)")
        for line in lines:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CheckBlocked("non-JSON response payload (incomplete/truncated)") from exc
            for msg in obj.get("messages", []):
                if msg.get("type") in ("FATAL", "ERROR"):
                    raise CheckBlocked("Splunk API error inside HTTP 200: " + json.dumps(msg)[:250])
            if "result" in obj:
                rows.append(obj["result"])
            elif "results" in obj:
                rows.extend(obj["results"])
        if not rows:
            raise CheckBlocked("no result rows (incomplete response)")
        return rows

    def export(self, spl: str, start: int, end: int) -> list[dict]:
        return self._http("/services/search/jobs/export", {
            "search": spl, "earliest_time": str(start), "latest_time": str(end),
            "output_mode": "json", "preview": "false",
        })


def one(rows: list[dict], name: str) -> dict:
    if not rows:
        raise CheckBlocked(f"missing result row for {name} (incomplete response)")
    return rows[0]


def num(row: dict, *keys: str, probe: str = "") -> int:
    for k in keys:
        if k in row:
            try:
                return int(row[k])
            except (TypeError, ValueError) as exc:
                raise CheckBlocked(f"non-numeric {k} in {probe}") from exc
    raise CheckBlocked(f"missing numeric field {keys} in {probe}: {sorted(row)}")


def validate_profile(profile: dict, mode: str) -> list[str]:
    errs = []
    if not isinstance(profile, dict):
        return ["profile must be a JSON object"]
    if profile.get("mode") != mode:
        errs.append(f"profile mode {profile.get('mode')} conflicts with --mode {mode}")
    if any(k in profile for k in ("baseline_expect", "acceptance_expect", "expectations_baseline", "expectations_acceptance")):
        errs.append("conflicting mixed-mode expectation keys in profile")
    if "window" not in profile or not {"start", "end"}.issubset(profile.get("window", {})):
        errs.append("profile.window.start/end required")
    if profile.get("index") != "linux" or profile.get("sourcetype") != "ixe:auditbeat":
        errs.append("primary scope must be index=linux sourcetype=ixe:auditbeat")
    if mode == "baseline":
        if profile.get("reproduces_defect") is not True:
            errs.append("baseline profile must declare reproduces_defect=true")
    elif mode == "acceptance":
        if profile.get("reproduces_defect") is True:
            errs.append("acceptance profile cannot declare reproduces_defect=true")
        gt = profile.get("ground_truth") or {}
        if not isinstance(gt, dict) or not gt:
            errs.append("acceptance profile requires independent ground_truth")
        else:
            for key in ("run_id", "marker", "target_commands", "expected_process_events", "expected_filesystem_events", "expected_reduced_by_groups", "expected_full_by_fillnull_groups", "exclusions"):
                if key not in gt:
                    errs.append(f"acceptance ground_truth.{key} required")
            if "expected_ids" not in gt and "expected_ids_sha256" not in gt:
                errs.append("acceptance ground_truth.expected_ids or expected_ids_sha256 required")
        # never inherit zero-group defect assertions as positive expectations
        pos = profile.get("expectations", {})
        for k, v in pos.items():
            if isinstance(v, dict) and "groups" in v and int(v["groups"]) == 0:
                errs.append(f"acceptance positive expectation {k} cannot assert groups=0 (baseline defect assertion)")
    else:
        errs.append("mode must be baseline or acceptance")
    return errs


def build_probes(mode: str, profile: dict) -> list[dict]:
    """Return ordered probe specs: {name, spl, kind, group}."""
    start, end = profile["window"]["start"], profile["window"]["end"]
    marker = (profile.get("ground_truth") or {}).get("marker")
    scope = f" {IDX}"
    mfilter = f' "{marker}"' if marker else ""
    if mode == "baseline":
        return [
            {"name": "preflight_raw", "spl": f"search{scope} earliest={start} latest={end} | stats count as raw", "kind": "positive", "group": "preflight"},
            {"name": "main_index_leakage", "spl": f"search index=main sourcetype=ixe:auditbeat earliest={start} latest={end} | stats count as count", "kind": "zero", "group": "negative_control"},
            {"name": "processes_false", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat | stats sum(count) as events", "kind": "positive", "group": "baseline"},
            {"name": "processes_true", "spl": f"| tstats summariesonly=true count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat | stats sum(count) as events", "kind": "positive", "group": "baseline"},
            {"name": "filesystem_false", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat | stats sum(count) as events", "kind": "positive", "group": "baseline"},
            {"name": "filesystem_true", "spl": f"| tstats summariesonly=true count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat | stats sum(count) as events", "kind": "positive", "group": "baseline"},
            {"name": "minimal_by_control", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {PROC_PRED} by {PROC_BY_MIN} | stats count as groups sum(count) as events", "kind": "positive", "group": "baseline"},
            {"name": "full_by_no_fillnull", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {PROC_PRED} by {PROC_BY_FULL} | stats count as groups", "kind": "zero", "group": "defect_reproduction"},
            {"name": "full_by_fillnull_null", "spl": f'| tstats summariesonly=false count fillnull_value="null" from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {PROC_PRED} by {PROC_BY_FULL} | stats count as groups', "kind": "positive", "group": "defect_reproduction"},
        ] + [
            {"name": f"isolated_proc_zero_by.{f}", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {PROC_PRED} by {PROC_BY_MIN} Processes.{f} | stats count as groups", "kind": "zero", "group": "defect_reproduction"}
            for f in PROC_ZERO
        ] + [
            {"name": f"isolated_fs_zero_by.{f}", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat Filesystem.file_path=* by {FS_BY_MIN} Filesystem.{f} | stats count as groups", "kind": "zero", "group": "defect_reproduction"}
            for f in FS_ZERO
        ] + [
            {"name": "non_unknown.Processes.parent_process_name", "spl": '| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat Processes.parent_process_name=* AND Processes.parent_process_name!="unknown" | stats sum(count) as count', "kind": "zero", "group": "negative_control"},
            {"name": "non_unknown.Processes.original_file_name", "spl": '| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat Processes.original_file_name=* AND Processes.original_file_name!="unknown" | stats sum(count) as count', "kind": "zero", "group": "negative_control"},
            {"name": "non_unknown.Filesystem.user", "spl": '| tstats summariesonly=false count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat Filesystem.user=* AND Filesystem.user!="unknown" | stats sum(count) as count', "kind": "zero", "group": "negative_control"},
            {"name": "other_source_control.auditd", "spl": f"search index=main sourcetype=linux:audit earliest={start} latest={end} | stats count as count", "kind": "report_only", "group": "control"},
        ]
    # acceptance: marker-scoped CIM cohort. Marker appears in CIM Processes.process
    # (computed search-time from process.title / process.args{}). Target command
    # predicate selects successful target execve events and excludes python3
    # PATH-search scaffolding events logged by auditd for failed execve attempts.
    gt = profile["ground_truth"]
    targets = gt.get("target_commands") or ["touch", "stat", "mv", "sha256sum", "rm"]
    tin = "(" + ",".join('"' + t + '"' for t in targets) + ")"
    proc_scope = f'Processes.process_name IN {tin} Processes.process="*{marker}*"'
    fs_scope = f'Filesystem.file_path="*{marker}*"'
    return [
        {"name": "preflight_raw", "spl": f"search{scope} \"{marker}\" earliest={start} latest={end} | stats count as raw", "kind": "positive", "group": "preflight"},
        {"name": "main_index_leakage", "spl": f"search index=main sourcetype=ixe:auditbeat earliest={start} latest={end} | stats count as count", "kind": "zero", "group": "negative_control"},
        {"name": "processes_false", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} | stats sum(count) as events", "kind": "positive", "group": "acceptance"},
        {"name": "processes_true", "spl": f"| tstats summariesonly=true count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} | stats sum(count) as events", "kind": "positive", "group": "acceptance"},
        {"name": "filesystem_false", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat {fs_scope} | stats sum(count) as events", "kind": "filesystem", "group": "acceptance"},
        {"name": "filesystem_true", "spl": f"| tstats summariesonly=true count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat {fs_scope} | stats sum(count) as events", "kind": "filesystem", "group": "acceptance"},
        {"name": "reduced_by_groups", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} by {PROC_BY_MIN} | stats count as groups sum(count) as events", "kind": "positive", "group": "acceptance"},
        {"name": "full_by_fillnull_null", "spl": f'| tstats summariesonly=false count fillnull_value="null" from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} by {PROC_BY_FULL} | stats count as groups sum(count) as events', "kind": "positive", "group": "acceptance"},
        {"name": "workload_ids", "spl": f"search{scope} \"{marker}\" earliest={start} latest={end} event.module=auditd event.action=executed process.name IN {tin} | stats count as events dc(auditd.sequence) as serials values(process.name) as names", "kind": "positive", "group": "acceptance"},
        {"name": "failed_execve_scaffolding_events", "spl": f'| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat Processes.process="*{marker}*" Processes.process_name="python3" | stats sum(count) as events', "kind": "report_only", "group": "control"},
        {"name": "other_source_control.auditd", "spl": f"search index=main sourcetype=linux:audit earliest={start} latest={end} | stats count as count", "kind": "report_only", "group": "control"},
    ]


def check_value(row: dict, kind: str, probe: str) -> tuple[bool, str]:
    try:
        if kind == "zero":
            v = num(row, "count", "events", "groups", probe=probe)
            return v == 0, f"{probe} expected 0 got {v}"
        if kind == "positive":
            key = next((k for k in ("raw", "events", "groups", "count") if k in row), None)
            if key is None:
                return False, f"{probe} missing positive count"
            v = num(row, key, probe=probe)
            return v > 0, f"{probe} expected >0 got {v}"
        if kind == "filesystem":
            v = num(row, "events", probe=probe)
            return v >= 0, f"{probe} measured events={v}"
        if kind == "report_only":
            return True, f"{probe} recorded"
    except CheckBlocked as exc:
        return False, str(exc)
    return False, f"unknown kind {kind}"


def run_checks(client, mode: str, profile: dict, max_events: int) -> dict:
    probes = build_probes(mode, profile)
    start, end = profile["window"]["start"], profile["window"]["end"]
    result = {
        "mode": mode, "mock_only": getattr(client, "mock_only", False),
        "status": "blocked", "window": {"start": start, "end": end},
        "scope": {"index": "linux", "sourcetype": "ixe:auditbeat"},
        "probes": {}, "assertions": [],
    }
    try:
        pre = one(client.export(probes[0]["spl"], start, end), "preflight_raw")
        result["probes"]["preflight_raw"] = pre
        raw = num(pre, "raw", probe="preflight_raw")
        result["assertions"].append({"name": "preflight_positive", "ok": raw > 0, "detail": f"raw={raw}"})
        if raw <= 0 or raw > max_events:
            result["assertions"].append({"name": "capacity_check", "ok": False,
                                         "detail": f"raw={raw} outside (0, {max_events}]"})
            result["status"] = "blocked"
            return result
    except (CheckBlocked, RuntimeError, TimeoutError) as exc:
        result["assertions"].append({"name": "preflight_blocked", "ok": False, "detail": str(exc)})
        result["status"] = "blocked"
        return result

    for spec in probes[1:]:
        try:
            rows = client.export(spec["spl"], start, end)
            row = one(rows, spec["name"])
            result["probes"][spec["name"]] = row
            ok, detail = check_value(row, spec["kind"], spec["name"])
            result["assertions"].append({"name": spec["name"], "ok": ok, "detail": detail})
        except (CheckBlocked, RuntimeError, TimeoutError) as exc:
            result["assertions"].append({"name": spec["name"], "ok": False, "detail": str(exc)})
            result["status"] = "blocked"
            return result

    # summary-mode agreement
    pf = num(result["probes"]["processes_false"], "events", probe="processes_false")
    pt = num(result["probes"]["processes_true"], "events", probe="processes_true")
    ff = num(result["probes"]["filesystem_false"], "events", probe="filesystem_false")
    ft = num(result["probes"]["filesystem_true"], "events", probe="filesystem_true")
    result["assertions"].append({"name": "summary_modes_agree", "ok": pf == pt and ff == ft,
                                 "detail": f"Processes {pf}/{pt}; Filesystem {ff}/{ft}"})

    # profile expectations
    for name, cond in (profile.get("expectations") or {}).items():
        row = result["probes"].get(name)
        if row is None:
            result["assertions"].append({"name": f"expect.{name}", "ok": False, "detail": "missing probe"})
            continue
        bad = [f"{k} expected {v} got {row.get(k)}" for k, v in cond.items() if str(row.get(k)) != str(v)]
        result["assertions"].append({"name": f"expect.{name}", "ok": not bad, "detail": "; ".join(bad) or "matched"})

    # acceptance-specific independent ground truth validation
    if mode == "acceptance":
        gt = profile["ground_truth"]
        expected = (set(str(x) for x in gt["expected_ids"]) if "expected_ids" in gt
                    else set(str(x) for x in gt.get("expected_ids_sha256", [])))
        raw_ids = result["probes"].get("workload_ids", {})
        count = num(raw_ids, "events", probe="workload_ids") if "events" in raw_ids else 0
        serials = num(raw_ids, "serials", probe="workload_ids") if "serials" in raw_ids else 0
        result["assertions"].append({
            "name": "independent_ground_truth_process_count",
            "ok": count == gt["expected_process_events"] and serials == gt["expected_process_events"],
            "detail": f"indexed={count} serials={serials} ground_truth={gt['expected_process_events']}",
        })
        result["assertions"].append({
            "name": "independent_ground_truth_id_set_size",
            "ok": len(expected) == gt["expected_process_events"],
            "detail": f"expected_ids={len(expected)}",
        })
        result["assertions"].append({
            "name": "independent_ground_truth_processes_dataset_count",
            "ok": pf == pt == gt["expected_process_events"],
            "detail": f"tstats_processes={pf}/{pt} ground_truth={gt['expected_process_events']}",
        })
        if gt.get("expected_filesystem_events") is not None:
            result["assertions"].append({
                "name": "independent_ground_truth_filesystem_count",
                "ok": ff == gt["expected_filesystem_events"],
                "detail": f"indexed_filesystem={ff} ground_truth={gt['expected_filesystem_events']}",
            })
        red = result["probes"].get("reduced_by_groups", {})
        fill = result["probes"].get("full_by_fillnull_null", {})
        result["assertions"].append({
            "name": "independent_ground_truth_reduced_by_groups",
            "ok": num(red, "groups", probe="reduced_by_groups") == gt.get("expected_reduced_by_groups"),
            "detail": f"groups={red.get('groups')} ground_truth={gt.get('expected_reduced_by_groups')}",
        })
        result["assertions"].append({
            "name": "reviewed_target_fidelity_full_by_fillnull",
            "ok": num(fill, "groups", probe="full_by_fillnull_null") == gt.get("expected_full_by_fillnull_groups")
                 and num(fill, "events", probe="full_by_fillnull_null") == gt["expected_process_events"],
            "detail": f"groups={fill.get('groups')} events={fill.get('events')} "
                      f"ground_truth_groups={gt.get('expected_full_by_fillnull_groups')}",
        })

    failures = [a for a in result["assertions"] if not a["ok"]]
    if not failures:
        result["status"] = "passed" if mode == "acceptance" else "baseline_defect_reproduced"
    else:
        result["status"] = "failed"
    return result


def exit_code_for(status: str) -> int:
    if status in ("passed", "baseline_defect_reproduced"):
        return 0
    if status == "blocked":
        return 2
    return 1


def self_test() -> dict:
    """Offline mocked coverage. Never counted as live evidence."""
    import copy, tempfile

    baseline_profile = {
        "mode": "baseline", "reproduces_defect": True,
        "window": {"start": 1, "end": 2}, "index": "linux", "sourcetype": "ixe:auditbeat",
        "expectations": {"full_by_no_fillnull": {"groups": "0"},
                         "minimal_by_control": {"groups": "10", "events": "60"}},
    }
    acceptance_profile = {
        "mode": "acceptance", "reproduces_defect": False,
        "window": {"start": 10, "end": 20}, "index": "linux", "sourcetype": "ixe:auditbeat",
        "ground_truth": {"run_id": "MOCK-RUN", "marker": "MOCKMARKER",
                         "target_commands": ["touch", "stat", "mv", "sha256sum", "rm"],
                         "expected_ids": [f"id-{i}" for i in range(60)],
                         "expected_process_events": 60, "expected_filesystem_events": 30,
                         "expected_reduced_by_groups": 10, "expected_full_by_fillnull_groups": 10,
                         "exclusions": ["python3 PATH-search scaffolding"]},
    }
    probe_spl = {}
    for mode, prof in (("baseline", baseline_profile), ("acceptance", acceptance_profile)):
        for spec in build_probes(mode, prof):
            probe_spl[spec["spl"]] = spec["name"]

    class MockClient:
        mock_only = True
        def __init__(self, by_name):
            self.by_name = by_name
        def export(self, spl, start, end):
            name = probe_spl.get(spl)
            if name is None:
                raise CheckBlocked("unmocked probe")
            val = self.by_name.get(name)
            if val is None:
                raise CheckBlocked(f"missing mock response for {name}")
            if isinstance(val, Exception):
                raise val
            return copy.deepcopy(val)

    base = {
        "preflight_raw": [{"raw": "120"}],
        "main_index_leakage": [{"count": "0"}],
        "processes_false": [{"events": "60"}],
        "processes_true": [{"events": "60"}],
        "filesystem_false": [{"events": "30"}],
        "filesystem_true": [{"events": "30"}],
        "minimal_by_control": [{"groups": "10", "events": "60"}],
        "full_by_no_fillnull": [{"groups": "0"}],
        "full_by_fillnull_null": [{"groups": "60", "events": "60"}],
        "reduced_by_groups": [{"groups": "10", "events": "60"}],
        "workload_ids": [{"events": "60", "serials": "60", "names": "touch"}],
        "failed_execve_scaffolding_events": [{"events": "12"}],
        "other_source_control.auditd": [{"count": "5"}],
        "non_unknown.Processes.parent_process_name": [{"count": "0"}],
        "non_unknown.Processes.original_file_name": [{"count": "0"}],
        "non_unknown.Filesystem.user": [{"count": "0"}],
    }
    for f in PROC_ZERO:
        base[f"isolated_proc_zero_by.{f}"] = [{"groups": "0"}]
    for f in FS_ZERO:
        base[f"isolated_fs_zero_by.{f}"] = [{"groups": "0"}]

    checks = []
    details = {}
    r = run_checks(MockClient(base), "baseline", baseline_profile, 1000)
    c = exit_code_for(r["status"])
    checks.append(("defect_passes_baseline", c == 0 and r["status"] == "baseline_defect_reproduced"))
    details["defect_passes_baseline"] = [a for a in r["assertions"] if not a["ok"]]
    r = run_checks(MockClient(base), "acceptance", acceptance_profile, 1000)
    c = exit_code_for(r["status"])
    checks.append(("defect_fails_acceptance", c == 1 and r["status"] == "failed"))
    details["defect_fails_acceptance"] = [a for a in r["assertions"] if not a["ok"]] or [{"status": r["status"], "exit": c}]

    repaired = dict(base)
    repaired["full_by_no_fillnull"] = [{"groups": "60"}]
    repaired["full_by_fillnull_null"] = [{"groups": "10", "events": "60"}]
    r = run_checks(MockClient(repaired), "acceptance", acceptance_profile, 1000)
    c = exit_code_for(r["status"])
    checks.append(("repaired_passes_acceptance", c == 0 and r["status"] == "passed"))
    details["repaired_passes_acceptance"] = [a for a in r["assertions"] if not a["ok"]]

    for label, patch, want in [
        ("empty_positive", {"preflight_raw": [{"raw": "0"}]}, 2),
        ("volume_limit", {"preflight_raw": [{"raw": "5000"}]}, 2),
        ("contamination", {"main_index_leakage": [{"count": "9"}]}, 1),
        ("api_error_in_200", {"main_index_leakage": CheckBlocked("Splunk API error inside HTTP 200")}, 2),
        ("partial_response", {"reduced_by_groups": CheckBlocked("no result rows")}, 2),
        ("timeout", {"workload_ids": TimeoutError("timeout")}, 2),
    ]:
        b = dict(repaired); b.update(patch)
        r = run_checks(MockClient(b), "acceptance", acceptance_profile, 1000)
        c = exit_code_for(r["status"])
        checks.append((label, c == want))
        if c != want:
            details[label] = [a for a in r["assertions"] if not a["ok"]]

    p = dict(baseline_profile); p["mode"] = "acceptance"
    checks.append(("conflicting_profile_rejected", bool(validate_profile(p, "acceptance"))))
    p2 = dict(acceptance_profile); p2["baseline_expect"] = {}
    checks.append(("mixed_profile_rejected", bool(validate_profile(p2, "acceptance"))))

    with tempfile.TemporaryDirectory() as td:
        for i, (label, patch) in enumerate([
            ("persist_pass", {}),
            ("persist_fail", {"main_index_leakage": [{"count": "7"}]}),
            ("persist_block", {"preflight_raw": [{"raw": "0"}]}),
        ]):
            b = dict(repaired); b.update(patch)
            rep = run_checks(MockClient(b), "acceptance", acceptance_profile, 1000)
            out = Path(td) / f"r{i}.json"
            out.write_text(json.dumps(rep) + "\n", encoding="utf-8")
            checks.append((label, json.loads(out.read_text())["mock_only"] is True))

    failed = [n for n, ok in checks if not ok]
    return {"self_test": "PASS" if not failed else "FAIL", "mock_only": True,
            "checks": [{"name": n, "ok": ok} for n, ok in checks], "failed": failed,
            "failure_details": {k: v for k, v in details.items() if v}}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["baseline", "acceptance"], required=True)
    ap.add_argument("--expect", required=True, help="Single JSON assertion profile matching --mode")
    ap.add_argument("--base", required=True, help="https://host:8089 (verified TLS)")
    ap.add_argument("--ca-pem", required=True, help="Trusted CA PEM file")
    ap.add_argument("--tls-cn", required=True, help="Certificate CN/SAN to verify")
    ap.add_argument("--pinned-cert-sha256", help="Optional expected leaf certificate SHA-256")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--start", type=int)
    ap.add_argument("--end", type=int)
    ap.add_argument("--max-events", type=int, default=20000)
    ap.add_argument("--timeout", type=int, default=90)
    ap.add_argument("--out", required=True, help="Persist sanitized structured result on every exit")
    ap.add_argument("--self-test", action="store_true", help="Offline mocked coverage (never live evidence)")
    args = ap.parse_args(argv)

    out_path = Path(args.out)

    def persist(rep: dict):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.self_test:
        rep = self_test()
        persist(rep)
        print(json.dumps({"self_test": rep["self_test"], "mock_only": True, "failed": rep["failed"]}))
        return 0 if rep["self_test"] == "PASS" else 1

    try:
        profile = json.loads(Path(args.expect).read_text(encoding="utf-8"))
    except Exception as exc:
        rep = {"mode": args.mode, "status": "blocked", "error": f"cannot read profile: {exc}", "mock_only": False}
        persist(rep)
        print("BLOCKED: cannot read profile", file=sys.stderr)
        return 2
    errs = validate_profile(profile, args.mode)
    if errs:
        rep = {"mode": args.mode, "status": "blocked", "error": "invalid/conflicting profile", "details": errs, "mock_only": False}
        persist(rep)
        for e in errs:
            print("BLOCKED:", e, file=sys.stderr)
        return 2
    # CLI time bounds must not conflict with profile
    if args.start is not None and args.start != profile["window"]["start"]:
        rep = {"mode": args.mode, "status": "blocked", "error": "--start conflicts with profile", "mock_only": False}
        persist(rep); return 2
    if args.end is not None and args.end != profile["window"]["end"]:
        rep = {"mode": args.mode, "status": "blocked", "error": "--end conflicts with profile", "mock_only": False}
        persist(rep); return 2
    if args.max_events <= 0 or args.timeout <= 0:
        rep = {"mode": args.mode, "status": "blocked", "error": "limits must be positive", "mock_only": False}
        persist(rep); return 2
    try:
        password = getpass.getpass(f"Splunk password for {args.user}@{args.base}: ")
    except Exception:
        # no tty: session-provided stdin password (never persisted)
        password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        rep = {"mode": args.mode, "status": "blocked", "error": "empty credentials", "mock_only": False}
        persist(rep); return 2
    try:
        client = VerifiedSplunkClient(args.base, args.user, password, args.ca_pem,
                                      args.tls_cn, args.timeout, args.pinned_cert_sha256)
    except Exception as exc:
        rep = {"mode": args.mode, "status": "blocked", "error": str(exc), "mock_only": False}
        persist(rep); print(f"BLOCKED: {exc}", file=sys.stderr); return 2
    finally:
        password = ""
    try:
        rep = run_checks(client, args.mode, profile, args.max_events)
    except Exception as exc:
        rep = {"mode": args.mode, "status": "blocked", "error": str(exc), "mock_only": False}
    rep["mock_only"] = False
    persist(rep)
    print(f"STATUS={rep['status']} MODE={args.mode} EXIT={exit_code_for(rep['status'])}", file=sys.stderr)
    return exit_code_for(rep["status"])


if __name__ == "__main__":
    sys.exit(main())
