#!/usr/bin/env python3
"""Bounded, read-only Splunk REST verification — Gate 3 (v4 identity multiset).

Verified TLS only: OpenSSL validates the certificate chain against an explicit CA
file with -verify_return_error -verify_hostname; no insecure fallback and no
CERT_NONE. Legacy Splunk CAs without X.509v3 basicConstraints use -partial_chain,
which still performs full signature, validity and hostname verification.

v4 replaces count-only workload checks with a bounded per-identity multiset
comparison across a frozen private audit.log reference, all relevant spool
rotations and the scoped raw index. One execution = one audit event
(host, boot, event_time_ms, serial), normalized identically at every boundary.
Only counts and sanitized evidence references are persisted.

Mandatory --mode baseline|acceptance with exactly one --expect profile. Prompt
for the password interactively (session-only; never written to disk, logs or
Git). Persists a sanitized structured result on every exit:
  0 = all requested checks passed in the requested mode
  1 = confirmed assertion/multiset mismatch
  2 = blocked/incomplete execution
Mock self-test results are marked mock_only and never count as live evidence.
"""
from __future__ import annotations
import argparse
import base64
import copy
import datetime as dt
import getpass
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import Counter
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
HEX24 = re.compile(r"^[0-9a-f]{24}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX_BOOT = re.compile(r"^[0-9a-f]{32}$")
ITER_RE = re.compile(r"-i(\d+)(?:\b|\.)")


class CheckBlocked(Exception):
    """Missing, incomplete or unverifiable evidence — never a confirmed mismatch."""


# ---------------------------------------------------------------------------
# Common identity normalization (one execution per audit event, not per record)
# ---------------------------------------------------------------------------

def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_time_ms(value) -> int:
    """Normalize epoch seconds, epoch milliseconds or ISO-8601 UTC to epoch ms."""
    if value is None:
        raise CheckBlocked("missing event time")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        v = float(value)
        # audit epoch seconds are ~1.79e9; ms are ~1.79e12
        ms = int(round(v * 1000)) if v < 1e11 else int(round(v))
        if ms <= 0:
            raise CheckBlocked("invalid event time")
        return ms
    if isinstance(value, str):
        s = value.strip()
        if re.fullmatch(r"\d+(\.\d+)?", s):
            return normalize_time_ms(float(s))
        iso = s.replace("Z", "+00:00")
        # Splunk table rows may serialize ISO timestamps with a space and
        # compact numeric offset (e.g. "2026-12-27 13:46:47.781 +0330").
        m = re.match(r"^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d(?:\.\d+)?)\s*([+-])(\d\d):?(\d\d)$", iso)
        if m:
            iso = f"{m.group(1)}T{m.group(2)}{m.group(3)}{m.group(4)}:{m.group(5)}"
        try:
            d = dt.datetime.fromisoformat(iso)
            if d.tzinfo is None:
                d = d.replace(tzinfo=dt.timezone.utc)
            return int(round(d.timestamp() * 1000))
        except ValueError as exc:
            raise CheckBlocked(f"unparseable event time {s[:40]}") from exc
    raise CheckBlocked("unsupported event time type")


def normalize_host(value: str, salt: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CheckBlocked("missing host")
    return sha256_text(f"{salt}:host:{value.strip().lower()}")[:16]


def normalize_boot(value, salt: str) -> str:
    if value is None or str(value).strip().lower() in ("", "none", "null"):
        raise CheckBlocked("missing boot id")
    raw = re.sub(r"[^0-9a-f]", "", str(value).strip().lower())
    if not HEX_BOOT.fullmatch(raw):
        raise CheckBlocked("malformed boot id")
    return sha256_text(f"{salt}:boot:{raw}")[:16]


def normalize_serial(value) -> str:
    if value is None or isinstance(value, bool):
        raise CheckBlocked("missing audit serial")
    s = str(value).strip()
    if not re.fullmatch(r"\d{1,20}", s):
        raise CheckBlocked("malformed audit serial")
    return str(int(s))


def canonical_identity(host_key: str, boot_key: str, event_time_ms: int, serial: str) -> str:
    return f"{host_key}|{boot_key}|{event_time_ms}|{serial}"


def identity_parts(canonical: str) -> dict:
    parts = canonical.split("|")
    if len(parts) != 4:
        raise CheckBlocked("malformed canonical identity")
    return {"host": parts[0], "boot": parts[1], "event_time_ms": int(parts[2]), "serial": parts[3]}


def per_id_digest(canonical: str, salt: str) -> str:
    """Salted per-identity digest (24 hex chars); never a canonical-list digest."""
    return sha256_text(f"{salt}:id:{canonical}")[:24]


def canonical_list_digest(identities) -> str:
    """Digest of the sorted canonical identity list — distinct from per-ID digests."""
    return sha256_text(",".join(sorted(str(x) for x in identities)))


def normalize_executable(value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CheckBlocked("missing executable")
    return value.strip().split()[0].lower()


def extract_iteration(text, marker: str, iterations: int | None):
    if not isinstance(text, str) or marker not in text:
        raise CheckBlocked("run marker and iteration path required")
    # Prefer the exact <marker>-iNNNN pattern.
    hits = re.findall(re.escape(marker) + r"-i(\d+)", text)
    if not hits:
        raise CheckBlocked("iteration token not found beside run marker")
    vals = sorted({int(h) for h in hits})
    if len(vals) != 1:
        raise CheckBlocked("ambiguous iteration token in one execution")
    iteration = vals[0]
    if iteration < 1 or (iterations is not None and iteration > iterations):
        raise CheckBlocked(f"iteration out of range: {iteration}")
    return iteration


def parse_iso_or_epoch(value) -> float:
    return normalize_time_ms(value) / 1000.0


# ---------------------------------------------------------------------------
# Verified TLS transport (OpenSSL s_client; no CERT_NONE / insecure fallback)
# ---------------------------------------------------------------------------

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
        self.first_read_epoch = None

    def _http(self, path: str, params: dict | None = None, method: str = "POST") -> tuple[str, list[dict]]:
        if method == "GET" and params:
            query = urllib.parse.urlencode(params)
            path = path + ("&" if "?" in path else "?") + query
            body = b""
        else:
            body = urllib.parse.urlencode(params or {}).encode()
        if self.first_read_epoch is None:
            self.first_read_epoch = time.time()
        head = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {self.cn}\r\n"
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
        m_status = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", status_line)
        if not m_status or m_status.group(1) not in ("200", "201"):
            raise CheckBlocked("HTTP " + status_line.splitlines()[0])
        if self.pinned_sha256:
            p = subprocess.run(self.tls_cmd[:-2] + ["-showcerts"], input=b"",
                               capture_output=True, timeout=self.timeout)
            m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                          p.stdout.decode(errors="replace"), re.S)
            if not m or sha256_text(m.group(0)) != self.pinned_sha256:
                raise CheckBlocked("pinned certificate fingerprint mismatch")
        objs = []
        lines = [ln for ln in payload.splitlines() if ln.strip()]
        if not lines:
            raise CheckBlocked("empty response body (incomplete)")
        for line in lines:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CheckBlocked("non-JSON response payload (incomplete/truncated)") from exc
            if not isinstance(obj, dict):
                raise CheckBlocked("unexpected JSON response type")
            for msg in obj.get("messages", []):
                if msg.get("type") in ("FATAL", "ERROR"):
                    raise CheckBlocked("Splunk API error inside HTTP 2xx: " + json.dumps(msg)[:250])
            objs.append(obj)
        return status_line, objs

    def _json_payload(self, path: str, params: dict | None = None, method: str = "POST") -> dict:
        _, objs = self._http(path, params, method)
        if not objs:
            raise CheckBlocked("empty JSON response (incomplete)")
        return objs[0]

    @staticmethod
    def _rest_content(obj: dict) -> dict:
        """Unwrap standard Splunk REST entry/content envelope when present."""
        cur = obj
        if isinstance(cur.get("entry"), list) and cur["entry"]:
            cur = cur["entry"][0]
        if isinstance(cur, dict) and isinstance(cur.get("content"), dict):
            cur = cur["content"]
        return cur if isinstance(cur, dict) else {}

    def export(self, spl: str, start: int, end: int) -> list[dict]:
        _, objs = self._http("/services/search/jobs/export", {
            "search": spl, "earliest_time": str(start), "latest_time": str(end),
            "output_mode": "json", "preview": "false",
        })
        rows = []
        for obj in objs:
            if "result" in obj and isinstance(obj["result"], dict):
                rows.append(obj["result"])
            elif "results" in obj and isinstance(obj["results"], list):
                rows.extend(obj["results"])
            elif "entry" in obj and isinstance(obj["entry"], list):
                rows.extend(obj["entry"])
            else:
                rows.append(obj)
        return rows

    def paginated_export(self, spl: str, start: int, end: int,
                         page_size: int = 500, max_pages: int = 40) -> dict:
        """Bounded, paginated, completion-checked raw index extraction."""
        if page_size <= 0 or max_pages <= 0:
            raise CheckBlocked("invalid pagination bounds")
        job_raw = self._json_payload("/services/search/jobs", {
            "search": spl, "earliest_time": str(start), "latest_time": str(end),
            "exec_mode": "normal", "output_mode": "json",
        })
        job = self._rest_content(job_raw)
        sid = job.get("sid") or job_raw.get("sid")
        if isinstance(job_raw.get("entry"), list) and job_raw["entry"]:
            ent = job_raw["entry"][0]
            sid = sid or ent.get("name") or ent.get("id")
        if not sid or not isinstance(sid, str):
            raise CheckBlocked("search job did not return sid")
        deadline = time.time() + self.timeout
        state = {}
        while time.time() < deadline:
            raw_state = self._json_payload(f"/services/search/jobs/{urllib.parse.quote(sid)}",
                                           {"output_mode": "json"}, "GET")
            state = self._rest_content(raw_state)
            if state.get("isDone") is True:
                break
            if state.get("dispatchState") in ("FAILED", "ABORTED"):
                raise CheckBlocked(f"search job {state.get('dispatchState')}")
            time.sleep(0.2)
        if state.get("isDone") is not True:
            raise CheckBlocked("search job did not complete within timeout")
        reported = int(state.get("eventCount", 0))
        if reported < 0:
            raise CheckBlocked("negative eventCount")
        rows: list[dict] = []
        pages = 0
        offset = 0
        offset_missing = 0
        page_reference = "job:" + sha256_text(sid)[:16]
        try:
            while True:
                if pages >= max_pages:
                    return {"rows": rows, "pages": pages, "completed": False,
                            "truncated": True, "reported_total": reported,
                            "fetched": len(rows), "evidence_ref": page_reference}
                raw_page = self._json_payload(f"/services/search/jobs/{urllib.parse.quote(sid)}/results",
                                              {"output_mode": "json", "offset": str(offset),
                                               "count": str(page_size)}, "GET")
                page_content = self._rest_content(raw_page)
                page_rows = page_content.get("results")
                if page_rows is None:
                    page_rows = raw_page.get("results")
                if page_rows is None:
                    page_rows = page_content.get("result")
                if not isinstance(page_rows, list):
                    raise CheckBlocked("invalid page results type")
                for msg in raw_page.get("messages", []) + page_content.get("messages", []):
                    if msg.get("type") in ("FATAL", "ERROR"):
                        raise CheckBlocked("Splunk pagination error: " + json.dumps(msg)[:200])
                rows.extend(page_rows)
                pages += 1
                offset += len(page_rows)
                if len(page_rows) < page_size:
                    break
            if offset != reported or len(rows) != reported:
                return {"rows": rows, "pages": pages, "completed": False,
                        "truncated": True, "reported_total": reported,
                        "fetched": len(rows), "evidence_ref": page_reference}
            return {"rows": rows, "pages": pages, "completed": True,
                    "truncated": False, "reported_total": reported,
                    "fetched": len(rows), "evidence_ref": page_reference}
        finally:
            try:
                self._http(f"/services/search/jobs/{urllib.parse.quote(sid)}",
                           {"output_mode": "json"}, "DELETE")
            except Exception:
                pass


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


# ---------------------------------------------------------------------------
# Profile validation (baseline and acceptance expectations stay independent)
# ---------------------------------------------------------------------------

def validate_profile(profile: dict, mode: str) -> list[str]:
    errs = []
    if not isinstance(profile, dict):
        return ["profile must be a JSON object"]
    if profile.get("mode") != mode:
        errs.append(f"profile mode {profile.get('mode')} conflicts with --mode {mode}")
    if any(k in profile for k in ("baseline_expect", "acceptance_expect",
                                  "expectations_baseline", "expectations_acceptance")):
        errs.append("conflicting mixed-mode expectation keys in profile")
    if "window" not in profile or not {"start", "end"}.issubset(profile.get("window", {})):
        errs.append("profile.window.start/end required")
    if profile.get("index") != "linux" or profile.get("sourcetype") != "ixe:auditbeat":
        errs.append("primary scope must be index=linux sourcetype=ixe:auditbeat")
    if mode == "baseline":
        if profile.get("reproduces_defect") is not True:
            errs.append("baseline profile must declare reproduces_defect=true")
        if "ground_truth" in profile or "fim_controls" in profile:
            errs.append("baseline profile must not contain acceptance ground truth or FIM controls")
    elif mode == "acceptance":
        if profile.get("reproduces_defect") is True:
            errs.append("acceptance profile cannot declare reproduces_defect=true")
        gt = profile.get("ground_truth") or {}
        if not isinstance(gt, dict) or not gt:
            errs.append("acceptance profile requires independent ground_truth")
        else:
            for key in ("run_id", "marker", "target_commands", "expected_process_events",
                        "expected_filesystem_events", "expected_reduced_by_groups",
                        "expected_full_by_fillnull_groups", "exclusions", "identity_salt",
                        "expected_host_digest", "expected_boot_digest",
                        "expected_ids_digest_sha256", "expected_ids_sha256",
                        "expected_executables", "iterations", "iteration_pattern"):
                if key not in gt:
                    errs.append(f"acceptance ground_truth.{key} required")
            if not HEX64.fullmatch(str(gt.get("expected_ids_digest_sha256", ""))):
                errs.append("ground_truth.expected_ids_digest_sha256 must be a 64-hex canonical-list digest")
            ids = gt.get("expected_ids_sha256")
            if isinstance(ids, str):
                errs.append("expected_ids_sha256 must be a list of per-ID digests, not a single digest string")
            elif not isinstance(ids, list) or not ids:
                errs.append("acceptance ground_truth.expected_ids_sha256 list required")
            elif any(not isinstance(x, str) or not HEX24.fullmatch(x) for x in ids):
                errs.append("each expected_ids_sha256 element must be a 24-hex per-ID digest")
            elif len(ids) != gt.get("expected_process_events"):
                errs.append("expected_ids_sha256 length differs from expected_process_events")
            if len(set(ids if isinstance(ids, list) else [])) != len(ids if isinstance(ids, list) else []):
                errs.append("duplicate entries in expected_ids_sha256")
            if not isinstance(gt.get("expected_executables"), list) or not gt["expected_executables"]:
                errs.append("ground_truth.expected_executables must be a non-empty list")
            if not isinstance(gt.get("iterations"), int) or gt["iterations"] <= 0:
                errs.append("ground_truth.iterations must be positive")
        fim = profile.get("fim_controls") or {}
        for key in ("watched_directory", "positive_control", "negative_control",
                    "expected_positive_events", "expected_negative_events"):
            if key not in fim:
                errs.append(f"acceptance fim_controls.{key} required")
        if fim.get("expected_positive_events", 0) <= 0:
            errs.append("fim_controls.expected_positive_events must be >0 (zero-event run cannot establish FIM mapping)")
        if fim.get("expected_negative_events") != 0:
            errs.append("fim_controls.expected_negative_events must be 0 for a negative control")
        watched = str(fim.get("watched_directory") or "").rstrip("/")
        pos_ctrl = fim.get("positive_control") or {}
        neg_ctrl = fim.get("negative_control") or {}
        if not isinstance(pos_ctrl, dict) or not isinstance(neg_ctrl, dict):
            errs.append("fim_controls positive_control/negative_control must be objects")
        else:
            for key in ("file", "renamed_to", "required_actions"):
                if not pos_ctrl.get(key):
                    errs.append(f"fim_controls.positive_control.{key} required")
            req = {str(a).lower() for a in (pos_ctrl.get("required_actions") or [])}
            if not {"created", "moved", "deleted"}.issubset(req):
                errs.append("fim positive control must require created, moved and deleted semantics")
            if not neg_ctrl.get("file"):
                errs.append("fim_controls.negative_control.file required")
            paths = [_control_path(watched, pos_ctrl.get("file")),
                     _control_path(watched, pos_ctrl.get("renamed_to")),
                     _control_path(watched, neg_ctrl.get("file"))]
            if watched and any(not p.startswith(watched + "/") for p in paths if p):
                errs.append("FIM positive/renamed/negative controls must be inside dedicated watched directory")
            if len(set(paths)) != len(paths):
                errs.append("FIM control paths must be distinct")
        if "endpoint_join_key" not in profile:
            errs.append("acceptance profile requires endpoint_join_key declaration")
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
    gt = profile["ground_truth"]
    targets = gt.get("target_commands") or ["touch", "stat", "mv", "sha256sum", "rm"]
    tin = "(" + ",".join('"' + t + '"' for t in targets) + ")"
    proc_scope = f'Processes.process_name IN {tin} Processes.process="*{marker}*"'
    fs_scope = f'Filesystem.file_path="*{marker}*"'
    return [
        {"name": "preflight_raw", "spl": f"search{scope}{mfilter} earliest={start} latest={end} | stats count as raw", "kind": "positive", "group": "preflight"},
        {"name": "main_index_leakage", "spl": f"search index=main sourcetype=ixe:auditbeat earliest={start} latest={end} | stats count as count", "kind": "zero", "group": "negative_control"},
        {"name": "processes_false", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} | stats sum(count) as events", "kind": "positive", "group": "acceptance"},
        {"name": "processes_true", "spl": f"| tstats summariesonly=true count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} | stats sum(count) as events", "kind": "report_only", "group": "acceptance"},
        {"name": "filesystem_false", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat {fs_scope} | stats sum(count) as events", "kind": "filesystem", "group": "acceptance"},
        {"name": "filesystem_true", "spl": f"| tstats summariesonly=true count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat {fs_scope} | stats sum(count) as events", "kind": "filesystem", "group": "acceptance"},
        {"name": "reduced_by_groups", "spl": f"| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} by {PROC_BY_MIN} | stats count as groups sum(count) as events", "kind": "positive", "group": "acceptance"},
        {"name": "full_by_fillnull_null", "spl": f'| tstats summariesonly=false count fillnull_value="null" from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat {proc_scope} by {PROC_BY_FULL} | stats count as groups sum(count) as events', "kind": "positive", "group": "acceptance"},
        {"name": "failed_execve_scaffolding_events", "spl": f'| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat Processes.process="*{marker}*" Processes.process_name="python3" | stats sum(count) as events', "kind": "report_only", "group": "control"},
        {"name": "other_source_control.auditd", "spl": f"search index=main sourcetype=linux:audit earliest={start} latest={end} | stats count as count", "kind": "report_only", "group": "control"},
    ]


def raw_index_spl(profile: dict) -> str:
    gt = profile["ground_truth"]
    targets = gt["target_commands"]
    tin = "(" + ",".join('"' + t + '"' for t in targets) + ")"
    marker = gt["marker"]
    return (f'search {IDX} "{marker}" event.module=auditd event.action=executed '
            f'process.name IN {tin} '
            f'| table _time host.name host.hostname auditd.sequence auditd.message_type '
            f'process.name process.executable process.args{{}} process.title')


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


# ---------------------------------------------------------------------------
# Frozen independent audit.log reference + per-boundary extraction
# ---------------------------------------------------------------------------

def load_frozen_json(path: Path) -> tuple[dict, str, float]:
    if not path or not Path(path).is_file():
        raise CheckBlocked(f"missing evidence file: {path}")
    raw = Path(path).read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest(), time.time()


def validate_frozen_reference(ref: dict, ref_hash: str, profile: dict,
                              first_splunk_read_epoch: float | None) -> tuple[Counter, dict, dict]:
    """Freeze independent audit.log ground truth before reading Splunk results."""
    gt = profile["ground_truth"]
    salt = gt["identity_salt"]
    frozen = float(ref.get("frozen_at_epoch") or 0)
    if frozen <= 0 or frozen > time.time() + 5:
        raise CheckBlocked("invalid ground-truth freeze timestamp")
    if first_splunk_read_epoch is not None and frozen > first_splunk_read_epoch:
        raise CheckBlocked("audit.log reference was frozen after Splunk reads")
    if ref.get("run_id") != gt["run_id"] or ref.get("marker") != gt["marker"]:
        raise CheckBlocked("frozen reference run_id/marker conflicts with profile")
    if ref.get("schema_version") != 4:
        raise CheckBlocked("frozen reference must use v4 schema")
    expected_host = normalize_host(ref.get("host_source"), salt)
    if expected_host != gt["expected_host_digest"]:
        raise CheckBlocked("frozen reference host conflicts with profile digest")
    boot_key = normalize_boot(ref.get("boot_id"), salt)
    if boot_key != gt["expected_boot_digest"]:
        raise CheckBlocked("frozen reference boot conflicts with profile digest")
    window = profile["window"]
    start_ms, end_ms = normalize_time_ms(window["start"]), normalize_time_ms(window["end"])
    expected_exec = {normalize_executable(x) for x in gt["expected_executables"]}
    iterations = gt["iterations"]
    marker = gt["marker"]
    entries = ref.get("identities")
    if not isinstance(entries, list) or not entries:
        raise CheckBlocked("frozen reference has no expected identities")
    expected: Counter = Counter()
    payloads: dict[str, dict] = {}
    for e in entries:
        try:
            h = normalize_host(e.get("host", ref.get("host_source")), salt)
            b = normalize_boot(e.get("boot", ref.get("boot_id")), salt)
            tms = normalize_time_ms(e.get("event_time_ms", e.get("event_time")))
            ser = normalize_serial(e.get("serial"))
            exe = normalize_executable(e.get("executable"))
            it = int(e["iteration"])
            mk = str(e.get("marker"))
            if h != expected_host or b != boot_key:
                raise CheckBlocked("identity outside frozen host/boot")
            if tms < start_ms - 5000 or tms > end_ms + 120000:
                raise CheckBlocked("identity outside frozen time boundary")
            if exe not in expected_exec or it < 1 or it > iterations or mk != marker:
                raise CheckBlocked("expected executable/iteration/marker validation failed")
            canon = canonical_identity(h, b, tms, ser)
        except (KeyError, ValueError, TypeError, CheckBlocked) as exc:
            raise CheckBlocked(f"malformed frozen identity: {exc}") from exc
        payload = {"executable": exe, "iteration": it, "marker": mk}
        if canon in payloads and payloads[canon] != payload:
            raise CheckBlocked("serial reuse with conflicting payload inside one execution")
        payloads[canon] = payload
        expected[canon] += 1
    if len(expected) != gt["expected_process_events"]:
        raise CheckBlocked("frozen identity count differs from expected_process_events")
    if any(c != 1 for c in expected.values()):
        raise CheckBlocked("ambiguous ground-truth multiplicity (one execution per audit event required)")
    # canonical-list digest vs list of individual digests — never conflate them
    clist = canonical_list_digest(expected.keys())
    if clist != gt["expected_ids_digest_sha256"]:
        raise CheckBlocked("canonical-list digest mismatch (frozen reference / normalization mismatch)")
    per_id = sorted(per_id_digest(k, salt) for k in expected)
    if per_id != sorted(gt["expected_ids_sha256"]):
        raise CheckBlocked("per-ID digest list mismatch (frozen reference / normalization mismatch)")
    meta = {
        "frozen_at_epoch": frozen,
        "reference_sha256": ref_hash,
        "canonical_list_digest_sha256": clist,
        "per_id_digest_count": len(per_id),
        "per_id_digest_algorithm": "sha256(salt:id:canonical_identity)[:24]",
        "audit_log_files": ref.get("audit_log_files", []),
        "source": ref.get("source", "independent /var/log/audit/audit.log*"),
    }
    return expected, payloads, meta


def validate_spool_evidence(bundle: dict, profile: dict) -> tuple[Counter, dict, dict]:
    if bundle.get("schema_version") != 4:
        raise CheckBlocked("spool evidence must use v4 schema")
    if bundle.get("run_id") != profile["ground_truth"]["run_id"]:
        raise CheckBlocked("spool evidence run_id mismatch")
    coverage = bundle.get("coverage") or {}
    rotations = bundle.get("rotations") or []
    if not rotations or not coverage:
        raise CheckBlocked("spool rotations/coverage evidence missing")
    if coverage.get("completed") is not True or coverage.get("truncation") is True:
        raise CheckBlocked("spool rotation truncation or incomplete scan")
    relevant_gaps = coverage.get("relevant_gap_count", coverage.get("gap_count", -1))
    if int(relevant_gaps) != 0:
        raise CheckBlocked("spool rotation time coverage gap within trial window")
    for r in rotations:
        if r.get("lines_complete") is not True or r.get("completed") is not True or r.get("budget_exceeded") is True:
            raise CheckBlocked("spool rotation incomplete or budget exceeded")
    start_ms = normalize_time_ms(profile["window"]["start"])
    end_ms = normalize_time_ms(profile["window"]["end"])
    if int(coverage.get("covered_start_ms", 2**62)) > start_ms + 5000:
        raise CheckBlocked("spool coverage does not reach window start")
    if int(coverage.get("covered_end_ms", 0)) < end_ms - 5000:
        raise CheckBlocked("spool coverage does not reach window end")
    counts: Counter = Counter()
    payloads: dict[str, dict] = {}
    for e in bundle.get("identities", []):
        canon = str(e.get("identity_canonical", ""))
        identity_parts(canon)
        counts[canon] += int(e.get("count", 1))
        pl = {"executable": normalize_executable(e.get("executable")),
              "iteration": int(e["iteration"]), "marker": str(e.get("marker"))}
        if canon in payloads and payloads[canon] != pl:
            raise CheckBlocked("conflicting execution payloads in spool for one identity")
        payloads[canon] = pl
    refs = {
        "rotation_count": len(rotations),
        "rotation_digests": [{"name": r["name"], "sha256": r["sha256"]} for r in rotations],
        "coverage": coverage,
    }
    return counts, payloads, refs


def index_rows_to_identities(rows: list[dict], profile: dict, start_ms: int, end_ms: int) -> tuple[Counter, Counter, dict, dict]:
    """Normalize raw index rows to canonical identities; separate ambiguous rows."""
    gt = profile["ground_truth"]
    salt = gt["identity_salt"]
    host_key = gt["expected_host_digest"]
    boot_key = gt["expected_boot_digest"]
    expected_exec = {normalize_executable(x) for x in gt["expected_executables"]}
    marker = gt["marker"]
    iterations = gt["iterations"]
    counts: Counter = Counter()
    payloads: dict[str, dict] = {}
    ambiguous: Counter = Counter()
    out_of_boundary = 0
    excluded_unrelated_host = 0
    for row in rows:
        try:
            h_raw = row.get("host.name") or row.get("host.hostname")
            h = normalize_host(h_raw, salt)
            if h != host_key:
                # Verified host scope: unrelated-host events are excluded from this cohort.
                excluded_unrelated_host += 1
                continue
            tms = normalize_time_ms(row.get("_time"))
            ser = normalize_serial(row.get("auditd.sequence"))
            exe = normalize_executable(row.get("process.executable"))
            args = row.get("process.args{}")
            if args is None:
                args = row.get("process.args") or []
            if isinstance(args, str) and args.lstrip().startswith("["):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    pass
            title = row.get("process.title") or ""
            blob = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
            it = extract_iteration(f"{title} {blob}", marker, iterations)
            if marker not in f"{title} {blob}":
                raise CheckBlocked("marker missing in execution arguments")
            if tms < start_ms - 5000 or tms > end_ms + 120000:
                out_of_boundary += 1
                continue
            if exe not in expected_exec:
                raise CheckBlocked("unexpected executable")
            canon = canonical_identity(h, boot_key, tms, ser)
            payload = {"executable": exe, "iteration": it, "marker": marker}
            if canon in payloads and payloads[canon] != payload:
                ambiguous[canon] += 1
                continue
            payloads[canon] = payload
            counts[canon] += 1
        except (CheckBlocked, ValueError, TypeError, KeyError):
            # Unparseable/foreign rows are ambiguous evidence, not confirmed loss.
            key = "unparseable:" + sha256_text(json.dumps(row, sort_keys=True, default=str))[:16]
            ambiguous[key] += 1
    return counts, payloads, ambiguous, {"out_of_boundary": out_of_boundary,
                                          "excluded_unrelated_host": excluded_unrelated_host}


def compare_multiset(expected: Counter, observed: Counter,
                     observed_payloads: dict | None = None,
                     expected_payloads: dict | None = None,
                     ambiguous: Counter | None = None) -> dict:
    """Compare expected vs observed multiset (identities and execution payloads)."""
    exp_keys = set(expected)
    obs_keys = set(observed)
    missing = sorted(k for k in exp_keys if observed[k] < expected[k])
    under = sorted(k for k in missing if observed[k] > 0)
    unexpected = sorted(k for k in obs_keys - exp_keys)
    duplicate = sorted(k for k in obs_keys if observed[k] > expected.get(k, 0))
    payload_mismatch = []
    if observed_payloads and expected_payloads:
        for k in sorted(obs_keys & exp_keys):
            if observed_payloads.get(k) != expected_payloads.get(k):
                payload_mismatch.append(k)
    return {
        "expected_total": sum(expected.values()),
        "observed_total": sum(observed.values()),
        "expected_distinct": len(exp_keys),
        "observed_distinct": len(obs_keys),
        "missing_count": len(missing),
        "under_count": len(under),
        "unexpected_count": len(unexpected),
        "duplicate_count": len(duplicate),
        "ambiguous_count": sum((ambiguous or {}).values()),
        "payload_mismatch_count": len(payload_mismatch),
        "exact_match": not (missing or unexpected or duplicate or ambiguous or payload_mismatch),
        "canonical_list_digest_sha256": canonical_list_digest(expected.keys()),
    }


# ---------------------------------------------------------------------------
# Endpoint reconciliation, FIM controls
# ---------------------------------------------------------------------------

def reconcile_endpoint(profile: dict, endpoint_evidence: dict | None, expected: Counter) -> dict:
    declared = profile.get("endpoint_join_key") or {}
    key_name = declared.get("key") if isinstance(declared, dict) else str(declared)
    if not endpoint_evidence:
        return {"status": "BLOCKED", "aggregate_only": True, "join_key": key_name,
                "reason": "endpoint join-key evidence missing; summary checks are aggregate-only"}
    verified_coverage = endpoint_evidence.get("verified_join_key_coverage")
    if verified_coverage is None or int(verified_coverage) <= 0:
        return {"status": "NOT_JOINED", "aggregate_only": True, "join_key": key_name,
                "reason": "no verified join-key population; summary checks are aggregate-only"}
    observed = Counter(str(x) for x in endpoint_evidence.get("identity_canonicals", []))
    cmp = compare_multiset(expected, observed)
    return {"status": "PASS" if cmp["exact_match"] else "FAIL",
            "aggregate_only": False, "join_key": key_name,
            "verified_join_key_coverage": int(verified_coverage), "multiset": cmp}


def _control_path(watched: str, value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    if value.startswith("/"):
        return value.rstrip("/")
    return watched.rstrip("/") + "/" + value.lstrip("/")


def _genuine_basename(path: str) -> str:
    return path.rstrip("/").split("/")[-1] if path else ""


def _is_genuine_name(name: str) -> bool:
    return bool(name) and name.strip().lower() not in ("unknown", "null", "(null)", "none", "-", "n/a")


def check_fim_controls(profile: dict, fim_evidence: dict | None) -> dict:
    """Validate known positive/negative FIM controls in the dedicated watched directory.

    Auditbeat file_integrity emits: created (with file.name), updated (with
    file.name), moved (old path, no file.name) and deleted (path only, no
    file.name); rename also emits created for the new path. Genuine basenames
    must survive through path/name and the negative excluded control must stay
    silent.
    """
    fim = profile["fim_controls"]
    want_pos = int(fim["expected_positive_events"])
    want_neg = int(fim["expected_negative_events"])
    if not fim_evidence:
        return {"status": "BLOCKED", "reason": "FIM control evidence missing",
                "aggregate_only": False}
    positives = fim_evidence.get("positive_events", [])
    negatives = fim_evidence.get("negative_events", [])
    if not isinstance(positives, list) or not isinstance(negatives, list):
        return {"status": "BLOCKED", "reason": "malformed FIM control evidence"}
    pos_ctrl = fim["positive_control"]
    neg_ctrl = fim["negative_control"]
    watched = fim["watched_directory"].rstrip("/")
    pos_path = _control_path(watched, pos_ctrl.get("file"))
    ren_path = _control_path(watched, pos_ctrl.get("renamed_to") or pos_ctrl.get("file"))
    neg_path = _control_path(watched, neg_ctrl.get("file"))
    pos_name, ren_name = _genuine_basename(pos_path), _genuine_basename(ren_path)
    neg_name = _genuine_basename(neg_path)
    if not pos_path or not ren_path or not neg_path:
        return {"status": "FAIL", "reason": "FIM control paths incomplete", "aggregate_only": False}
    required_actions = {str(a).lower() for a in (pos_ctrl.get("required_actions") or [])}
    seen = {
        "created_pos": False, "updated_pos": False, "moved_pos": False,
        "created_ren": False, "deleted_ren": False, "deleted_pos": False,
    }
    genuine_ok = True
    path_ok = True
    actions = set()
    for e in positives:
        path = str(e.get("file.path") or e.get("path") or "")
        name = str(e.get("file.name") or "")
        act = e.get("event.action") or e.get("file.action") or ""
        acts = {str(a).strip().lower() for a in (act if isinstance(act, list) else [act])
                if str(a).strip()}
        actions.update(acts)
        if not path.startswith(watched + "/") or path not in (pos_path, ren_path):
            path_ok = False
        expected_base = _genuine_basename(path)
        if not _is_genuine_name(expected_base):
            genuine_ok = False
        if name:
            if not _is_genuine_name(name) or name != expected_base:
                genuine_ok = False
        # Created events must preserve a real file.name; moved/deleted may
        # legitimately omit file.name and rely on the genuine path basename.
        if "created" in acts and not name:
            genuine_ok = False
        if "created" in acts and path == pos_path and name == pos_name:
            seen["created_pos"] = True
        if "updated" in acts and path == pos_path and name == pos_name:
            seen["updated_pos"] = True
        if "moved" in acts and path == pos_path and (not name or name == pos_name):
            seen["moved_pos"] = True
        if "created" in acts and path == ren_path and name == ren_name:
            seen["created_ren"] = True
        if "deleted" in acts and path == ren_path and (not name or name == ren_name):
            seen["deleted_ren"] = True
        if "deleted" in acts and path == pos_path and (not name or name == pos_name):
            seen["deleted_pos"] = True
    # Negative control must produce zero events and never a genuine watched name.
    neg_names = []
    for e in negatives:
        path = str(e.get("file.path") or e.get("path") or "")
        neg_names.append(_genuine_basename(path))
    neg_ok = len(negatives) == want_neg and all(
        str(e.get("file.path") or e.get("path") or "") == neg_path for e in negatives)
    if len(positives) != want_pos:
        return {"status": "FAIL", "reason": "FIM positive control count mismatch",
                "observed_positive": len(positives), "expected_positive": want_pos,
                "observed_negative": len(negatives), "expected_negative": want_neg,
                "genuine_names_preserved": genuine_ok,
                "watched_directory_respected": path_ok, "aggregate_only": False}
    if not neg_ok:
        return {"status": "FAIL", "reason": "FIM negative control produced events or wrong path",
                "observed_positive": len(positives), "expected_positive": want_pos,
                "observed_negative": len(negatives), "expected_negative": want_neg,
                "negative_control_basenames": neg_names, "aggregate_only": False}
    requirable = {"created", "updated", "moved", "deleted"} & required_actions
    missing_actions = sorted(requirable - actions)
    semantics_ok = (
        ("created" not in required_actions or (seen["created_pos"] and seen["created_ren"]))
        and ("updated" not in required_actions or seen["updated_pos"])
        and ("moved" not in required_actions or seen["moved_pos"])
        and ("deleted" not in required_actions or seen["deleted_ren"])
        and not missing_actions
    )
    # Rename/delete semantics always matter for acceptance controls.
    if not (seen["created_pos"] or seen["deleted_pos"]):
        semantics_ok = False
    ok = genuine_ok and path_ok and neg_ok and semantics_ok
    return {"status": "PASS" if ok else "FAIL",
            "observed_positive": len(positives), "expected_positive": want_pos,
            "observed_negative": len(negatives), "expected_negative": want_neg,
            "genuine_names_preserved": genuine_ok,
            "watched_directory_respected": path_ok and neg_ok,
            "rename_delete_semantics_ok": semantics_ok,
            "semantics": seen, "actions": sorted(actions),
            "negative_control_basenames": neg_names, "aggregate_only": False}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_checks(client, mode: str, profile: dict, max_events: int,
               ground_truth_path: Path | None = None,
               spool_evidence_path: Path | None = None,
               fim_evidence_path: Path | None = None,
               endpoint_evidence_path: Path | None = None,
               late_grace_s: int = 0) -> dict:
    probes = build_probes(mode, profile)
    start, end = profile["window"]["start"], profile["window"]["end"]
    result = {
        "mode": mode, "mock_only": getattr(client, "mock_only", False),
        "status": "blocked", "window": {"start": start, "end": end},
        "scope": {"index": "linux", "sourcetype": "ixe:auditbeat"},
        "probes": {}, "assertions": [],
        "statuses": {"ingestion": "BLOCKED", "endpoint_reconciliation": "BLOCKED",
                     "cim_summary": "NOT_RUN", "fim_controls": "BLOCKED"},
        "endpoint_aggregate_only": True, "multiset": {}, "evidence_refs": {},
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

    pf = num(result["probes"]["processes_false"], "events", probe="processes_false")
    pt = num(result["probes"]["processes_true"], "events", probe="processes_true")
    ff = num(result["probes"]["filesystem_false"], "events", probe="filesystem_false")
    ft = num(result["probes"]["filesystem_true"], "events", probe="filesystem_true")
    if mode == "baseline":
        result["assertions"].append({"name": "summary_modes_agree", "ok": pf == pt and ff == ft,
                                      "detail": f"Processes {pf}/{pt}; Filesystem {ff}/{ft}"})
    else:
        # Summary acceleration can lag new events; record it as aggregate-only
        # evidence and keep CIM summary status separate from ingestion.
        result["cim_summary_modes"] = {
            "processes_events": pf, "processes_summaries_only": pt,
            "filesystem_events": ff, "filesystem_summaries_only": ft,
            "modes_agree": pf == pt and ff == ft,
            "status": "modes_agree" if pf == pt and ff == ft else "aggregate_only_summary_lag",
        }
        result["assertions"].append({
            "name": "cim_summary_modes_recorded", "ok": True, "aggregate_only": True,
            "detail": f"Processes {pf}/{pt}; Filesystem {ff}/{ft} (summary lag is separate CIM status)"})

    for name, cond in (profile.get("expectations") or {}).items():
        row = result["probes"].get(name)
        if row is None:
            result["assertions"].append({"name": f"expect.{name}", "ok": False, "detail": "missing probe"})
            continue
        bad = [f"{k} expected {v} got {row.get(k)}" for k, v in cond.items() if str(row.get(k)) != str(v)]
        result["assertions"].append({"name": f"expect.{name}", "ok": not bad, "detail": "; ".join(bad) or "matched"})

    if mode == "baseline":
        failures = [a for a in result["assertions"] if not a["ok"]]
        result["status"] = "baseline_defect_reproduced" if not failures else "failed"
        result["statuses"] = {"ingestion": "NOT_RUN", "endpoint_reconciliation": "NOT_RUN",
                              "cim_summary": "baseline_defect_reproduced", "fim_controls": "NOT_RUN"}
        return result

    # ---- Acceptance: per-identity multiset reconciliation ----
    gt = profile["ground_truth"]
    first_read = getattr(client, "first_read_epoch", None)
    try:
        ref, ref_hash, _ = load_frozen_json(ground_truth_path)
        expected, expected_payloads, gt_meta = validate_frozen_reference(ref, ref_hash, profile, first_read)
        result["evidence_refs"]["frozen_audit_log"] = {
            "sha256": ref_hash, "frozen_at_epoch": gt_meta["frozen_at_epoch"],
            "canonical_list_digest_sha256": gt_meta["canonical_list_digest_sha256"],
            "per_id_digest_count": gt_meta["per_id_digest_count"],
        }
    except CheckBlocked as exc:
        result["assertions"].append({"name": "frozen_ground_truth_reference", "ok": False, "detail": str(exc)})
        result["status"] = "blocked"
        return result
    # Freeze must remain unchanged after all Splunk reads.
    _, ref_hash_after, _ = load_frozen_json(ground_truth_path)
    if ref_hash_after != ref_hash:
        result["assertions"].append({"name": "frozen_ground_truth_stability", "ok": False,
                                     "detail": "reference changed during execution"})
        result["status"] = "blocked"
        return result

    start_ms, end_ms = normalize_time_ms(start), normalize_time_ms(end)
    try:
        spool, spool_hash, _ = load_frozen_json(spool_evidence_path)
        spool_counts, spool_payloads, spool_refs = validate_spool_evidence(spool, profile)
        result["evidence_refs"]["spool"] = {"sha256": spool_hash, **spool_refs}
    except CheckBlocked as exc:
        result["assertions"].append({"name": "spool_boundary_evidence", "ok": False, "detail": str(exc)})
        result["status"] = "blocked"
        return result

    try:
        page = client.paginated_export(raw_index_spl(profile), start, end)
        if not page["completed"] or page["truncated"]:
            raise CheckBlocked("raw index pagination incomplete/truncated")
        if page["fetched"] > max_events:
            raise CheckBlocked("raw index extraction exceeded event budget")
        idx_counts, idx_payloads, idx_ambiguous, idx_meta = index_rows_to_identities(
            page["rows"], profile, start_ms, end_ms)
        result["evidence_refs"]["raw_index"] = {
            "pages": page["pages"], "reported_total": page["reported_total"],
            "fetched": page["fetched"], "evidence_ref": page["evidence_ref"],
            "out_of_boundary": idx_meta["out_of_boundary"],
            "excluded_unrelated_host": idx_meta["excluded_unrelated_host"],
        }
    except (CheckBlocked, RuntimeError, TimeoutError) as exc:
        result["assertions"].append({"name": "raw_index_boundary_evidence", "ok": False, "detail": str(exc)})
        result["status"] = "blocked"
        return result

    workload_count = num(result["probes"].get("preflight_raw", {}), "raw", probe="preflight_raw")
    if page["fetched"] > workload_count:
        result["assertions"].append({"name": "raw_index_vs_preflight_boundary", "ok": False,
                                     "detail": f"extracted {page['fetched']} > preflight {workload_count}"})
        result["status"] = "blocked"
        return result
    if idx_meta["out_of_boundary"] > 0:
        result["assertions"].append({"name": "raw_index_time_boundary", "ok": False,
                                     "detail": f"out_of_boundary={idx_meta['out_of_boundary']}"})
        result["status"] = "blocked"
        return result

    spool_cmp = compare_multiset(expected, spool_counts, spool_payloads, expected_payloads)
    index_cmp = compare_multiset(expected, idx_counts, idx_payloads, expected_payloads, idx_ambiguous)
    result["multiset"] = {"spool": spool_cmp, "index": index_cmp}
    result["assertions"].append({
        "name": "canonical_list_digest_vs_per_id_digests", "ok": True,
        "detail": f"canonical_list_digest_sha256={gt_meta['canonical_list_digest_sha256']} "
                  f"per_id_digests={gt_meta['per_id_digest_count']} (distinct types)",
    })
    for boundary, cmp in (("spool", spool_cmp), ("index", index_cmp)):
        result["assertions"].append({
            "name": f"multiset_exact_match.{boundary}", "ok": cmp["exact_match"],
            "detail": (f"expected={cmp['expected_total']} observed={cmp['observed_total']} "
                       f"missing={cmp['missing_count']} unexpected={cmp['unexpected_count']} "
                       f"duplicate={cmp['duplicate_count']} ambiguous={cmp['ambiguous_count']} "
                       f"payload_mismatch={cmp['payload_mismatch_count']}"),
        })

    # Delayed delivery: missing at index boundary but present in spool and late-grace recheck.
    delayed = []
    if index_cmp["missing_count"] and late_grace_s > 0:
        try:
            late = client.paginated_export(raw_index_spl(profile), start,
                                           end + int(late_grace_s))
            if late["completed"] and not late["truncated"]:
                late_counts, late_payloads, late_amb, _ = index_rows_to_identities(
                    late["rows"], profile, start_ms, end_ms + late_grace_s * 1000)
                delayed = [k for k in expected if idx_counts[k] < expected[k] and late_counts[k] >= expected[k]]
                idx_counts, idx_payloads, idx_ambiguous = late_counts, late_payloads, late_amb
                index_cmp = compare_multiset(expected, idx_counts, idx_payloads,
                                             expected_payloads, idx_ambiguous)
                result["multiset"]["index"] = index_cmp
                result["evidence_refs"]["late_grace"] = {"seconds": late_grace_s,
                                                         "recovered": len(delayed)}
        except (CheckBlocked, RuntimeError, TimeoutError):
            pass
    elif index_cmp["missing_count"] and spool_cmp["exact_match"]:
        result["evidence_refs"]["delayed_delivery_candidate"] = {
            "spool_complete": True, "index_missing": index_cmp["missing_count"],
            "late_grace_seconds": late_grace_s,
        }

    # Aggregate CIM checks (independent of identity multiset; labeled aggregate-only
    # unless a verified Endpoint join key exists).
    red = result["probes"].get("reduced_by_groups", {})
    fill = result["probes"].get("full_by_fillnull_null", {})
    agg_ok = (num(red, "groups", probe="reduced_by_groups") == gt.get("expected_reduced_by_groups")
              and num(fill, "groups", probe="full_by_fillnull_null") == gt.get("expected_full_by_fillnull_groups")
              and num(fill, "events", probe="full_by_fillnull_null") == gt["expected_process_events"])
    result["assertions"].append({
        "name": "aggregate_cim_consistency", "ok": agg_ok, "aggregate_only": True,
        "detail": f"reduced_groups={red.get('groups')} fillnull_groups={fill.get('groups')} "
                  f"fillnull_events={fill.get('events')} ground_truth={gt['expected_process_events']}",
    })
    if gt.get("expected_filesystem_events") is not None:
        result["assertions"].append({
            "name": "aggregate_filesystem_count", "ok": ff == gt["expected_filesystem_events"],
            "aggregate_only": True,
            "detail": f"indexed_filesystem={ff} ground_truth={gt['expected_filesystem_events']}",
        })

    try:
        end_evidence, end_hash, _ = load_frozen_json(endpoint_evidence_path)
        endpoint = reconcile_endpoint(profile, end_evidence, expected)
        result["evidence_refs"]["endpoint"] = {"sha256": end_hash,
                                               "join_key": profile["endpoint_join_key"]}
    except CheckBlocked:
        endpoint = reconcile_endpoint(profile, None, expected)
    result["endpoint_aggregate_only"] = endpoint["aggregate_only"]
    result["statuses"]["endpoint_reconciliation"] = endpoint["status"]
    if endpoint["status"] == "NOT_JOINED":
        # No verified join key: this is not a mismatch; the required label is
        # aggregate-only and summary checks must not claim per-identity join.
        result["assertions"].append({
            "name": "endpoint_join_key_unavailable_aggregate_only", "ok": True,
            "aggregate_only": True,
            "detail": endpoint.get("reason") or "no verified join-key population; summary checks are aggregate-only",
        })
    else:
        result["assertions"].append({
            "name": "endpoint_join_key_reconciliation", "ok": endpoint["status"] == "PASS",
            "aggregate_only": endpoint["aggregate_only"],
            "detail": endpoint.get("reason") or f"endpoint multiset exact_match={endpoint['multiset']['exact_match']}",
        })

    try:
        fim_ev, fim_hash, _ = load_frozen_json(fim_evidence_path)
        fim = check_fim_controls(profile, fim_ev)
        result["evidence_refs"]["fim_controls"] = {"sha256": fim_hash}
    except CheckBlocked as exc:
        fim = {"status": "BLOCKED", "reason": str(exc), "aggregate_only": False}
    result["statuses"]["fim_controls"] = fim["status"]
    result["assertions"].append({
        "name": "fim_positive_negative_controls", "ok": fim["status"] == "PASS",
        "detail": fim.get("reason") or (f"positive={fim.get('observed_positive')}/{fim.get('expected_positive')} "
                                         f"negative={fim.get('observed_negative')}/{fim.get('expected_negative')} "
                                         f"genuine_names={fim.get('genuine_names_preserved')} "
                                         f"rename_delete={fim.get('rename_delete_semantics_ok')}"),
    })

    # Overall status: incomplete evidence = BLOCKED takes precedence over FAIL.
    blocked_reasons = []
    if not spool_cmp["exact_match"] and (spool_cmp["ambiguous_count"] or spool_refs["coverage"].get("completed") is not True):
        blocked_reasons.append("spool boundary incomplete")
    if index_cmp["ambiguous_count"] or idx_meta["out_of_boundary"]:
        blocked_reasons.append("index boundary ambiguous/out-of-boundary")
    if endpoint["status"] == "BLOCKED" or fim["status"] == "BLOCKED":
        blocked_reasons.append("missing endpoint/FIM control evidence")
    if index_cmp["missing_count"] and spool_cmp["exact_match"] and not delayed:
        blocked_reasons.append("delayed delivery unresolved at index boundary")
    confirmed_failures = []
    if (spool_cmp["missing_count"] or spool_cmp["unexpected_count"]
            or spool_cmp["duplicate_count"] or spool_cmp["payload_mismatch_count"]):
        confirmed_failures.append("spool multiset mismatch")
    if index_cmp["missing_count"] and not blocked_reasons:
        confirmed_failures.append("index multiset missing IDs")
    if index_cmp["unexpected_count"] or index_cmp["duplicate_count"] or index_cmp["payload_mismatch_count"]:
        confirmed_failures.append("index multiset unexpected/duplicate/payload-mismatch IDs")
    if not agg_ok:
        confirmed_failures.append("aggregate CIM consistency")
    if endpoint["status"] == "FAIL" or fim["status"] == "FAIL":
        confirmed_failures.append("endpoint/FIM confirmed mismatch")
    if any(not a["ok"] for a in result["assertions"] if a["name"] in
           ("main_index_leakage", "expect.main_index_leakage")):
        confirmed_failures.append("negative control contamination")

    result["statuses"]["ingestion"] = ("BLOCKED" if blocked_reasons else
                                       "FAIL" if confirmed_failures else "PASS")
    result["statuses"]["cim_summary"] = ("aggregate_only" if result["endpoint_aggregate_only"]
                                         else ("PASS" if agg_ok and endpoint["status"] == "PASS" else "FAIL"))
    if blocked_reasons:
        result["status"] = "blocked"
    elif confirmed_failures:
        result["status"] = "failed"
    else:
        result["status"] = "passed"
    return result


def exit_code_for(status: str) -> int:
    if status in ("passed", "baseline_defect_reproduced"):
        return 0
    if status == "blocked":
        return 2
    return 1


# ---------------------------------------------------------------------------
# Offline CLI regression suite (mock_only; never live evidence)
# ---------------------------------------------------------------------------

CASE_SALT = "CASESALT"
CASE_HOST = "lab-host"
CASE_BOOT = "a" * 32
CASE_T0 = 1798352107067
CASE_SERIAL = 2160401


def _case_canon(i: int, tms: int | None = None, serial: int | None = None) -> str:
    offset = [0, 100, 200][i] if i < 3 else 200 + 100 * (i - 2)
    return canonical_identity(normalize_host(CASE_HOST, CASE_SALT),
                              normalize_boot(CASE_BOOT, CASE_SALT),
                              CASE_T0 + offset if tms is None else tms,
                              str(CASE_SERIAL + i if serial is None else serial))


def _make_case_profile(salt=CASE_SALT):
    expected_canon = [_case_canon(0), _case_canon(1)]
    return {
        "mode": "acceptance", "reproduces_defect": False, "run_id": "CASE-RUN",
        "window": {"start": 1798352105, "end": 1798352131},
        "index": "linux", "sourcetype": "ixe:auditbeat",
        "expectations": {"main_index_leakage": {"count": "0"}},
        "endpoint_join_key": {"key": "process_guid", "verified_coverage_required": True},
        "fim_controls": {
            "watched_directory": "/usr/local/bin/ixe-fim-case",
            "positive_control": {
                "file": "ixe-fim-positive.txt", "renamed_to": "ixe-fim-renamed.txt",
                "required_actions": ["created", "updated", "moved", "deleted"],
            },
            "negative_control": {"file": "ixe-fim-negative.swp"},
            "expected_positive_events": 5, "expected_negative_events": 0,
        },
        "ground_truth": {
            "run_id": "CASE-RUN", "marker": "CASEMARK", "target_commands": ["touch", "stat"],
            "expected_ids_sha256": [per_id_digest(c, salt) for c in expected_canon],
            "expected_ids_digest_sha256": canonical_list_digest(expected_canon),
            "expected_process_events": 2, "expected_filesystem_events": 0,
            "expected_reduced_by_groups": 2, "expected_full_by_fillnull_groups": 2,
            "exclusions": [], "identity_salt": salt,
            "expected_host_digest": normalize_host("lab-host", salt),
            "expected_boot_digest": normalize_boot("a" * 32, salt),
            "expected_executables": ["/usr/bin/touch", "/usr/bin/stat"],
            "iterations": 2, "iteration_pattern": "<marker>-i<iteration>",
        },
    }


def _case_artifacts(case: str, salt: str, profile: dict):
    """Build private frozen reference, spool bundle, index rows and control bundles for a case."""
    gt = profile["ground_truth"]
    host, boot = CASE_HOST, CASE_BOOT
    hk, bk = gt["expected_host_digest"], gt["expected_boot_digest"]
    t0 = CASE_T0
    ser = CASE_SERIAL
    def ent(i, exe="/usr/bin/touch", iteration=None, serial=None, tms=None, host_src=host, boot_src=boot):
        return {"host": host_src, "boot": boot_src, "event_time_ms": t0 + (tms or i),
                "serial": str(serial or ser + i), "executable": exe,
                "iteration": iteration if iteration is not None else i + 1,
                "marker": gt["marker"]}
    base_entries = [ent(0, "/usr/bin/touch", 1, ser + 0, 0), ent(1, "/usr/bin/stat", 2, ser + 1, 100)]
    ref = {"schema_version": 4, "frozen_at_epoch": 1798352100.0, "run_id": "CASE-RUN",
           "marker": gt["marker"], "host_source": host, "boot_id": boot,
           "source": "independent /var/log/audit/audit.log*",
           "audit_log_files": [{"name": "audit.log", "sha256": "0" * 64}],
           "identities": base_entries}
    c0 = _case_canon(0)
    c1 = _case_canon(1)
    # Third identity on a different host and/or serial for substitution tests.
    c2 = _case_canon(2, t0 + 200)
    c_other = canonical_identity(normalize_host("other-host", salt), bk, t0 + 300, str(ser + 3))
    case_payloads = {
        c0: {"executable": "/usr/bin/touch", "iteration": 1, "marker": gt["marker"]},
        c1: {"executable": "/usr/bin/stat", "iteration": 2, "marker": gt["marker"]},
        c2: {"executable": "/usr/bin/touch", "iteration": 2, "marker": gt["marker"]},
        c_other: {"executable": "/usr/bin/touch", "iteration": 2, "marker": gt["marker"]},
    }

    def spool_bundle(identities):
        return {"schema_version": 4, "run_id": "CASE-RUN", "marker": gt["marker"],
                "rotations": [{"name": "endpoint-20261227-32.ndjson", "sha256": "1" * 64,
                               "lines_complete": True, "completed": True, "budget_exceeded": False}],
                "coverage": {"window_start_ms": 1798352105000, "window_end_ms": 1798352131000,
                             "covered_start_ms": 1798352105000, "covered_end_ms": 1798352131000,
                             "gap_count": 0, "completed": True, "truncation": False},
                "identities": [{"identity_canonical": c, "count": n, **case_payloads.get(c, {})}
                               for c, n in identities]}
    def idx_row(canon, exe="/usr/bin/touch", iteration=1, host_name=None):
        p = identity_parts(canon)
        return {"_time": p["event_time_ms"] / 1000.0, "host.name": host_name or host,
                "auditd.sequence": p["serial"], "process.executable": exe,
                "process.args": [f"{gt['marker']}-i{iteration:04d}.dat"],
                "process.title": f"python3 /tmp/workload.py {gt['marker']} 2"}
    fim_ok = {
        "positive_events": [
            {"event.action": ["created"], "file.path": "/usr/local/bin/ixe-fim-case/ixe-fim-positive.txt",
             "file.name": "ixe-fim-positive.txt"},
            {"event.action": ["updated"], "file.path": "/usr/local/bin/ixe-fim-case/ixe-fim-positive.txt",
             "file.name": "ixe-fim-positive.txt"},
            {"event.action": ["moved"], "file.path": "/usr/local/bin/ixe-fim-case/ixe-fim-positive.txt",
             "file.name": None},
            {"event.action": ["created"], "file.path": "/usr/local/bin/ixe-fim-case/ixe-fim-renamed.txt",
             "file.name": "ixe-fim-renamed.txt"},
            {"event.action": ["deleted"], "file.path": "/usr/local/bin/ixe-fim-case/ixe-fim-renamed.txt",
             "file.name": None},
        ],
        "negative_events": [],
    }
    end_ok = {"verified_join_key_coverage": 2, "identity_canonicals": [c0, c1]}
    agg = {
        "preflight_raw": [{"raw": "20"}], "main_index_leakage": [{"count": "0"}],
        "processes_false": [{"events": "2"}], "processes_true": [{"events": "2"}],
        "filesystem_false": [{"events": "0"}], "filesystem_true": [{"events": "0"}],
        "reduced_by_groups": [{"groups": "2", "events": "2"}],
        "full_by_fillnull_null": [{"groups": "2", "events": "2"}],
        "failed_execve_scaffolding_events": [{"events": "1"}],
        "other_source_control.auditd": [{"count": "0"}],
    }
    # defaults: exact A,B
    bundle = {
        "profile": profile, "reference": ref,
        "spool": spool_bundle([(c0, 1), (c1, 1)]),
        "index_rows": [idx_row(c0, "/usr/bin/touch", 1), idx_row(c1, "/usr/bin/stat", 2)],
        "fim": fim_ok, "endpoint": end_ok, "agg": agg,
        "page_override": None, "late_extra_rows": [],
    }
    if case == "substitution_same_count":
        # expected A,B vs observed A,C (same total and cardinality)
        bundle["spool"] = spool_bundle([(c0, 1), (c2, 1)])
        bundle["index_rows"] = [idx_row(c0, "/usr/bin/touch", 1), idx_row(c2, "/usr/bin/touch", 2)]
    elif case == "reorder_pass":
        bundle["spool"] = spool_bundle([(c1, 1), (c0, 1)])
        bundle["index_rows"] = [idx_row(c1, "/usr/bin/stat", 2), idx_row(c0, "/usr/bin/touch", 1)]
    elif case == "duplicate":
        bundle["spool"] = spool_bundle([(c0, 1), (c1, 2)])
        bundle["index_rows"] = [idx_row(c0, "/usr/bin/touch", 1),
                                idx_row(c1, "/usr/bin/stat", 2), idx_row(c1, "/usr/bin/stat", 2)]
    elif case == "missing_page":
        bundle["page_override"] = {"completed": False, "truncated": True,
                                   "reported_total": 2, "fetched": 1}
        bundle["index_rows"] = [idx_row(c0, "/usr/bin/touch", 1)]
    elif case == "unrelated_host":
        # Host-scoped extraction excludes unrelated host at both boundaries;
        # it must never be counted as a missing or unexpected expected-host ID.
        bundle["spool"] = spool_bundle([(c0, 1), (c1, 1)])
        bundle["index_rows"] = [idx_row(c0, "/usr/bin/touch", 1),
                                idx_row(c1, "/usr/bin/stat", 2),
                                idx_row(c_other, "/usr/bin/touch", 2, host_name="other-host")]
        bundle["agg"]["preflight_raw"] = [{"raw": "21"}]
    elif case == "reused_serial":
        # Same serial at distinct event times => two distinct valid executions.
        ref2 = copy.deepcopy(ref)
        e0 = copy.deepcopy(base_entries[0]); e1 = copy.deepcopy(base_entries[1])
        e1["serial"] = e0["serial"]; e1["event_time_ms"] = e0["event_time_ms"] + 500
        ref2["identities"] = [e0, e1]
        c1_reused = canonical_identity(hk, bk, e1["event_time_ms"], e1["serial"])
        case_payloads[c1_reused] = case_payloads[c1]
        prof2 = copy.deepcopy(profile)
        prof2["ground_truth"]["expected_ids_sha256"] = [per_id_digest(c0, salt), per_id_digest(c1_reused, salt)]
        prof2["ground_truth"]["expected_ids_digest_sha256"] = canonical_list_digest([c0, c1_reused])
        bundle["profile"] = prof2
        bundle["reference"] = ref2
        bundle["spool"] = spool_bundle([(c0, 1), (c1_reused, 1)])
        bundle["index_rows"] = [idx_row(c0, "/usr/bin/touch", 1), idx_row(c1_reused, "/usr/bin/stat", 2)]
        bundle["endpoint"] = {"verified_join_key_coverage": 2, "identity_canonicals": [c0, c1_reused]}
    elif case == "reused_serial_ambiguous":
        # Same serial, same event time, different executable => blocked as ambiguous.
        ref2 = copy.deepcopy(ref)
        e1 = copy.deepcopy(base_entries[1])
        e1["serial"] = base_entries[0]["serial"]; e1["event_time_ms"] = base_entries[0]["event_time_ms"]
        ref2["identities"] = [base_entries[0], e1]
        bundle["reference"] = ref2
    elif case == "digest_mismatch":
        prof2 = copy.deepcopy(profile)
        prof2["ground_truth"]["expected_ids_digest_sha256"] = "f" * 64
        bundle["profile"] = prof2
    elif case in ("delayed_delivery", "delayed_delivery_grace"):
        bundle["spool"] = spool_bundle([(c0, 1), (c1, 1)])
        bundle["index_rows"] = [idx_row(c0, "/usr/bin/touch", 1)]
        bundle["late_extra_rows"] = [idx_row(c1, "/usr/bin/stat", 2)]
        # Without grace: aggregate CIM reflects the incomplete index cohort (1/2).
        # With grace: the late arrival is inside the extended boundary (2/2).
        n = 2 if case == "delayed_delivery_grace" else 1
        bundle["agg"]["preflight_raw"] = [{"raw": "2"}]
        bundle["agg"]["processes_false"] = [{"events": str(n)}]
        bundle["agg"]["processes_true"] = [{"events": str(n)}]
        bundle["agg"]["reduced_by_groups"] = [{"groups": str(n), "events": str(n)}]
        bundle["agg"]["full_by_fillnull_null"] = [{"groups": str(n), "events": str(n)}]
    elif case == "empty_fim":
        bundle["fim"] = {"positive_events": [], "negative_events": []}
    return bundle


class CaseClient:
    mock_only = True

    def __init__(self, bundle: dict):
        self.bundle = bundle
        self.first_read_epoch = time.time()
        self.calls = 0

    def export(self, spl, start, end):
        self.calls += 1
        name = next((s["name"] for s in build_probes("acceptance", self.bundle["profile"])
                     if s["spl"] == spl), None)
        if name is None or name not in self.bundle["agg"]:
            raise CheckBlocked("unmocked aggregate probe")
        return copy.deepcopy(self.bundle["agg"][name])

    def paginated_export(self, spl, start, end, page_size=500, max_pages=40):
        self.calls += 1
        if spl != raw_index_spl(self.bundle["profile"]):
            raise CheckBlocked("unmocked raw index extraction")
        rows = copy.deepcopy(self.bundle["index_rows"])
        if end > self.bundle["profile"]["window"]["end"]:
            rows = rows + copy.deepcopy(self.bundle["late_extra_rows"])
        ov = self.bundle.get("page_override")
        if ov:
            return {"rows": rows[:ov["fetched"]], "pages": 1,
                    "completed": ov["completed"], "truncated": ov["truncated"],
                    "reported_total": ov["reported_total"], "fetched": len(rows[:ov["fetched"]]),
                    "evidence_ref": "job:case"}
        return {"rows": rows, "pages": 1, "completed": True, "truncated": False,
                "reported_total": len(rows), "fetched": len(rows), "evidence_ref": "job:case"}


CASE_EXPECT = {
    "substitution_same_count": (1, "failed", ["multiset_exact_match.spool", "multiset_exact_match.index"]),
    "reorder_pass": (0, "passed", []),
    "duplicate": (1, "failed", ["multiset_exact_match.spool", "multiset_exact_match.index"]),
    "missing_page": (2, "blocked", ["raw_index_boundary_evidence"]),
    "unrelated_host": (0, "passed", []),
    "reused_serial": (0, "passed", []),
    "reused_serial_ambiguous": (2, "blocked", ["frozen_ground_truth_reference"]),
    "digest_mismatch": (2, "blocked", ["frozen_ground_truth_reference"]),
    "delayed_delivery": (2, "blocked", ["multiset_exact_match.index"]),
    "delayed_delivery_grace": (0, "passed", []),
    "empty_fim": (1, "failed", ["fim_positive_negative_controls"]),
}


def _run_cli_case(case: str, out: Path) -> tuple[int, dict]:
    salt = CASE_SALT
    profile = _make_case_profile(salt)
    bundle = _case_artifacts(case, salt, profile)
    td = Path(tempfile.mkdtemp(prefix="ixe-v4-case-"))
    paths = {}
    for key, name in (("reference", "ground-truth.json"), ("spool", "spool.json"),
                      ("fim", "fim.json"), ("endpoint", "endpoint.json")):
        p = td / name
        p.write_text(json.dumps(bundle[key]) + "\n", encoding="utf-8")
        paths[key] = p
    p_prof = td / "profile.json"
    p_prof.write_text(json.dumps(bundle["profile"]) + "\n", encoding="utf-8")
    grace = 120 if case == "delayed_delivery_grace" else 0
    rc = main(["--mode", "acceptance", "--expect", str(p_prof),
               "--base", "https://127.0.0.1:8089", "--ca-pem", "/dev/null",
               "--tls-cn", "unused", "--out", str(out), "--self-test",
               "--case", case, "--case-dir", str(td),
               "--ground-truth", str(paths["reference"]),
               "--spool-evidence", str(paths["spool"]),
               "--fim-evidence", str(paths["fim"]),
               "--endpoint-evidence", str(paths["endpoint"]),
               "--late-grace-s", str(grace)])
    return rc, json.loads(out.read_text(encoding="utf-8"))


def self_test() -> dict:
    """Offline CLI regression coverage. Never counted as live evidence."""
    checks = []
    details = {}
    with tempfile.TemporaryDirectory() as td:
        for case, (want_rc, want_status, want_failed) in CASE_EXPECT.items():
            out = Path(td) / f"{case}.json"
            rc, rep = _run_cli_case(case, out)
            ok = (rc == want_rc and rep.get("status") == want_status
                  and rep.get("mock_only") is True and Path(out).is_file())
            if want_failed:
                got = [a["name"] for a in rep.get("assertions", []) if not a["ok"]]
                ok = ok and all(w in got for w in want_failed)
            if case == "substitution_same_count":
                sc = rep.get("multiset", {}).get("index", {})
                ok = ok and sc.get("expected_total") == sc.get("observed_total") == 2 \
                     and sc.get("expected_distinct") == sc.get("observed_distinct") == 2 \
                     and sc.get("unexpected_count") == 1 and sc.get("missing_count") == 1
            checks.append({"name": case, "ok": ok, "exit_code": rc,
                           "status": rep.get("status"), "expected_exit": want_rc,
                           "expected_status": want_status})
            if not ok:
                details[case] = rep
        # Baseline and acceptance independence: baseline profile with acceptance keys rejected.
        p = _make_case_profile(); p["mode"] = "baseline"
        checks.append({"name": "baseline_acceptance_independence",
                       "ok": bool(validate_profile(p, "baseline"))})
        # Canonical-list digest must never be treated as a list of individual digests.
        p2 = _make_case_profile()
        p2["ground_truth"]["expected_ids_sha256"] = p2["ground_truth"]["expected_ids_digest_sha256"]
        checks.append({"name": "canonical_digest_not_character_set",
                       "ok": bool(validate_profile(p2, "acceptance"))})
    failed = [c["name"] for c in checks if not c["ok"]]
    return {"self_test": "PASS" if not failed else "FAIL", "mock_only": True,
            "checks": checks, "failed": failed,
            "failure_details": {k: v for k, v in details.items()}}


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
    ap.add_argument("--self-test", action="store_true", help="Offline mocked CLI regression suite")
    ap.add_argument("--case", help="Internal: run one offline regression case")
    ap.add_argument("--case-dir", help="Internal: temporary fixture directory")
    ap.add_argument("--ground-truth", help="Private frozen independent audit.log reference")
    ap.add_argument("--spool-evidence", help="Private bounded spool rotation evidence bundle")
    ap.add_argument("--fim-evidence", help="Private FIM positive/negative control evidence bundle")
    ap.add_argument("--endpoint-evidence", help="Private Endpoint join-key evidence bundle")
    ap.add_argument("--late-grace-s", type=int, default=0, help="Re-check index for delayed delivery within grace")
    args = ap.parse_args(argv)

    out_path = Path(args.out)

    def persist(rep: dict):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.self_test:
        if args.case:
            salt = CASE_SALT
            profile = json.loads(Path(args.expect).read_text(encoding="utf-8"))
            bundle = _case_artifacts(args.case, salt, profile)
            client = CaseClient(bundle)
            rep = run_checks(client, "acceptance", profile, 1000,
                             Path(args.ground_truth), Path(args.spool_evidence),
                             Path(args.fim_evidence), Path(args.endpoint_evidence),
                             args.late_grace_s)
            rep["case"] = args.case
            persist(rep)
            return exit_code_for(rep["status"])
        rep = self_test()
        persist(rep)
        print(json.dumps({"self_test": rep["self_test"], "mock_only": True,
                          "checks": len(rep["checks"]), "failed": rep["failed"]}))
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
    if args.start is not None and args.start != profile["window"]["start"]:
        rep = {"mode": args.mode, "status": "blocked", "error": "--start conflicts with profile", "mock_only": False}
        persist(rep); return 2
    if args.end is not None and args.end != profile["window"]["end"]:
        rep = {"mode": args.mode, "status": "blocked", "error": "--end conflicts with profile", "mock_only": False}
        persist(rep); return 2
    if args.max_events <= 0 or args.timeout <= 0 or args.late_grace_s < 0:
        rep = {"mode": args.mode, "status": "blocked", "error": "limits must be positive", "mock_only": False}
        persist(rep); return 2
    if args.mode == "acceptance" and not (args.ground_truth and args.spool_evidence
                                          and args.fim_evidence):
        rep = {"mode": args.mode, "status": "blocked",
               "error": "acceptance requires --ground-truth, --spool-evidence and --fim-evidence",
               "mock_only": False}
        persist(rep); return 2
    try:
        password = getpass.getpass(f"Splunk password for {args.user}@{args.base}: ")
    except Exception:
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
        rep = run_checks(client, args.mode, profile, args.max_events,
                         Path(args.ground_truth) if args.ground_truth else None,
                         Path(args.spool_evidence) if args.spool_evidence else None,
                         Path(args.fim_evidence) if args.fim_evidence else None,
                         Path(args.endpoint_evidence) if args.endpoint_evidence else None,
                         args.late_grace_s)
    except Exception as exc:
        rep = {"mode": args.mode, "status": "blocked", "error": str(exc), "mock_only": False}
    rep["mock_only"] = False
    persist(rep)
    print(f"STATUS={rep['status']} MODE={args.mode} EXIT={exit_code_for(rep['status'])}", file=sys.stderr)
    return exit_code_for(rep["status"])


if __name__ == "__main__":
    sys.exit(main())
