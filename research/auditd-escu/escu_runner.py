#!/usr/bin/env python3
"""Read-only Linux_Auditd_Compat / ESCU qualification runner.

Modes
  offline  Validate committed model/TA/override artifacts, evidence matrices, and
           synthetic extraction fixtures. Does not use the network.
  lab      Require --lab-opt-in. Read-only Splunk REST checks and closed-window
           collection/model/extraction parity. Writes a sanitized JSON result.
  compare  Require --lab-opt-in. Strong per-identity and per-field comparison of
           raw, datamodel-search, and tstats summaries on one closed interval.
  report   Read the sanitized JSON result and coverage artifacts; print the
           readiness decision and exit nonzero unless all gates pass.

Secrets are read from SPLUNK_USER / SPLUNK_PASSWORD (or --username / --password)
and are never written to output. Destructive SPL commands are rejected before
dispatch. No saved-search actions are dispatched or modified.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"
FIXTURES = HERE / "fixtures" / "synthetic_audit_records.json"
MODEL = HERE / "Linux_Auditd_Study.json"
TA_PROPS = HERE / "TA_ixe_compat" / "default" / "props.conf"
TA_TRANSFORMS = HERE / "TA_ixe_compat" / "default" / "transforms.conf"
MACROS = HERE / "ESCU" / "local" / "macros.conf"

REQUIRED_MODEL_FIELDS = {
    "type", "audit_type", "audit_event_key", "audit_event_id", "audit_id",
    "execve_command", "proctitle", "comm", "exe", "syscall", "success", "uid",
    "auid", "pid", "ppid", "argc", "a0", "a1", "a2", "a3", "cwd", "name",
    "nametype", "item", "unit", "key",
}
FORBIDDEN_SPL = re.compile(
    r"\|\s*(collect|delete|outputlookup|outputcsv|sendemail|sendalert|script|run|"
    r"dispatch|savedsearch|map|mcollect|mevent|tscollect|close|refresh|summarize)\b",
    re.IGNORECASE,
)

class GateError(RuntimeError):
    pass

# ---------- offline extraction model (mirrors TA_ixe_compat/default/*.conf) ----------

KEY_RE = re.compile(r"\bmsg=audit\((?P<audit_event_key>(?P<audit_event_id>\d+(?:\.\d+)?):(?P<audit_id>\d+))\)")
TITLE_RE = re.compile(r'\bproctitle="(?P<ixe_quoted_title>[^"]*)"')
ARG_RE = re.compile(r'(?:^|\s)a\d+=("[^"]*"|[0-9A-Fa-f]+)(?=\s|$)')
HEX_RE = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")

def _urldecode_hex_bytes(s: str) -> str:
    """Decode hex pairs as UTF-8 with replacement, after %XX conversion."""
    raw = bytearray()
    for i in range(0, len(s), 2):
        raw.append(int(s[i:i+2], 16))
    return raw.decode("utf-8", errors="replace")

def _urldecode_percent(s: str) -> str:
    # Splunk urldecode treats '+' literally? Our inputs use %XX only; quote_from_bytes compatible.
    return urllib.parse.unquote(s, encoding="utf-8", errors="replace")

def ta_fields(raw: str) -> dict[str, Any]:
    """Evaluate the committed TA expressions over one synthetic raw record.

    This is an offline semantic mirror used by fixtures; live Splunk validation is
    still performed in lab/compare modes.
    """
    out: dict[str, Any] = {}
    def kv(name: str) -> str | None:
        # Raw audit fields are tokenised; quoted values keep their inner text.
        m = re.search(r'(?:^|\s)%s=("([^"]*)"|[^\s]+)' % re.escape(name), raw)
        if not m:
            return None
        return m.group(2) if m.group(2) is not None else m.group(1)

    typ = kv("type")
    if typ is not None:
        out["type"] = typ
        out["audit_type"] = typ
    m = KEY_RE.search(raw)
    if m:
        out.update({k: m.group(k) for k in ("audit_event_id", "audit_id", "audit_event_key")})

    # xform REPORT-ixe_args: ordered aN matches; Splunk MV_ADD builds multivalue.
    args = []
    for idx, m in enumerate(re.finditer(r'(?:^|\s)a(\d+)=("[^"]*"|[0-9A-Fa-f]+)(?=\s|$)', raw)):
        args.append((int(m.group(1)), m.group(2)))
    args.sort(key=lambda x: x[0])
    values = [v for _, v in args]

    argc = kv("argc")
    execve_cmd = None
    if typ == "EXECVE" and argc is not None:
        try:
            expected = int(argc)
        except ValueError:
            expected = None
        if expected is not None and len(values) == expected:
            decoded = []
            for v in values:
                if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                    v = v[1:-1]
                elif HEX_RE.match(v):
                    v = _urldecode_hex_bytes(v)
                else:
                    v = v.strip('"')
                decoded.append(v)
            execve_cmd = " ".join(decoded)
    out["execve_command"] = execve_cmd

    # proctitle: quoted extract wins, else hex decode with %00 -> space, else passthrough.
    tm = TITLE_RE.search(raw)
    if tm:
        out["proctitle"] = tm.group("ixe_quoted_title")
    else:
        pt = kv("proctitle")
        if pt is not None:
            if pt.startswith('"') and pt.endswith('"'):
                out["proctitle"] = pt[1:-1]
            elif typ == "PROCTITLE" and HEX_RE.match(pt):
                # Splunk expression: replace hex pairs with %XX, replace %00 with %20, urldecode, trim.
                converted = "".join("%" + pt[i:i+2] for i in range(0, len(pt), 2))
                converted = converted.replace("%00", "%20")
                out["proctitle"] = _urldecode_percent(converted).strip()
            else:
                out["proctitle"] = pt
        else:
            out["proctitle"] = None
    return out

# ---------- utilities ----------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_time(v: str) -> int:
    if re.fullmatch(r"\d{9,}", v):
        return int(v)
    # ISO-8601 UTC
    import datetime
    dt = datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return int(dt.timestamp())

def guard_spl(spl: str) -> None:
    if not spl or not re.match(r"^(search\b|\|)", spl.strip()):
        raise GateError("SPL must begin with 'search' or '|'")
    if FORBIDDEN_SPL.search(spl):
        raise GateError(f"Refusing non-read-only SPL command: {FORBIDDEN_SPL.search(spl).group(0).strip()}")
    if len(spl) > 100_000:
        raise GateError("SPL too long")

# ---------- Splunk REST client (curl; verified TLS supported; secrets never persisted) ----------
class SplunkClient:
    def __init__(self, base_url: str, username: str, password: str, ca_cert: str | None = None,
                 resolve: str | None = None, allow_insecure: bool = False, timeout: int = 60):
        if not shutil.which("curl"):
            raise GateError("curl executable is required")
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.ca_cert = ca_cert
        self.resolve = resolve
        self.allow_insecure = allow_insecure
        self.timeout = timeout
    def _auth_config(self) -> str:
        user = self.username.replace('"', '')
        password = self.password.replace('"', '\\"')
        return f'user = "{user}:{password}"\n'
    def _base_cmd(self, path: str) -> list[str]:
        cmd = ["curl", "-sS", "--max-time", str(self.timeout)]
        if self.allow_insecure:
            cmd.append("-k")
        if self.ca_cert:
            cmd += ["--cacert", self.ca_cert]
        if self.resolve:
            cmd += ["--resolve", self.resolve]
        return cmd
    def export(self, spl: str, earliest: int, latest: int, app_context: str | None = None,
               timeout: int | None = None) -> list[list[str]]:
        guard_spl(spl)
        path = "/services/search/jobs/export" if not app_context else f"/servicesNS/-/{urllib.parse.quote(app_context)}/search/jobs/export"
        cmd = self._base_cmd(path)
        if timeout is not None:
            cmd = [c if c != "--max-time" else c for c in cmd]
            # replace max-time value
            for i,c in enumerate(cmd):
                if c == "--max-time":
                    cmd[i+1] = str(timeout)
            if "--max-time" not in cmd:
                cmd += ["--max-time", str(timeout)]
        cmd += [self.base_url + path, "--config", "-",
                "--data-urlencode", "search=" + spl,
                "-d", "output_mode=csv",
                "-d", f"earliest_time={earliest}",
                "-d", f"latest_time={latest}",
                "-d", "count=0"]
        p = subprocess.run(cmd, input=self._auth_config(), capture_output=True, text=True, timeout=(timeout or self.timeout)+15)
        if p.returncode != 0:
            raise GateError(f"curl failed rc={p.returncode}: {p.stderr[:300]}")
        text = p.stdout.strip("\n")
        if not text:
            raise GateError("empty search export response")
        if text.startswith("<?xml") or "<response>" in text[:200]:
            raise GateError("Splunk error: " + re.sub(r"\s+", " ", text)[:400])
        return list(csv.reader(io.StringIO(text)))
    def get_json(self, path: str) -> Any:
        cmd = self._base_cmd(path)
        cmd += [self.base_url + path, "--config", "-"]
        p = subprocess.run(cmd, input=self._auth_config(), capture_output=True, text=True, timeout=self.timeout+15)
        if p.returncode != 0:
            raise GateError(f"curl failed rc={p.returncode}: {p.stderr[:300]}")
        try:
            return json.loads(p.stdout)
        except Exception as e:
            raise GateError(f"invalid JSON from {path}: {e}; body={p.stdout[:200]}")

# ---------- generic helpers ----------
def parse_rows(rows: list[list[str]]) -> tuple[list[str], list[list[str]]]:
    if not rows:
        return [], []
    return rows[0], rows[1:]

def grid_to_map(rows: list[list[str]], key_cols: int = 1, val_col: int | None = None) -> dict[tuple, int]:
    header, data = parse_rows(rows)
    res = {}
    for r in data:
        if len(r) < key_cols + 1:
            continue
        key = tuple(r[:key_cols])
        try:
            v = int(float(r[val_col if val_col is not None else key_cols] or 0))
        except ValueError:
            v = 0
        res[key] = res.get(key, 0) + v
    return res

# ---------- offline mode ----------
def run_offline(args) -> dict[str, Any]:
    errors: list[str] = []
    checks: dict[str, Any] = {}
    # model checks
    try:
        m = json.load(open(MODEL, encoding="utf-8"))
        obj = m["objects"][0]
        fields = [f["fieldName"] for f in obj["fields"]]
        constraints = obj.get("constraints", [])
        source = " ".join(c.get("search", "") for c in constraints)
        checks["model"] = {
            "path": str(MODEL.relative_to(HERE)),
            "modelName": m.get("modelName"),
            "displayName": m.get("displayName"),
            "objects": len(m.get("objects", [])),
            "fields": len(fields),
            "duplicate_fields": sorted({f for f in fields if fields.count(f) > 1}),
            "constraint": source,
            "missing_required_fields": sorted(REQUIRED_MODEL_FIELDS - set(fields)),
        }
        if m.get("modelName") != "Linux_Auditd_Study":
            errors.append("modelName is not Linux_Auditd_Study (candidate source model)")
        if len(m.get("objects", [])) != 1:
            errors.append("model must have exactly one root object")
        if checks["model"]["duplicate_fields"]:
            errors.append("duplicate model fields")
        if checks["model"]["missing_required_fields"]:
            errors.append("required model fields missing")
        if "index=linux" not in source or "linux_audit" not in source:
            errors.append("model constraint does not include index=linux and linux_audit")
    except Exception as e:
        errors.append(f"model check failed: {e}")
    # TA + override checks
    try:
        props = TA_PROPS.read_text(encoding="utf-8")
        transforms = TA_TRANSFORMS.read_text(encoding="utf-8")
        macros = MACROS.read_text(encoding="utf-8")
        checks["ta"] = {
            "props_sha256": sha256_file(TA_PROPS),
            "transforms_sha256": sha256_file(TA_TRANSFORMS),
            "has_audit_type": "EVAL-audit_type = type" in props,
            "has_execve_command": "EVAL-execve_command" in props,
            "has_proctitle": "EVAL-proctitle" in props,
            "has_identity": "audit_event_key" in props,
            "has_ordered_args_transform": "ixe_ordered_args" in transforms and "MV_ADD = true" in transforms,
            "has_linux_audit": "linux_audit" in props,
        }
        checks["macro_override"] = {
            "sha256": sha256_file(MACROS),
            "has_linux_audit": 'sourcetype="linux_audit"' in macros or "sourcetype=linux_audit" in macros,
            "has_auditd": 'sourcetype="auditd"' in macros or "sourcetype=auditd" in macros,
            "has_index_linux": "index=linux" in macros,
        }
        if not all([checks["ta"]["has_audit_type"], checks["ta"]["has_execve_command"], checks["ta"]["has_proctitle"], checks["ta"]["has_identity"], checks["ta"]["has_ordered_args_transform"]]):
            errors.append("TA_ixe_compat source checks failed")
        if not all([checks["macro_override"]["has_linux_audit"], checks["macro_override"]["has_auditd"], checks["macro_override"]["has_index_linux"]]):
            errors.append("ESCU local macro override incomplete")
    except Exception as e:
        errors.append(f"TA/macro check failed: {e}")
    # fixtures
    try:
        fx = json.load(open(FIXTURES, encoding="utf-8"))
        passed = 0
        failed = []
        details = []
        for case in fx["cases"]:
            got = ta_fields(case["raw"])
            mismatches = {}
            for k, expected in case["expected"].items():
                actual = got.get(k)
                if actual != expected:
                    mismatches[k] = {"expected": expected, "actual": actual}
            if mismatches:
                failed.append({"id": case["id"], "kind": case["kind"], "mismatches": mismatches})
            else:
                passed += 1
                details.append({"id": case["id"], "kind": case["kind"], "result": "passed"})
        checks["fixtures"] = {"total": len(fx["cases"]), "passed": passed, "failed": failed, "details": details}
        if failed:
            errors.append(f"offline fixture failures: {len(failed)}")
    except Exception as e:
        errors.append(f"fixture check failed: {e}")
    # evidence coverage artifacts
    try:
        cov = json.load(open(EVIDENCE / "coverage-summary.json", encoding="utf-8"))
        rf = list(csv.DictReader(open(EVIDENCE / "rule-fields.csv", encoding="utf-8")))
        rs = list(csv.DictReader(open(EVIDENCE / "rule-summary.csv", encoding="utf-8")))
        checks["evidence"] = {
            "coverage": cov,
            "rule_fields_rows": len(rf),
            "rule_summary_rows": len(rs),
            "direct_rules": sum(1 for r in rs if r.get("scope") == "direct_linux_auditd"),
            "indirect_rules": sum(1 for r in rs if r.get("scope") == "indirect_cross_source_risk"),
            "raw_audit_missing_model_fields": sum(1 for r in rf if r.get("lineage") == "raw_audit" and r.get("model_field_available") == "no"),
            "raw_audit_missing_model_field_names": sorted({r.get("field") for r in rf if r.get("lineage") == "raw_audit" and r.get("model_field_available") == "no"}),
        }
        if checks["evidence"]["direct_rules"] != 72:
            errors.append("rule-summary direct rule count is not 72")
        missing_raw = cov.get("raw_audit_fields_missing_from_model", [])
        if missing_raw:
            errors.append("raw audit fields referenced by ESCU rules missing from model: " + ",".join(missing_raw))
        if cov.get("indirect_cross_source_rules", 0):
            errors.append("indirect cross-source Risk rule is unresolved")
    except Exception as e:
        errors.append(f"evidence check failed: {e}")
    return {"mode": "offline", "ok": not errors, "errors": errors, "checks": checks}

# ---------- lab / compare ----------
def _lab_queries(start: int, end: int) -> dict[str, str]:
    return {
        "raw_by_type": f"search index=linux sourcetype=linux_audit earliest={start} latest={end} | fillnull value=\"__MISSING__\" type | stats count by type | sort type",
        "dm_by_type": f"| datamodel Linux_Auditd_Compat Auditd search | fillnull value=\"__MISSING__\" Auditd.type | stats count by Auditd.type | sort Auditd.type",
        "tfalse_by_type": f"| tstats summariesonly=false count from datamodel=Linux_Auditd_Compat.Auditd by Auditd.type | fillnull value=\"__MISSING__\" Auditd.type | sort Auditd.type",
        "ttrue_by_type": f"| tstats summariesonly=true count from datamodel=Linux_Auditd_Compat.Auditd by Auditd.type | fillnull value=\"__MISSING__\" Auditd.type | sort Auditd.type",
        "raw_fields": f"search index=linux sourcetype=linux_audit earliest={start} latest={end} | stats count count(type) count(audit_type) count(audit_event_key) count(execve_command) count(proctitle) count(comm) count(exe) count(syscall) count(uid) count(audit_id) count(audit_event_id)",
        "dm_fields": f"| datamodel Linux_Auditd_Compat Auditd search | stats count count(Auditd.type) count(Auditd.audit_type) count(Auditd.audit_event_key) count(Auditd.execve_command) count(Auditd.proctitle) count(Auditd.comm) count(Auditd.exe) count(Auditd.syscall) count(Auditd.uid) count(Auditd.audit_id) count(Auditd.audit_event_id)",
        "tfalse_fields": f"| tstats summariesonly=false count count(Auditd.type) count(Auditd.audit_type) count(Auditd.audit_event_key) count(Auditd.execve_command) count(Auditd.proctitle) count(Auditd.comm) count(Auditd.exe) count(Auditd.syscall) count(Auditd.uid) count(Auditd.audit_id) count(Auditd.audit_event_id) from datamodel=Linux_Auditd_Compat.Auditd",
        "ttrue_fields": f"| tstats summariesonly=true count count(Auditd.type) count(Auditd.audit_type) count(Auditd.audit_event_key) count(Auditd.execve_command) count(Auditd.proctitle) count(Auditd.comm) count(Auditd.exe) count(Auditd.syscall) count(Auditd.uid) count(Auditd.audit_id) count(Auditd.audit_event_id) from datamodel=Linux_Auditd_Compat.Auditd",
        "raw_key_format": f"search index=linux sourcetype=linux_audit earliest={start} latest={end} | stats count count(eval(isnull(audit_event_key) OR NOT match(audit_event_key,\"^\\\\d+(?:\\\\.\\\\d+)?:\\\\d+$\"))) as malformed_key count(eval(isnull(audit_type))) as null_atype count(eval(audit_type!=type)) as atype_ne_type count(eval(audit_type=type)) as atype_eq_type count(eval(isnull(audit_event_id))) as null_eid count(eval(isnull(audit_id))) as null_id",
        "exec_semantics": f"search index=linux sourcetype=linux_audit earliest={start} latest={end} | stats count(eval(type=\"EXECVE\" AND isnotnull(execve_command))) as execve_present count(eval(type=\"EXECVE\" AND isnull(execve_command))) as execve_missing count(eval(type!=\"EXECVE\" AND isnotnull(execve_command))) as execve_extra count(eval(type=\"PROCTITLE\" AND isnotnull(proctitle))) as title_present count(eval(type=\"PROCTITLE\" AND isnull(proctitle))) as title_missing count(eval(type!=\"PROCTITLE\" AND isnotnull(proctitle))) as title_extra",
        "raw_null_fields": f"search index=linux sourcetype=linux_audit earliest={start} latest={end} | stats count(eval(isnull(type))) as null_type count(eval(type=\"\")) as blank_type count(eval(isnull(audit_event_key))) as null_key count(eval(execve_command=\"\")) as blank_exec count(eval(proctitle=\"\")) as blank_title",
    }

def _lab_checks(client: SplunkClient, start: int, end: int, timeout: int) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    info: dict[str, Any] = {"interval": {"earliest": start, "latest": end, "closed": True}}
    # server info and model metadata via REST GET
    try:
        si = client.get_json("/services/server/info?output_mode=json")
        c = si["entry"][0]["content"]
        info["server_info"] = {k: c.get(k) for k in ("version","build","os_name","os_version","cpu_arch","numberOfCores","physicalMemoryMB","serverName","licenseState")}
    except Exception as e:
        errors.append(f"server info failed: {e}")
    try:
        mi = client.get_json("/servicesNS/-/search/data/models/Linux_Auditd_Compat?output_mode=json")
        c = mi["entry"][0]["content"]
        model_obj = json.loads(c["eai:data"])
        info["model"] = {
            "modelName": model_obj.get("modelName"),
            "displayName": model_obj.get("displayName"),
            "objects": len(model_obj.get("objects", [])),
            "fields": [f.get("fieldName") for f in model_obj.get("objects", [{}])[0].get("fields", [])],
            "acceleration": c.get("acceleration"),
            "cron": c.get("acceleration.cron_schedule"),
            "earliest": c.get("acceleration.earliest_time"),
            "max_concurrent": c.get("acceleration.max_concurrent"),
            "allow_old_summaries": c.get("acceleration.allow_old_summaries"),
        }
        if info["model"]["modelName"] != "Linux_Auditd_Compat":
            errors.append("actual model is not Linux_Auditd_Compat")
        if "audit_event_key" not in info["model"]["fields"] or "execve_command" not in info["model"]["fields"]:
            errors.append("model missing expected derived fields")
        if str(info["model"]["acceleration"]).lower() != "true":
            errors.append("model acceleration is disabled unexpectedly")
    except Exception as e:
        errors.append(f"model metadata failed: {e}")
    # optional license/usage check
    try:
        li = client.get_json("/services/licenser/usage?output_mode=json")
        lc = li["entry"][0]["content"]
        info["license_usage"] = {"used_bytes": lc.get("peers_usage_bytes") or lc.get("slaves_usage_bytes"), "quota_bytes": lc.get("quota")}
        if info["license_usage"]["quota_bytes"]:
            info["license_usage"]["pct"] = round(100.0 * (info["license_usage"]["used_bytes"] or 0) / info["license_usage"]["quota_bytes"], 4)
    except Exception as e:
        info["license_usage_error"] = str(e)
    # searches
    qs = _lab_queries(start, end)
    data: dict[str, list[list[str]]] = {}
    for name, spl in qs.items():
        try:
            data[name] = client.export(spl, start, end, timeout=timeout)
        except Exception as e:
            errors.append(f"query {name} failed: {e}")
    info["query_counts"] = {k: len(v)-1 if v else 0 for k, v in data.items()}
    # summaries
    try:
        raw_type = grid_to_map(data["raw_by_type"])
        dm_type = grid_to_map(data["dm_by_type"])
        tf_type = grid_to_map(data["tfalse_by_type"])
        tt_type = grid_to_map(data["ttrue_by_type"])
        raw_total = sum(raw_type.values())
        info["type_counts"] = {
            "raw_total": raw_total,
            "raw": {k[0]: v for k, v in raw_type.items()},
            "dm_total": sum(dm_type.values()),
            "tstats_false_total": sum(tf_type.values()),
            "tstats_true_total": sum(tt_type.values()),
        }
        if raw_total == 0:
            errors.append("fixed interval has zero raw events; interval is unsuitable")
        for label, m in (("dm_by_type", dm_type), ("tfalse_by_type", tf_type), ("ttrue_by_type", tt_type)):
            if m != raw_type:
                errors.append(f"type distribution mismatch raw vs {label}")
        # fields
        def one_row_map(rows):
            h, d = parse_rows(rows)
            return {h[i]: d[0][i] for i in range(len(h))} if h and d else {}
        rfm = one_row_map(data["raw_fields"])
        dfm = one_row_map(data["dm_fields"])
        tffm = one_row_map(data["tfalse_fields"])
        ttrm = one_row_map(data["ttrue_fields"])
        info["field_maps"] = {"raw": rfm, "dm": dfm, "tstats_false": tffm, "tstats_true": ttrm}
        def norm_fields(d):
            return {k.replace("Auditd.", ""): v for k, v in d.items()}
        rfm_n, dfm_n, tffm_n, ttrm_n = map(norm_fields, (rfm, dfm, tffm, ttrm))
        if rfm_n != dfm_n or rfm_n != tffm_n or rfm_n != ttrm_n:
            errors.append("field coverage counts mismatch across raw/dm/tstats")
        info["key_format"] = one_row_map(data["raw_key_format"])
        if info["key_format"].get("malformed_key") not in ("0", 0) or info["key_format"].get("null_atype") not in ("0", 0) or info["key_format"].get("atype_ne_type") not in ("0", 0):
            errors.append("audit_event_key/audit_type validation found malformed or missing values")
        info["exec_semantics"] = one_row_map(data["exec_semantics"])
        for key in ("execve_missing","execve_extra","title_missing","title_extra"):
            if info["exec_semantics"].get(key) not in ("0", 0):
                errors.append(f"extraction semantic check failed: {key}={info['exec_semantics'].get(key)}")
        info["null_fields"] = one_row_map(data["raw_null_fields"])
    except Exception as e:
        errors.append(f"summary comparison failed: {e}")
    return info, errors

def _identity_maps(client: SplunkClient, start: int, end: int, timeout: int) -> tuple[dict[str, dict[tuple, int]], dict[str, str], list[str]]:
    errors: list[str] = []
    queries = {
        "raw": f"search index=linux sourcetype=linux_audit earliest={start} latest={end} | fillnull value=\"-\" host audit_event_key type | stats count as c by host audit_event_key type | sort 0 host audit_event_key type",
        "dm": f"| datamodel Linux_Auditd_Compat Auditd search | fillnull value=\"-\" host Auditd.audit_event_key Auditd.type | stats count as c by host Auditd.audit_event_key Auditd.type | sort 0 host Auditd.audit_event_key Auditd.type",
        "tstats_false": f"| tstats summariesonly=false count from datamodel=Linux_Auditd_Compat.Auditd by host Auditd.audit_event_key Auditd.type | fillnull value=\"-\" host Auditd.audit_event_key Auditd.type | stats sum(count) as c by host Auditd.audit_event_key Auditd.type | sort 0 host Auditd.audit_event_key Auditd.type",
        "tstats_true": f"| tstats summariesonly=true count from datamodel=Linux_Auditd_Compat.Auditd by host Auditd.audit_event_key Auditd.type | fillnull value=\"-\" host Auditd.audit_event_key Auditd.type | stats sum(count) as c by host Auditd.audit_event_key Auditd.type | sort 0 host Auditd.audit_event_key Auditd.type",
    }
    maps: dict[str, dict[tuple, int]] = {}
    digests: dict[str, str] = {}
    for name, spl in queries.items():
        try:
            rows = client.export(spl, start, end, timeout=timeout)
            h, d = parse_rows(rows)
            m: dict[tuple, int] = {}
            for r in d:
                if len(r) < 4: continue
                k = (r[0], r[1], r[2])
                m[k] = m.get(k, 0) + int(float(r[3]))
            maps[name] = m
            digests[name] = hashlib.sha256(json.dumps(sorted(m.items())).encode()).hexdigest()
        except Exception as e:
            errors.append(f"identity query {name} failed: {e}")
    return maps, digests, errors

def run_lab(args) -> dict[str, Any]:
    if not args.lab_opt_in:
        raise GateError("lab mode requires explicit --lab-opt-in")
    start, end = parse_time(args.start), parse_time(args.end)
    if end <= start:
        raise GateError("--end must be after --start")
    client = _client_from_args(args)
    checks, errors = _lab_checks(client, start, end, args.timeout)
    result = {"mode": "lab", "ok": not errors, "errors": errors, "checks": checks}
    return result

def run_compare(args) -> dict[str, Any]:
    if not args.lab_opt_in:
        raise GateError("compare mode requires explicit --lab-opt-in")
    start, end = parse_time(args.start), parse_time(args.end)
    if end <= start:
        raise GateError("--end must be after --start")
    client = _client_from_args(args)
    checks, errors = _lab_checks(client, start, end, args.timeout)
    maps, digests, ierr = _identity_maps(client, start, end, args.timeout)
    errors.extend(ierr)
    comparison: dict[str, Any] = {}
    if "raw" in maps:
        base = maps["raw"]
        comparison["raw_identity_groups"] = len(base)
        comparison["raw_total_records"] = sum(base.values())
        comparison["multiplicity_groups"] = sum(1 for v in base.values() if v > 1)
        for n in ("dm", "tstats_false", "tstats_true"):
            if n in maps:
                d = maps[n]
                missing = set(base) - set(d)
                extra = set(d) - set(base)
                diff = sum(1 for k in set(base) & set(d) if base[k] != d[k])
                comparison[f"raw_vs_{n}"] = {"missing": len(missing), "extra": len(extra), "count_diff": diff, "groups": len(d), "total": sum(d.values())}
                if missing or extra or diff:
                    errors.append(f"identity mismatch raw vs {n}: missing={len(missing)} extra={len(extra)} diff={diff}")
    results = {"mode": "compare", "ok": not errors, "errors": errors, "checks": checks, "identity": {"digests": digests, "comparison": comparison}}
    return results

def _client_from_args(args) -> SplunkClient:
    user = args.username or os.environ.get("SPLUNK_USER")
    password = args.password or os.environ.get("SPLUNK_PASSWORD")
    if not user or not password:
        raise GateError("provide SPLUNK_USER and SPLUNK_PASSWORD (or --username/--password); secrets are not persisted")
    return SplunkClient(args.server, user, password, ca_cert=args.ca_cert, resolve=args.resolve,
                        allow_insecure=args.allow_insecure, timeout=args.timeout)

# ---------- report mode ----------
def run_report(args) -> dict[str, Any]:
    report_path = Path(args.report_json) if args.report_json else EVIDENCE / "last-lab-result.json"
    blockers: list[str] = []
    info: dict[str, Any] = {}
    if report_path.exists():
        try:
            info["last_run"] = json.load(open(report_path, encoding="utf-8"))
            if not info["last_run"].get("ok"):
                blockers.append("last lab/compare run reported not ok")
        except Exception as e:
            blockers.append(f"cannot read last run JSON: {e}")
    else:
        blockers.append(f"no last lab/compare result at {report_path}")
    cov_path = EVIDENCE / "coverage-summary.json"
    if cov_path.exists():
        cov = json.load(open(cov_path, encoding="utf-8"))
        info["coverage"] = cov
        if cov.get("direct_linux_auditd_rules") != 72:
            blockers.append("direct rule coverage count is not 72")
        if cov.get("rules_with_live_positive_branch_test", 0) < cov.get("direct_linux_auditd_rules", 72):
            blockers.append("not all direct rule branches have constructed positive fixtures/tests")
        if cov.get("indirect_cross_source_rules", 0):
            blockers.append("indirect cross-source risk rule dependency unresolved")
        missing_raw = cov.get("raw_audit_fields_missing_from_model") or []
        if missing_raw:
            blockers.append(f"raw audit field(s) referenced by direct rules absent from model: {','.join(missing_raw)} (affected rules: {cov.get('rules_with_raw_model_fields_missing')})")
    else:
        blockers.append("coverage-summary.json missing")
    # offline fixture gate
    off = run_offline(argparse.Namespace())
    info["offline"] = {"ok": off.get("ok"), "errors": off.get("errors"), "fixtures_passed": off.get("checks",{}).get("fixtures",{}).get("passed"), "fixtures_total": off.get("checks",{}).get("fixtures",{}).get("total")}
    if not off.get("ok"):
        for e in off.get("errors", []):
            blockers.append("offline validation: " + e)

    ok = not blockers
    return {"mode": "report", "ok": ok, "readiness": "READY" if ok else "NOT READY", "blockers": blockers, "info": info}

# ---------- CLI ----------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", required=True, choices=["offline","lab","compare","report"])
    ap.add_argument("--lab-opt-in", action="store_true", help="explicit acknowledgement that read-only lab API queries are allowed")
    ap.add_argument("--server", default="https://127.0.0.1:8089", help="Splunk management API base URL")
    ap.add_argument("--username")
    ap.add_argument("--password")
    ap.add_argument("--ca-cert", help="PEM CA file for verified TLS")
    ap.add_argument("--resolve", help="curl --resolve value, e.g. SplunkServerDefaultCert:8089:192.0.2.10")
    ap.add_argument("--allow-insecure", action="store_true", help="explicitly permit TLS verification bypass (not recommended)")
    ap.add_argument("--start", help="closed interval earliest epoch seconds or ISO-8601 UTC")
    ap.add_argument("--end", help="closed interval latest epoch seconds or ISO-8601 UTC")
    ap.add_argument("--timeout", type=int, default=60, help="per-query timeout seconds")
    ap.add_argument("--output", help="write sanitized JSON result to this path")
    ap.add_argument("--report-json", help="sanitized lab/compare JSON consumed by report mode")
    args = ap.parse_args(argv)
    try:
        if args.mode == "offline":
            res = run_offline(args)
        elif args.mode == "lab":
            res = run_lab(args)
        elif args.mode == "compare":
            res = run_compare(args)
        else:
            res = run_report(args)
    except GateError as e:
        res = {"mode": args.mode, "ok": False, "errors": [str(e)]}
    if args.output and args.mode in ("offline","lab","compare"):
        outp = Path(args.output)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # compact output (never dump credentials/raw events)
    if args.mode == "offline":
        print(json.dumps({"mode": res["mode"], "ok": res["ok"], "errors": res["errors"],
                          "fixtures": res.get("checks",{}).get("fixtures",{}).get("passed"),
                          "total_fixtures": res.get("checks",{}).get("fixtures",{}).get("total")}, indent=2))
    elif args.mode in ("lab","compare"):
        print(json.dumps({"mode": res["mode"], "ok": res["ok"], "errors": res["errors"]}, indent=2))
        if res.get("identity"):
            print("identity:", json.dumps(res["identity"].get("comparison", {}), sort_keys=True))
    else:
        print(json.dumps({"mode": res["mode"], "ok": res["ok"], "readiness": res.get("readiness"), "blockers": res.get("blockers")}, indent=2))
    # nonzero on unmet gates: offline/lab/compare must be ok; report must be READY
    return 0 if res.get("ok") else 1

if __name__ == "__main__":
    sys.exit(main())
