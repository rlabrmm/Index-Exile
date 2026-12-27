#!/usr/bin/env python3
"""Bounded, read-only Splunk REST verification for the Auditbeat/CIM study.

No saved-search execution, no alert actions, no proprietary SPL, no credentials
written to disk. TLS is verified by default; insecure fallback is not supported.
Exit codes: 0=all requested checks passed, 1=assertion/check failure, 2=blocked/incomplete.
"""
from __future__ import annotations
import argparse, base64, getpass, json, ssl, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

IDX = "index=linux sourcetype=ixe:auditbeat"
PROC_ZERO = ["parent_process_exec","parent_process_guid","parent_process_path","process_guid","process_hash","process_integrity_level"]
FS_ZERO = ["file_access_time","file_create_time","image","process_guid","process_id","tag"]
PROC_BY_MIN = ("Processes.action Processes.dest Processes.process Processes.process_exec "
               "Processes.process_id Processes.process_name Processes.process_path Processes.user")
PROC_BY_FULL = PROC_BY_MIN + (
    " Processes.original_file_name Processes.parent_process Processes.parent_process_exec"
    " Processes.parent_process_guid Processes.parent_process_id Processes.parent_process_name"
    " Processes.parent_process_path Processes.process_guid Processes.process_hash"
    " Processes.process_integrity_level Processes.user_id Processes.vendor_product")
PROC_PRED = 'Processes.process_name IN ("touch","stat","mv","sha256sum","rm","curl")'
FS_BY_MIN = "Filesystem.action Filesystem.dest Filesystem.file_path"


class SplunkClient:
    def __init__(self, base, user, password, timeout, verify=True, context=None):
        if not base.lower().startswith("https://"):
            raise ValueError("HTTPS is required (verified TLS only; no insecure fallback)")
        self.base = base.rstrip("/")
        self.cred = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.timeout = timeout
        self.ctx = context or ssl.create_default_context()
        if not verify:
            raise ValueError("Insecure TLS is not supported by this tool")

    def export(self, spl, start, end):
        data = {"search": spl, "earliest_time": str(start), "latest_time": str(end),
                "output_mode": "json", "preview": "false"}
        req = urllib.request.Request(self.base + "/services/search/jobs/export",
            data=urllib.parse.urlencode(data).encode(), headers={"Authorization":"Basic "+self.cred})
        try:
            raw = urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout).read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"HTTP {exc.code}: {body}") from exc
        rows = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if "messages" in obj and obj["messages"]:
                bad = [m for m in obj["messages"] if m.get("type") in ("FATAL","ERROR")]
                if bad:
                    raise RuntimeError("Splunk API error: " + json.dumps(bad)[:300])
            if "result" in obj:
                rows.append(obj["result"])
        # if the response was JSON but had no result rows and no explicit empty stats, treat as incomplete
        if not rows and raw.strip() and '"result"' not in raw:
            # could be messages-only success; caller validates completeness
            pass
        return rows


def one(rows, required=True):
    if rows:
        return rows[0]
    if required:
        raise RuntimeError("missing result row (incomplete/empty response)")
    return {}


def int_field(row, key):
    if key not in row:
        raise RuntimeError(f"missing field {key} in result")
    return int(row[key])


def build_probes(start, end):
    s = f"search {IDX}"
    w = f"where sourcetype=ixe:auditbeat"
    return [
        ("preflight_raw", f"{s} earliest={start} latest={end} | stats count as raw", "count", None),
        ("main_index_leakage", f"search index=main sourcetype=ixe:auditbeat earliest={start} latest={end} | stats count as count", "count_zero", None),
        ("processes_false", f"| tstats summariesonly=false count from datamodel=Endpoint.Processes {w} | stats sum(count) as events", "count", None),
        ("processes_true", f"| tstats summariesonly=true count from datamodel=Endpoint.Processes {w} | stats sum(count) as events", "count", None),
        ("filesystem_false", f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem {w} | stats sum(count) as events", "count", None),
        ("filesystem_true", f"| tstats summariesonly=true count from datamodel=Endpoint.Filesystem {w} | stats sum(count) as events", "count", None),
        ("minimal_by_control", f"| tstats summariesonly=false count from datamodel=Endpoint.Processes {w} {PROC_PRED} by {PROC_BY_MIN} | stats count as groups sum(count) as events", "groups_positive", None),
        ("full_by_zero_control", f"| tstats summariesonly=false count from datamodel=Endpoint.Processes {w} {PROC_PRED} by {PROC_BY_FULL} | stats count as groups", "groups_zero", None),
    ] + [
        (f"isolated_proc_zero_by.{f}", f"| tstats summariesonly=false count from datamodel=Endpoint.Processes {w} {PROC_PRED} by {PROC_BY_MIN} Processes.{f} | stats count as groups", "groups_zero", None)
        for f in PROC_ZERO
    ] + [
        (f"isolated_fs_zero_by.{f}", f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem {w} Filesystem.file_path=* by {FS_BY_MIN} Filesystem.{f} | stats count as groups", "groups_zero", None)
        for f in FS_ZERO
    ] + [
        ("non_unknown.Processes.parent_process_name", f"| tstats summariesonly=false count from datamodel=Endpoint.Processes {w} Processes.parent_process_name=* AND Processes.parent_process_name!=\"unknown\" | stats sum(count) as count", "count_zero", None),
        ("non_unknown.Processes.original_file_name", f"| tstats summariesonly=false count from datamodel=Endpoint.Processes {w} Processes.original_file_name=* AND Processes.original_file_name!=\"unknown\" | stats sum(count) as count", "count_zero", None),
        ("non_unknown.Filesystem.user", f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem {w} Filesystem.user=* AND Filesystem.user!=\"unknown\" | stats sum(count) as count", "count_zero", None),
        ("non_unknown.Filesystem.file_name", f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem {w} Filesystem.file_name=* AND Filesystem.file_name!=\"unknown\" | stats sum(count) as count", "count", None),
        ("non_unknown.Filesystem.file_hash", f"| tstats summariesonly=false count from datamodel=Endpoint.Filesystem {w} Filesystem.file_hash=* AND Filesystem.file_hash!=\"unknown\" | stats sum(count) as count", "count", None),
        ("other_source_control.auditd", f"search index=linux sourcetype=auditd earliest={start} latest={end} | stats count as count", "count", "control_only"),
    ]


def check_row(name, row, kind):
    if kind == "count_zero":
        v = int_field(row, "count" if "count" in row else ("events" if "events" in row else "groups"))
        return (v == 0, f"{name} expected 0 got {v}")
    if kind == "groups_zero":
        v = int_field(row, "groups")
        return (v == 0, f"{name} expected 0 groups got {v}")
    if kind == "groups_positive":
        g = int_field(row, "groups")
        e = int_field(row, "events") if "events" in row else g
        return (g > 0 and e > 0, f"{name} expected positive groups/events got groups={g} events={e}")
    if kind == "count":
        key = "raw" if "raw" in row else ("events" if "events" in row else ("count" if "count" in row else "groups"))
        v = int_field(row, key)
        return (v >= 0, f"{name} missing/non-numeric")
    return (False, f"unknown check kind {kind}")


def run_checks(client, start, end, max_events, expect_path=None):
    report = {"window":{"start":start,"end":end},"scope":{"index":"linux","sourcetype":"ixe:auditbeat"},"probes":{}, "assertions":[]}
    probes = build_probes(start, end)
    # preflight first
    pre_name, pre_spl, pre_kind, _ = probes[0]
    pre_rows = client.export(pre_spl, start, end)
    pre_row = one(pre_rows)
    report["probes"][pre_name] = pre_row
    raw = int_field(pre_row, "raw")
    ok, msg = (raw > 0, f"preflight raw must be > 0 (got {raw})")
    report["assertions"].append({"name":"preflight_positive","ok":ok,"detail":msg})
    if not ok:
        return report, 2
    if raw > max_events:
        report["assertions"].append({"name":"preflight_cap","ok":False,"detail":f"raw {raw} > max_events {max_events}"})
        return report, 2
    for name, spl, kind, tag in probes[1:]:
        rows = client.export(spl, start, end)
        row = one(rows)
        report["probes"][name] = row
        if tag == "control_only":
            # do not fail the run if separate-source control is absent; record it
            key = "count" if "count" in row else list(row.keys())[0]
            report["assertions"].append({"name":name,"ok":True,"detail":f"control_only value={row.get(key)}"})
            continue
        ok, msg = check_row(name, row, kind)
        report["assertions"].append({"name":name,"ok":ok,"detail":msg})
        # positive-control zero means broken scope/baseline
        if name == "minimal_by_control" and not ok:
            report["assertions"].append({"name":"baseline_broken","ok":False,"detail":"positive control empty; scope/baseline invalid"})
    # cross-check: false/true summaries should agree when both present
    try:
        pf = int_field(report["probes"]["processes_false"], "events")
        pt = int_field(report["probes"]["processes_true"], "events")
        ff = int_field(report["probes"]["filesystem_false"], "events")
        ft = int_field(report["probes"]["filesystem_true"], "events")
        agree = (pf == pt and ff == ft)
        report["assertions"].append({"name":"summary_modes_agree","ok":agree,"detail":f"proc {pf}/{pt} fs {ff}/{ft}"})
    except Exception as e:
        report["assertions"].append({"name":"summary_modes_agree","ok":False,"detail":f"incomplete summary probes: {e}"})
    # optional expected assertions (historical reproduction / acceptance)
    if expect_path:
        expect = json.loads(Path(expect_path).read_text(encoding="utf-8"))
        for name, cond in expect.items():
            row = report["probes"].get(name)
            if row is None:
                report["assertions"].append({"name":f"expect.{name}","ok":False,"detail":"missing probe"})
                continue
            ok = True; details = []
            for k, v in cond.items():
                actual = row.get(k)
                if str(actual) != str(v):
                    ok = False; details.append(f"{k} expected {v} got {actual}")
            report["assertions"].append({"name":f"expect.{name}","ok":ok,"detail":"; ".join(details) or "matched"})
    # determine exit
    failures = [a for a in report["assertions"] if not a["ok"]]
    blocked = [a for a in failures if a["name"] in {"preflight_cap","baseline_broken"}]
    report["status"] = "pass" if not failures else ("blocked" if blocked else "fail")
    return report, (0 if not failures else (2 if blocked else 1))


def self_test():
    # mock client with canned responses
    class Mock:
        def __init__(self, behavior):
            self.behavior = behavior
        def export(self, spl, start, end):
            for k, v in self.behavior.items():
                if k in spl:
                    if isinstance(v, Exception): raise v
                    return v
            return [{"raw":"0"}]
    ok_behavior = {
        "stats count as raw": [{"raw":"100"}],
        "index=main sourcetype=ixe:auditbeat": [{"count":"0"}],
        "from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat | stats sum(count) as events": [{"events":"50"}],
        "from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat | stats sum(count) as events": [{"events":"20"}],
        "stats count as groups sum(count) as events": [{"groups":"10","events":"10"}],
        "by "+PROC_BY_FULL: [{"groups":"0"}],
        "Processes.parent_process_exec | stats count as groups": [{"groups":"0"}],
        "Processes.parent_process_guid | stats count as groups": [{"groups":"0"}],
        "Processes.parent_process_path | stats count as groups": [{"groups":"0"}],
        "Processes.process_guid | stats count as groups": [{"groups":"0"}],
        "Processes.process_hash | stats count as groups": [{"groups":"0"}],
        "Processes.process_integrity_level | stats count as groups": [{"groups":"0"}],
        "Filesystem.file_access_time | stats count as groups": [{"groups":"0"}],
        "Filesystem.file_create_time | stats count as groups": [{"groups":"0"}],
        "Filesystem.image | stats count as groups": [{"groups":"0"}],
        "Filesystem.process_guid | stats count as groups": [{"groups":"0"}],
        "Filesystem.process_id | stats count as groups": [{"groups":"0"}],
        "Filesystem.tag | stats count as groups": [{"groups":"0"}],
        "parent_process_name=*": [{"count":"0"}],
        "original_file_name=*": [{"count":"0"}],
        "Filesystem.user=*": [{"count":"0"}],
        "Filesystem.file_name=*": [{"count":"5"}],
        "Filesystem.file_hash=*": [{"count":"5"}],
        "sourcetype=auditd": [{"count":"1"}],
    }
    report, code = run_checks(Mock(ok_behavior), 1, 2, 1000)
    assert code == 0 and report["status"] == "pass"

    # zero baseline
    bad = dict(ok_behavior); bad["stats count as raw"] = [{"raw":"0"}]
    report, code = run_checks(Mock(bad), 1, 2, 1000)
    assert code == 2

    # missing row / incomplete -> exception surfaced (main maps to blocked/2)
    bad = dict(ok_behavior); bad["stats count as groups sum(count) as events"] = []
    try:
        run_checks(Mock(bad), 1, 2, 1000)
        raise AssertionError("expected missing-row exception")
    except RuntimeError:
        pass

    # API error inside 200 (simulated by exception from client parser)
    bad = dict(ok_behavior); bad["index=main sourcetype=ixe:auditbeat"] = RuntimeError("Splunk API error: ...")
    try:
        run_checks(Mock(bad), 1, 2, 1000)
        raise AssertionError("expected api error")
    except RuntimeError:
        pass

    # cross-source contamination / leakage
    bad = dict(ok_behavior); bad["index=main sourcetype=ixe:auditbeat"] = [{"count":"9"}]
    report, code = run_checks(Mock(bad), 1, 2, 1000)
    assert code == 1 and any(a["name"]=="main_index_leakage" and not a["ok"] for a in report["assertions"])

    # assertion failure (wrong expected)
    expect = Path("/tmp/opencode/expect-self.json")
    expect.write_text(json.dumps({"main_index_leakage":{"count":"0"},"processes_false":{"events":"999"}}), encoding="utf-8")
    report, code = run_checks(Mock(ok_behavior), 1, 2, 1000, str(expect))
    assert code == 1

    return {"self_test":"PASS","exit_paths":[0,1,2]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://localhost:8089")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--start", type=int)
    ap.add_argument("--end", type=int)
    ap.add_argument("--window", type=int, default=900)
    ap.add_argument("--max-events", type=int, default=20000)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--expect", help="JSON file of expected probe field values (assertion mode)")
    ap.add_argument("--out", help="Write JSON report")
    ap.add_argument("--self-test", action="store_true", help="Run offline mocked failure/exit-path tests")
    args = ap.parse_args()

    if args.self_test:
        try:
            res = self_test()
            out = json.dumps(res, ensure_ascii=False)
            if args.out: Path(args.out).write_text(out+"\n", encoding="utf-8")
            print(out)
            return 0
        except Exception as e:
            msg = json.dumps({"self_test":"FAIL","error":str(e)}, ensure_ascii=False)
            if args.out: Path(args.out).write_text(msg+"\n", encoding="utf-8")
            print(msg, file=sys.stderr)
            return 1

    if (args.start is None) != (args.end is None):
        print("ERROR: --start and --end must be supplied together", file=sys.stderr); return 2
    if args.window <= 0 or args.max_events <= 0 or args.timeout <= 0:
        print("ERROR: limits must be positive", file=sys.stderr); return 2
    end = args.end if args.end is not None else int(time.time())
    start = args.start if args.start is not None else end - args.window
    if start >= end or (end-start) > 86400:
        print("ERROR: invalid or too-large window", file=sys.stderr); return 2
    if not args.base.lower().startswith("https://"):
        print("ERROR: HTTPS required; verified TLS only", file=sys.stderr); return 2
    try:
        password = getpass.getpass(f"Splunk password for {args.user}@{args.base}: ")
    except Exception as e:
        print(f"BLOCKED: cannot read credentials: {e}", file=sys.stderr); return 2
    try:
        client = SplunkClient(args.base, args.user, password, timeout=args.timeout, verify=True)
    except Exception as e:
        print(f"BLOCKED: {e}", file=sys.stderr); return 2
    try:
        report, code = run_checks(client, start, end, args.max_events, args.expect)
    except Exception as e:
        report = {"status":"blocked","error":str(e),"window":{"start":start,"end":end}}
        code = 2
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    print(f"STATUS={report.get('status')} EXIT={code}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
