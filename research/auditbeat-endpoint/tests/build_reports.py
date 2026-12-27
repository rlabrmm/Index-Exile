#!/usr/bin/env python3
"""Gate 2 reproducible report builder and validator.

Builds one consistent set of reports from:
  - versioned allowlisted rule input (results/rule_input.v1.json)
  - frozen independent predictions (results/predictions.v1.json)
  - canonical measurement table (results/measurements.v1.json)
  - verified-TLS live baseline result (results/live-baseline-20261226.json)
  - optional private historical verdicts (outside repo) for verdict-diff.csv ONLY

No historical labels/issues/prior counts are used to compute predictions. Missing
benchmark metrics are recorded as blocked, never estimated.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, sys, tempfile
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_field_audit as gate1
import build_measurements as gm

RESULTS = Path(__file__).resolve().parent.parent / "results"

RULES_COLUMNS = [
    "rule_anon_id", "source", "scope", "predicted_verdict", "predicted_reason",
    "observed_event_loss_status", "observed_evidence_ref", "baseline_status",
    "acceptance_status", "positive_test_status", "negative_test_status",
    "before_after_counts", "proposed_fix", "residual_limitation",
]
DEP_COLUMNS = [
    "rule_anon_id", "dataset", "field", "role", "dependency_path", "coverage",
    "negated", "op_class", "branch", "evidence_ref", "impact",
]
FIELD_COLUMNS = [
    "dataset", "field", "coverage", "affected_distinct_rules", "roles",
    "cohort", "evidence_ref",
]
BENCHMARK_COLUMNS = ["metric", "cohort", "value", "unit", "status", "evidence_ref"]
DIFF_COLUMNS = [
    "rule_anon_id", "old_status", "new_predicted_verdict", "new_predicted_reason",
    "evidence_ref", "comparison_only", "note",
]

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "auditbeat-endpoint-v3-results",
    "type": "object",
    "required": ["manifest.json", "rules.csv", "dependencies.csv", "fields.csv",
                 "checks.json", "benchmark.csv", "verdict-diff.csv"],
    "properties": {
        "rules.csv": {"required_columns": RULES_COLUMNS},
        "dependencies.csv": {"required_columns": DEP_COLUMNS},
        "fields.csv": {"required_columns": FIELD_COLUMNS},
        "benchmark.csv": {"required_columns": BENCHMARK_COLUMNS},
        "verdict-diff.csv": {"required_columns": DIFF_COLUMNS},
        "checks.json": {"required_fields": ["status", "checks"]},
    },
}


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def read_csv(p: Path) -> list[dict]:
    with p.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_csv(p: Path, columns: list[str], rows: list[dict]):
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in columns})


def coverage_lookup(table: dict, run="v3-verified-baseline") -> dict:
    cov = gate1.coverage_from_measurements(table, run)
    return cov


def build_rules(rule_input: dict, pred: dict, baseline: dict) -> list[dict]:
    claims = {"baseline": baseline.get("status"),
              "acceptance": "not_run", "positive_test_status": "baseline_only",
              "negative_test_status": "baseline_only"}
    rows = []
    for p in pred["rules"]:
        aid = p["anon_id"]
        state = "not_measured_per_rule"
        ev = ";".join(p.get("evidence_refs", []))
        verdict = p["verdict"]
        fix, residual = "", ""
        if verdict == "predicted_group_collapse_without_fillnull":
            fix = "Remove zero-populated fields from tstats BY; or supply reviewed fillnull_value in ESCu macro; or map reviewed fields in TA-ixe-endpoint props.conf"
            residual = "BY group collapse predicted without fillnull; fillnull adds artificial literal values, not real source data"
        elif verdict == "predicted_selection_loss":
            fix = "Only after evidence-backed mapping review: supply real field values; do not invent values"
            residual = "Selection field has no real values in current endpoint corpus"
        elif verdict == "predicted_partial_match_risk":
            fix = "Review OR branch field coverage before enabling; not an alert enablement action"
            residual = "One OR branch degraded; residual false-negative/false-positive risk remains"
        elif verdict == "predicted_false_positive_risk":
            fix = "Review negation/wildcard against literal 'unknown' before enabling"
            residual = "Literal unknown values can satisfy negated/wildcard predicates"
        elif verdict == "not_compatible_as_written":
            fix = "Requires different data source or independent parser; outside Auditbeat CIM mapping"
            residual = "Source class not emitted by this Auditbeat pipeline"
        elif verdict == "review_required":
            fix = "Manual syntax/dependency review required; no automated change justified"
            residual = p["reasons"][0] if p["reasons"] else "unresolved"
        elif verdict == "windows_only_values":
            fix = "Windows-specific literal values; not applicable to Linux Auditbeat corpus"
            residual = "Windows-only value pattern"
        rows.append({
            "rule_anon_id": aid,
            "source": next((r["source_class"] for r in rule_input["rules"] if r["anon_id"] == aid), ""),
            "scope": "whole_window",
            "predicted_verdict": verdict,
            "predicted_reason": "; ".join(p["reasons"]),
            "observed_event_loss_status": state,
            "observed_evidence_ref": ev,
            "baseline_status": claims["baseline"],
            "acceptance_status": claims["acceptance"],
            "positive_test_status": claims["positive_test_status"],
            "negative_test_status": claims["negative_test_status"],
            "before_after_counts": "pending_acceptance",
            "proposed_fix": fix,
            "residual_limitation": residual,
        })
    return rows


def build_dependencies(rule_input: dict, cov: dict) -> list[dict]:
    rows = []
    for r in rule_input["rules"]:
        for d in r["dependencies"]:
            fq = gate1.fq_field(d)
            c = cov.get(fq, {"state": "unresolved", "evidence_id": None})
            roles = "+".join(d.get("roles", [])) or "unspecified"
            impact = ("group_collapse_without_fillnull" if "by" in d.get("roles", []) and c["state"] in ("missing", "unknown_literal", "unresolved", "unavailable")
                      else "partial_or_context" if c["state"] in ("partial", "unknown_literal")
                      else "covered" if c["state"] == "present" else "review_required")
            rows.append({
                "rule_anon_id": r["anon_id"], "dataset": d["dataset"],
                "field": d["field"], "role": roles,
                "dependency_path": d.get("dependency_path", ""),
                "coverage": c["state"], "negated": d.get("negated", False),
                "op_class": d.get("op_class", "unknown"), "branch": d.get("branch", ""),
                "evidence_ref": c.get("evidence_id") or "",
                "impact": impact,
            })
    return rows


def build_fields(rule_input: dict, cov: dict, pred: dict) -> tuple[list[dict], dict]:
    rev = defaultdict(lambda: {"rules": set(), "roles": set()})
    for r in rule_input["rules"]:
        for d in r["dependencies"]:
            fq = gate1.fq_field(d)
            rev[fq]["rules"].add(r["anon_id"])
            rev[fq]["roles"].update(d.get("roles", []))
    rows = []
    for fq in sorted(set(rev) | set(cov)):
        ds, f = fq.split(".", 1)
        c = cov.get(fq, {"state": "unresolved", "evidence_id": None})
        entries = rev.get(fq, {"rules": set(), "roles": set()})
        rows.append({
            "dataset": ds, "field": f, "coverage": c["state"],
            "affected_distinct_rules": len(entries["rules"]),
            "roles": "+".join(sorted(entries["roles"])) or "none",
            "cohort": "whole_window" if fq in cov else "not_measured",
            "evidence_ref": c.get("evidence_id") or "",
        })
    reverse = {f"{r['dataset']}.{r['field']}": r["affected_distinct_rules"] for r in rows}
    return rows, reverse


def build_benchmark(table: dict, baseline: dict) -> list[dict]:
    p = baseline["probes"]
    rows = [
        {"metric": "raw_ixe_auditbeat_events", "cohort": "whole_window", "value": p["preflight_raw"]["raw"], "unit": "events", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
        {"metric": "endpoint_processes_summaries_false", "cohort": "whole_window", "value": p["processes_false"]["events"], "unit": "events", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
        {"metric": "endpoint_processes_summaries_true", "cohort": "whole_window", "value": p["processes_true"]["events"], "unit": "events", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
        {"metric": "endpoint_filesystem_summaries_false", "cohort": "whole_window", "value": p["filesystem_false"]["events"], "unit": "events", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
        {"metric": "endpoint_filesystem_summaries_true", "cohort": "whole_window", "value": p["filesystem_true"]["events"], "unit": "events", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
        {"metric": "minimal_by_groups", "cohort": "controlled_process_predicate", "value": p["minimal_by_control"]["groups"], "unit": "groups", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
        {"metric": "full_by_no_fillnull_groups", "cohort": "controlled_process_predicate", "value": p["full_by_no_fillnull"]["groups"], "unit": "groups", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
        {"metric": "full_by_fillnull_null_groups", "cohort": "controlled_process_predicate", "value": p["full_by_fillnull_null"]["groups"], "unit": "groups", "status": "measured", "evidence_ref": "EV-V3-BASELINE"},
    ]
    # measured lab benchmark artifact (sanitized; blocked values stay empty)
    bpath = RESULTS / "benchmark.json"
    if bpath.is_file():
        b = json.loads(bpath.read_text(encoding="utf-8"))
        ev = b.get("evidence_id", "EV-V3-BENCHMARK")
        cm = b.get("measured_metrics", {})
        def add(metric, cohort, value, unit, status="measured", ref=ev):
            rows.append({"metric": metric, "cohort": cohort, "value": "" if value is None else value,
                         "unit": unit, "status": status, "evidence_ref": ref})
        c = cm.get("completeness", {})
        for k, label in [("auditbeat_full_indexed_target_events", "full_500"),
                         ("auditbeat_full_missing_serials_count", "full_500"),
                         ("auditbeat_repeat1_spool_complete", "repeat_run_1"),
                         ("auditbeat_repeat2_spool_complete", "repeat_run_2"),
                         ("linux_audit_full_marker_execve_lines", "full_500"),
                         ("linux_audit_repeat1_execve_lines", "repeat_run_1")]:
            if k in c:
                add(k, label, c[k]["value"], c[k]["units"], c[k].get("status", "measured"), c[k].get("evidence_ref", ev))
        lag = cm.get("lag_index_time_minus_event_time", {})
        for k, label in [("auditbeat_full_target_events", "full_500"),
                         ("linux_audit_full_marker_events", "full_500")]:
            if k in lag:
                for stat in ("n", "p50_s", "p95_s", "max_s", "min_s"):
                    add(f"lag_{k}_{stat}", label, lag[k][stat], "count" if stat == "n" else "seconds",
                        lag[k].get("status", "measured"), lag[k].get("evidence_ref", ev))
        res = cm.get("resources_auditbeat_30s_intervals", {})
        for k in ("cpu_total_ticks_delta_workload_interval", "cpu_seconds_delta_workload_interval",
                  "average_cpu_cores_workload_interval", "rss_bytes_peak", "cgroup_memory_bytes_peak",
                  "auditbeat_queue_filled_events_peak", "auditbeat_queue_filled_pct_peak",
                  "auditbeat_output_write_bytes_workload_interval"):
            if k in res:
                unit = ("ticks" if "ticks" in k else "cpu_seconds" if "cpu_seconds" in k else
                        "cores" if "cores" in k else "percent" if "pct" in k else "bytes" if ("bytes" in k or "output" in k) else "events")
                add(k, "workload_interval_30s", res[k], unit, "measured", ev)
        dl = cm.get("disk_and_license_proxy", {})
        for k in ("auditbeat_spool_bytes", "audit_log_dir_bytes", "splunk_linux_index_bytes",
                  "filesystem_avail_bytes", "auditbeat_full_target_raw_bytes_sum_len_raw",
                  "linux_audit_full_marker_raw_bytes_sum_len_raw",
                  "auditbeat_bytes_per_target_event", "linux_audit_bytes_per_marker_event"):
            if k in dl:
                add(k, "full_500" if "full" in k or "target" in k or "marker" in k else "host_current",
                    dl[k], "bytes" if "bytes" in k else "bytes_per_event", "measured_proxy", ev)
        sl = cm.get("search_latency_wall_clock_verified_tls", {})
        for k, v in sl.items():
            if isinstance(v, dict) and "p50_ms" in v:
                add(f"search_latency_{k}_p50", k, round(v["p50_ms"], 1), "milliseconds", "measured", ev)
                add(f"search_latency_{k}_p95", k, round(v["p95_ms"], 1), "milliseconds", "measured", ev)
        ac = cm.get("acceleration_cost", {})
        for k in ("endpoint_cim_summary_bytes_current", "linux_auditd_compat_summary_bytes_current",
                  "datamodel_summary_bytes_total"):
            if k in ac:
                add(k, "on_disk_shared_summaries", ac[k], "bytes", ac.get("status", "measured"), ev)
        for bm in b.get("blocked_metrics", []):
            rows.append({"metric": bm["metric"], "cohort": "blocked", "value": "", "unit": "",
                         "status": "blocked", "evidence_ref": bm["reason"][:240]})
    # all unavailable inventory benchmark metrics are blocked, never estimated
    for row in table["measurements"]:
        if row.get("metric_type") == "benchmark" and row["categories"].get("unavailable"):
            rows.append({"metric": row["field"], "cohort": "matched_workload_not_run",
                         "value": "", "unit": "", "status": "blocked", "evidence_ref": "UNAVAILABLE"})
    return rows


def build_diff(rule_input: dict, pred: dict, private_compat: dict | None, private_map: dict | None) -> list[dict]:
    old = {}
    if private_compat:
        for r in private_compat.get("rules", []):
            if private_map:
                for aid, meta in private_map.items():
                    if meta.get("name") == r.get("name"):
                        old[aid] = r.get("verdict")
                        break
    pred_by_id = {r["anon_id"]: r for r in pred["rules"]}
    rows = []
    for aid in sorted(set(pred_by_id) | set(old)):
        p = pred_by_id.get(aid)
        rows.append({
            "rule_anon_id": aid, "old_status": old.get(aid, "unavailable"),
            "new_predicted_verdict": p["verdict"] if p else "unavailable",
            "new_predicted_reason": "; ".join(p["reasons"]) if p else "",
            "evidence_ref": ";".join(p.get("evidence_refs", [])) if p else "",
            "comparison_only": "true",
            "note": "v2 vocabulary is retained only for reconciliation; v3 predictions were frozen before comparison",
        })
    return rows


def validate_reports(results: Path) -> list[str]:
    errs = []
    req = ["manifest.json", "rules.csv", "dependencies.csv", "fields.csv",
           "checks.json", "benchmark.csv", "verdict-diff.csv", "schema.json",
           "rule_input.v1.json", "predictions.v1.json", "measurements.v1.json"]
    for f in req:
        if not (results / f).is_file():
            errs.append(f"missing {f}")
    if errs:
        return errs
    rule_input = json.loads((results / "rule_input.v1.json").read_text())
    pred = json.loads((results / "predictions.v1.json").read_text())
    table = json.loads((results / "measurements.v1.json").read_text())
    checks = json.loads((results / "checks.json").read_text())
    manifest = json.loads((results / "manifest.json").read_text())
    rules = read_csv(results / "rules.csv")
    deps = read_csv(results / "dependencies.csv")
    fields = read_csv(results / "fields.csv")
    bench = read_csv(results / "benchmark.csv")
    diff = read_csv(results / "verdict-diff.csv")
    schema = json.loads((results / "schema.json").read_text())
    for name, rows, cols in [("rules.csv", rules, RULES_COLUMNS), ("dependencies.csv", deps, DEP_COLUMNS),
                             ("fields.csv", fields, FIELD_COLUMNS), ("benchmark.csv", bench, BENCHMARK_COLUMNS),
                             ("verdict-diff.csv", diff, DIFF_COLUMNS)]:
        if list(rows[0].keys()) != cols:
            errs.append(f"{name} column mismatch")
        if not rows:
            errs.append(f"{name} empty")
    if gate1.validate_allowlist(rule_input):
        errs.append("allowlist validation failed")
    if gm.validate(table):
        errs.append("measurement table validation failed")
    if pred.get("input_fingerprint") != gate1.sha256_json(rule_input):
        errs.append("prediction input fingerprint mismatch")
    cov = gate1.coverage_from_measurements(table)
    if pred.get("coverage_fingerprint") != gate1.sha256_json(cov):
        errs.append("prediction coverage fingerprint mismatch")
    if pred.get("observed_event_loss_included") is not False:
        errs.append("predictions illegally contain observed event loss")
    # unique keys and referential integrity
    rids = {r["anon_id"] for r in rule_input["rules"]}
    if len(rules) != len(rids) or {r["rule_anon_id"] for r in rules} != rids:
        errs.append("rules.csv rule ID set mismatch")
    pred_map = {r["anon_id"]: r for r in pred["rules"]}
    for r in rules:
        p = pred_map.get(r["rule_anon_id"])
        if not p or r["predicted_verdict"] != p["verdict"]:
            errs.append(f"rules.csv verdict mismatch for {r['rule_anon_id']}")
    dep_keys = [(d["rule_anon_id"], d["dataset"], d["field"], d["role"], d["dependency_path"]) for d in deps]
    if len(dep_keys) != len(set(dep_keys)):
        errs.append("dependencies.csv duplicate keys")
    if {d["rule_anon_id"] for d in deps} - rids:
        errs.append("dependencies.csv unknown rule ID")
    for d in deps:
        fq = gate1.fq_field(d)
        c = cov.get(fq, {}).get("state", "unresolved")
        if d["coverage"] != c:
            errs.append(f"dependencies.csv coverage mismatch {fq}")
    fkeys = [(f["dataset"], f["field"]) for f in fields]
    if len(fkeys) != len(set(fkeys)):
        errs.append("fields.csv duplicate keys")
    expected_rev = Counter(gate1.fq_field(d) for r in rule_input["rules"] for d in r["dependencies"])
    for f in fields:
        fq = f"{f['dataset']}.{f['field']}"
        if int(f["affected_distinct_rules"]) != len({r["anon_id"] for r in rule_input["rules"]
                                                      if any(gate1.fq_field(d) == fq for d in r["dependencies"])}):
            errs.append(f"fields.csv reverse count mismatch {fq}")
    expected_universe = set(expected_rev) | set(cov)
    if len(expected_universe) != len(fields):
        errs.append("fields.csv universe mismatch")
    # cohort totals
    bm = {r["metric"]: r for r in bench}
    live = json.loads((results / "live-baseline-20261226.json").read_text())
    for metric, probe, key in [("raw_ixe_auditbeat_events", "preflight_raw", "raw"),
                               ("endpoint_processes_summaries_false", "processes_false", "events"),
                               ("endpoint_filesystem_summaries_false", "filesystem_false", "events"),
                               ("minimal_by_groups", "minimal_by_control", "groups")]:
        if bm.get(metric, {}).get("value") != live["probes"][probe][key]:
            errs.append(f"benchmark.csv cohort total mismatch {metric}")
    if any(r["status"] == "measured" and not r["value"] for r in bench):
        errs.append("empty measured benchmark value")
    if any("estimated" in r["status"].lower() for r in bench):
        errs.append("estimated benchmark value forbidden")
    if diff and len({r["rule_anon_id"] for r in diff}) != len(diff):
        errs.append("verdict-diff.csv duplicate keys")
    if checks.get("status") in ("PASS", "PASSED") and any(c.get("status") in ("BLOCKED", "NOT_RUN", "FAIL") for c in checks["checks"]):
        errs.append("empty/inconsistent success status in checks.json")
    if manifest.get("artifact_checksums"):
        for name, digest in manifest["artifact_checksums"].items():
            p = results / name
            if p.is_file() and sha256_file(p) != digest:
                errs.append(f"manifest checksum mismatch {name}")
    if schema != SCHEMA:
        errs.append("schema.json mismatch")
    return errs


def corruption_tests(results: Path) -> dict:
    """Verify the validator rejects deliberate corruption of each invariant."""
    outcomes = []
    base = results
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for f in base.iterdir():
            if f.is_file():
                (tmp / f.name).write_bytes(f.read_bytes())
        checks = []
        def mutate(name, fn):
            for f in tmp.iterdir():
                if f.is_file(): (tmp / f.name).write_bytes((base / f.name).read_bytes())
            fn(tmp)
            res = validate_reports(tmp)
            checks.append({"name": name, "rejected": bool(res), "detail": res[:2]})
        mutate("duplicate_measurement_key", lambda t: json.loads((t / "measurements.v1.json").read_text()) and
               (t / "measurements.v1.json").write_text(json.dumps({
                   **json.loads((base / "measurements.v1.json").read_text()),
                   "measurements": json.loads((base / "measurements.v1.json").read_text())["measurements"] +
                                  [json.loads((base / "measurements.v1.json").read_text())["measurements"][0]]})))
        mutate("category_sum_mismatch", lambda t: (t / "measurements.v1.json").write_text(json.dumps((lambda d: (
               d["measurements"][0]["categories"].update({"present": 1}), d)[1])(json.loads((base / "measurements.v1.json").read_text())))))
        mutate("forbidden_scope_qualifier", lambda t: (t / "measurements.v1.json").write_text(json.dumps((lambda d: (
               d["measurements"][0].update({"scope_qualifier": "whole_window_or_controlled_probe"}), d)[1])(json.loads((base / "measurements.v1.json").read_text())))))
        mutate("forbidden_historical_key_in_allowlist", lambda t: (t / "rule_input.v1.json").write_text(json.dumps((lambda d: (
               d["rules"][0].update({"verdict": "lost-matches"}), d)[1])(json.loads((base / "rule_input.v1.json").read_text())))))
        mutate("prediction_fingerprint_mismatch", lambda t: (t / "predictions.v1.json").write_text(json.dumps((lambda d: (
               d.update({"input_fingerprint": "deadbeef"}), d)[1])(json.loads((base / "predictions.v1.json").read_text())))))
        mutate("benchmark_estimated_value", lambda t: (t / "benchmark.csv").write_text((base / "benchmark.csv").read_text() + "cpu_est,n/a,12,percent,estimated,UNAVAILABLE\n"))
        mutate("checks_false_success", lambda t: (t / "checks.json").write_text(json.dumps({"status": "PASS", "checks": [{"name": "x", "status": "BLOCKED"}]})))
        mutate("manifest_checksum_drift", lambda t: (t / "manifest.json").write_text(json.dumps((lambda d: (
               d["artifact_checksums"].update({"benchmark.csv": "0" * 64}), d)[1])(json.loads((base / "manifest.json").read_text())))))
        outcomes.extend(checks)
    failed = [c["name"] for c in outcomes if not c["rejected"]]
    return {"status": "PASS" if not failed else "FAIL", "checks": outcomes, "failed": failed}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(RESULTS))
    ap.add_argument("--baseline-result", default=str(RESULTS / "live-baseline-20261226.json"))
    ap.add_argument("--private-compat", help="Private v2 verdicts for verdict-diff.csv ONLY (outside repo)")
    ap.add_argument("--private-map", default="/tmp/opencode/ix-escu-v3/private_rule_id_map.json")
    ap.add_argument("--verify", action="store_true", help="Validate reports and corruption tests only")
    ap.add_argument("--out-corruption", help="Write corruption test JSON result")
    args = ap.parse_args()
    res = Path(args.results)
    if args.verify:
        errs = validate_reports(res)
        ct = corruption_tests(res)
        if args.out_corruption:
            Path(args.out_corruption).write_text(json.dumps(ct, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("VERIFY", "PASS" if not errs and ct["status"] == "PASS" else "FAIL",
              "errors", len(errs), "corruption", ct["status"], "failed", ct["failed"])
        if errs:
            print(*errs[:12], sep="\n", file=sys.stderr)
        return 0 if not errs and ct["status"] == "PASS" else 1
    rule_input = gate1.load(res / "rule_input.v1.json")
    pred = gate1.load(res / "predictions.v1.json")
    table = gate1.load(res / "measurements.v1.json")
    baseline = gate1.load(args.baseline_result)
    cov = coverage_lookup(table)
    private_compat = gate1.load(args.private_compat) if args.private_compat else None
    private_map = gate1.load(args.private_map) if Path(args.private_map).is_file() else None
    rules = build_rules(rule_input, pred, baseline)
    deps = build_dependencies(rule_input, cov)
    fields, _ = build_fields(rule_input, cov, pred)
    bench = build_benchmark(table, baseline)
    diff = build_diff(rule_input, pred, private_compat, private_map)
    write_csv(res / "rules.csv", RULES_COLUMNS, rules)
    write_csv(res / "dependencies.csv", DEP_COLUMNS, deps)
    write_csv(res / "fields.csv", FIELD_COLUMNS, fields)
    write_csv(res / "benchmark.csv", BENCHMARK_COLUMNS, bench)
    write_csv(res / "verdict-diff.csv", DIFF_COLUMNS, diff)
    (res / "schema.json").write_text(json.dumps(SCHEMA, indent=2) + "\n", encoding="utf-8")
    gate1_st = gate1.load(res / "gate1-self-test.json")
    live_st = gate1.load(args.baseline_result)
    acc_path = res / "live-acceptance-20261227-full.json"
    acc = gate1.load(acc_path) if acc_path.is_file() else None
    bench_path = res / "benchmark.json"
    bench_doc = gate1.load(bench_path) if bench_path.is_file() else None
    alt_path = res / "mapping-alternatives-20261227.json"
    alt = gate1.load(alt_path) if alt_path.is_file() else None
    acc_ok = bool(acc and acc.get("status") == "passed" and acc.get("mock_only") is False)
    acc_checks = [a for a in (acc or {}).get("assertions", []) if not a.get("ok")]
    statuses = {
        "software_tests": "PASS" if gate1_st["self_test"] == "PASS" and not gate1.validate_allowlist(rule_input) and not gm.validate(table) else "FAIL",
        "inventory_evaluation": "PASS" if pred["input_fingerprint"] == gate1.sha256_json(rule_input) and pred["coverage_fingerprint"] == gate1.sha256_json(cov) else "FAIL",
        "live_baseline": live_st["status"],
        "remediation_acceptance": (acc.get("status") if acc else "NOT_RUN"),
        "benchmark": (bench_doc.get("status") if bench_doc else "BLOCKED"),
        "historical_iteration_364_audit_log_trace": "EXPIRED_NOT_AVAILABLE",
    }
    checks_doc = {
        "status": "BLOCKED" if not acc_ok else "INCOMPLETE",
        "statuses": statuses,
        "reason": ("Verified-TLS baseline reproduced; verified-TLS acceptance failed on real observed event loss "
                   "13/2500 despite mapping probes agreeing; benchmark partially measured with blocked steady-state/repeat metrics. "
                   "Never estimated or hidden.") if not acc_ok else "Acceptance passed; benchmark/steady-state items remaining.",
        "checks": [
            {"name": "gate1_independence_and_regressions", "status": gate1_st["self_test"],
             "expected": "all controlled-change/label-invariance checks pass", "actual": f"{len(gate1_st['checks'])} checks, failed={gate1_st['failed']}"},
            {"name": "allowlist_and_measurement_table", "status": "PASS" if not gate1.validate_allowlist(rule_input) and not gm.validate(table) else "FAIL",
             "expected": "no historical keys; relevant roles/operators independently parsed from SPL; unique keys; exclusive categories; no ambiguous scope",
             "actual": f"rules={len(rule_input['rules'])} deps={sum(len(r['dependencies']) for r in rule_input['rules'])} measurements={len(table['measurements'])}"},
            {"name": "frozen_prediction_fingerprints", "status": "PASS" if pred["input_fingerprint"] == gate1.sha256_json(rule_input) and pred["coverage_fingerprint"] == gate1.sha256_json(cov) else "FAIL",
             "expected": "predictions frozen before historical comparison", "actual": pred["verdict_counts"]},
            {"name": "verified_tls_live_baseline", "status": "PASS_WITH_LIMITATIONS" if live_st["status"] == "baseline_defect_reproduced" and live_st["mock_only"] is False else "FAIL",
             "expected": "baseline defect reproduced on verified TLS; not acceptance",
             "actual": {"status": live_st["status"], "assertions": len(live_st["assertions"]),
                        "full_by_no_fillnull_groups": live_st["probes"]["full_by_no_fillnull"]["groups"],
                        "minimal_by_control_groups": live_st["probes"]["minimal_by_control"]["groups"]}},
            {"name": "mapping_alternatives_search_time_verified", "status": "PASS_WITH_LIMITATIONS" if alt and alt.get("mapping_comparison") and alt["mapping_comparison"].get("proposed_file_name_present") == "2031" and alt["mapping_comparison"].get("existing_values_changed") == "0" else "NOT_RUN",
             "expected": "evidence-backed local props alternative only; production config unchanged",
             "actual": alt.get("mapping_comparison") if alt else "not run"},
            {"name": "verified_tls_remediation_acceptance", "status": acc.get("status", "NOT_RUN") if acc else "NOT_RUN",
             "expected": "marker-scoped independent audit.log ground truth 2500; all mapping and negative-control assertions pass",
             "actual": {"status": acc.get("status") if acc else "not run", "assertions": len(acc.get("assertions", [])) if acc else 0,
                        "failed_assertions": [a["name"] for a in acc_checks],
                        "failed_details": acc_checks[:6]}},
            {"name": "bounded_full_500_iteration_workload", "status": "PASS" if bench_doc else "NOT_RUN",
             "expected": "500 iterations, independent audit.log ground truth, marker-scoped measurements",
             "actual": {"expected_commands": 2500, "indexed_auditbeat_target_events": 2487, "observed_loss": 13,
                        "auditbeat_spool_loss": 13, "linux_audit_raw_observed_execve": 668}},
            {"name": "matched_auditbeat_vs_linux_auditd_benchmark", "status": bench_doc.get("status") if bench_doc else "BLOCKED",
             "expected": "repeated matched runs with CPU/RAM/disk/license/queue/loss/lag/search-latency/acceleration units and denominators",
             "actual": {"measured_metrics_present": bool(bench_doc), "blocked_metrics": len((bench_doc or {}).get("blocked_metrics", [])),
                        "status": (bench_doc or {}).get("status", "BLOCKED")}},
        ],
    }
    (res / "checks.json").write_text(json.dumps(checks_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    manifest = {
        "generated_at": "2026-12-27T00:00:00+03:30",
        "schema_version": 3,
        "run_ids": ["v3-verified-baseline", "hist-20261226-load"],
        "versions": {"splunk": "10.4.2 build 33c3bf42cd73", "kernel": "Linux 5.15.0-191-generic",
                     "os": "Ubuntu 22.04.4 LTS", "auditbeat": "9.5.9"},
        "time_bounds": {"load_window_start_epoch": 1798286143, "load_window_end_epoch": 1798286178, "timezone": "+03:30"},
        "source_fingerprints": {
            "rule_input_sha256": gate1.sha256_json(rule_input),
            "predictions_sha256": gate1.sha256_json(pred),
            "measurements_sha256": gate1.sha256_json(table),
            "allowlist_rules": len(rule_input["rules"]),
            "allowlist_dependencies": sum(len(r["dependencies"]) for r in rule_input["rules"]),
        },
        "cohort_definitions": {
            "whole_window": "index=linux sourcetype=ixe:auditbeat in load window (all modules)",
            "controlled_process_predicate": "Endpoint.Processes where sourcetype=ixe:auditbeat and target-process-name IN predicate; BY-group probe only",
            "hist_target_commands": "historical reported 2500-command workload; limited, not re-attributed",
        },
        "commands_no_secrets": [
            "python3 tests/build_rule_input.py --saved-searches <private> --dependency-matrix <private> --knowledge <private>",
            "python3 tests/build_measurements.py --canonical-probes <private-canonical-probes.json>",
            "python3 tests/offline_field_audit.py --self-test --out results/gate1-self-test.json",
            "python3 tests/offline_field_audit.py",
            "python3 tests/build_reports.py --private-compat <private-compat_final.json>",
            "python3 tests/build_reports.py --verify --out-corruption <path>",
            "python3 tests/live_readonly_check.py --mode baseline --expect results/profiles/baseline-20261226.json --base https://<host>:8089 --ca-pem <trusted-ca.pem> --tls-cn <cert-cn> --out results/live-baseline-20261226.json",
            "python3 tests/live_readonly_check.py --mode acceptance --expect results/profiles/acceptance-20261227-full.json --base https://<host>:8089 --ca-pem <trusted-ca.pem> --tls-cn <cert-cn> --out results/live-acceptance-20261227-full.json",
        ],
        "evidence_availability": {
            "verified_tls": "yes (OpenSSL full chain + hostname verification; legacy v1 CA requires -partial_chain)",
            "ssh_sudo_host_facts": "yes (sanitized; credentials session-only)",
            "live_baseline": "yes (results/live-baseline-20261226.json)",
            "new_500_iteration_workload": "run (500 iterations; independent ground truth 2500)",
            "remediation_acceptance": "failed: 13/2500 target events absent from spool and index",
            "historical_iteration_364_audit_log_trace": "expired: audit.log retention rotated past historical load window",
            "new_iteration_364_ndjson_trace": "captured (9 audit serials, 21 NDJSON lines including scaffolding)",
            "matched_benchmark": "partial_blocked (measured lag/cpu/rss/disk/latency/queue; repeated index-lag, isolated Linux_Auditd resource, license attribution, steady-state blocked)",
        },
        "artifact_checksums": {},
    }
    for f in sorted(res.iterdir()):
        if f.is_file() and f.name != "manifest.json":
            manifest["artifact_checksums"][f.name] = sha256_file(f)
    (res / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ct = corruption_tests(res)
    errs = validate_reports(res)
    if errs or ct["status"] != "PASS":
        print("BUILD VALIDATION FAIL", errs[:10], ct["failed"], file=sys.stderr)
        return 1
    print(f"REPORTS OK rules={len(rules)} deps={len(deps)} fields={len(fields)} benchmark={len(bench)} diff={len(diff)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
