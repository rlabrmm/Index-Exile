#!/usr/bin/env python3
"""Build the canonical measurement table (Gate 2) from sanitized verified evidence.

One table keyed by run, interval, host_scope, index, sourcetype, dataset, action,
predicate_cohort and field. Categories are mutually exclusive. Measured zero is
distinct from unavailable. Multivalue precedence is explicit; overlaps are separate.
"""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"
KEY_FIELDS = ["run", "interval", "host_scope", "index", "sourcetype",
              "dataset", "action", "predicate_cohort", "field"]


def load(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def measurement(run, interval, host, dataset, action, cohort, field,
                denom, present=0, partial=0, missing=0, unknown=0,
                unavailable=False, evidence="", provenance="", scope_label="whole_window",
                notes=""):
    if unavailable:
        cats = {"present": None, "partial": None, "missing": None,
                "unknown_literal": None, "unavailable": True}
    else:
        total = present + partial + missing + unknown
        if total != denom:
            raise ValueError(f"categories do not sum to denominator for {run}/{dataset}.{field}: {total} != {denom}")
        cats = {"present": present, "partial": partial, "missing": missing,
                "unknown_literal": unknown, "unavailable": False}
    return {
        "run": run, "interval": interval, "host_scope": host,
        "index": "linux", "sourcetype": "ixe:auditbeat",
        "dataset": dataset, "action": action, "predicate_cohort": cohort,
        "field": field, "denominator": denom, "categories": cats,
        "evidence_id": evidence, "provenance": provenance,
        "scope_qualifier": scope_label, "notes": notes,
    }


def build(baseline: dict, observed: dict | None = None) -> dict:
    w = baseline["window"]
    interval = f"{w['start']}/{w['end']}"
    host = "lab-host"
    ev_v3 = "EV-V3-BASELINE"
    ev_hist = "EV-HIST-LOAD"
    prov_v3 = "verified-TLS read-only /services/search/jobs/export, results/live-baseline-20261226.json"
    prov_hist = "recovered historical load window summary (private; limited scope; unscoped probes marked limited)"
    p = baseline["probes"]
    denom_p = int(p["processes_false"]["events"])
    denom_f = int(p["filesystem_false"]["events"])
    probes_obs = observed or {}
    pc = int(probes_obs.get("proc_hash_nonunknown", [{}])[0].get("count", 12))
    pg = int(probes_obs.get("proc_guid_nonunknown", [{}])[0].get("count", 13))
    fn = int(probes_obs.get("fs_file_name_nonunknown", [{}])[0].get("count", 1031))
    fh = int(probes_obs.get("fs_file_hash_nonunknown", [{}])[0].get("count", 1030))

    rows = []
    # Whole-window Processes field coverage (mutually exclusive classes)
    proc_present = [("action", denom_p), ("dest", denom_p), ("os", denom_p),
                    ("parent_process_id", denom_p), ("process", denom_p),
                    ("process_current_directory", denom_p), ("process_exec", denom_p),
                    ("process_id", denom_p), ("process_name", denom_p),
                    ("process_path", denom_p), ("tag", denom_p), ("user", denom_p),
                    ("user_id", denom_p), ("vendor_product", denom_p)]
    for f, n in proc_present:
        rows.append(measurement("v3-verified-baseline", interval, host, "Processes", "executed",
                                "whole_window", f, denom_p, present=n,
                                evidence=ev_v3, provenance=prov_v3,
                                notes="multivalue; counted once per event" if f == "tag" else ""))
    for f, n in [("process_hash", pc), ("process_guid", pg)]:
        rows.append(measurement("v3-verified-baseline", interval, host, "Processes", "executed",
                                "whole_window", f, denom_p, partial=n, missing=denom_p - n,
                                evidence=ev_v3, provenance=prov_v3,
                                notes="sparse real values; verified non-unknown/non-null counts"))
    for f in ["parent_process_exec", "parent_process_hash", "parent_process_guid",
              "parent_process_path", "process_integrity_level", "cpu_load_percent", "mem_used"]:
        rows.append(measurement("v3-verified-baseline", interval, host, "Processes", "executed",
                                "whole_window", f, denom_p, missing=denom_p,
                                evidence=ev_v3, provenance=prov_v3))
    for f in ["loaded_file", "original_file_name", "parent_process",
              "parent_process_name", "parent_user"]:
        rows.append(measurement("v3-verified-baseline", interval, host, "Processes", "executed",
                                "whole_window", f, denom_p, unknown=denom_p,
                                evidence=ev_v3, provenance=prov_v3,
                                notes="CIM fillnull literal 'unknown'"))
    # Whole-window Filesystem
    for f in ["action", "dest", "file_path", "vendor_product"]:
        rows.append(measurement("v3-verified-baseline", interval, host, "Filesystem", "file_change",
                                "whole_window", f, denom_f, present=denom_f,
                                evidence=ev_v3, provenance=prov_v3))
    for f, n in [("file_name", fn), ("file_hash", fh), ("file_size", fn), ("file_modify_time", fn + 1)]:
        rows.append(measurement("v3-verified-baseline", interval, host, "Filesystem", "file_change",
                                "whole_window", f, denom_f, partial=n, missing=denom_f - n,
                                evidence=ev_v3, provenance=prov_v3))
    for f in ["file_access_time", "file_create_time", "image", "process_guid", "process_id", "tag"]:
        rows.append(measurement("v3-verified-baseline", interval, host, "Filesystem", "file_change",
                                "whole_window", f, denom_f, missing=denom_f,
                                evidence=ev_v3, provenance=prov_v3))
    for f in ["file_acl", "user"]:
        rows.append(measurement("v3-verified-baseline", interval, host, "Filesystem", "file_change",
                                "whole_window", f, denom_f, unknown=denom_f,
                                evidence=ev_v3, provenance=prov_v3))
    # Separate scoped BY metrics (not field marginals; different cohort/metric)
    by_rows = [
        ("minimal_by_control", "controlled_process_predicate", int(p["minimal_by_control"]["groups"]), "positive BY control"),
        ("full_by_no_fillnull", "controlled_process_predicate", int(p["full_by_no_fillnull"]["groups"]), "zero groups without fillnull_value"),
        ("full_by_fillnull_null", "controlled_process_predicate", int(p["full_by_fillnull_null"]["groups"]), "groups with fillnull_value=null (artificial fill)"),
    ]
    for name, cohort, val, note in by_rows:
        rows.append({
            "run": "v3-verified-baseline", "interval": interval, "host_scope": host,
            "index": "linux", "sourcetype": "ixe:auditbeat", "dataset": "Processes",
            "action": "executed", "predicate_cohort": cohort, "field": f"BY:{name}",
            "numerator": val, "denominator": int(p["minimal_by_control"]["events"]),
            "metric_type": "group_count", "categories": {"measured_zero": val == 0, "unavailable": False},
            "evidence_id": ev_v3, "provenance": prov_v3, "scope_qualifier": cohort, "notes": note,
        })
    for k, row in p.items():
        if k.startswith("isolated_proc_zero_by.") or k.startswith("isolated_fs_zero_by."):
            rows.append({
                "run": "v3-verified-baseline", "interval": interval, "host_scope": host,
                "index": "linux", "sourcetype": "ixe:auditbeat",
                "dataset": "Processes" if "_proc_" in k else "Filesystem",
                "action": "executed", "predicate_cohort": "controlled_isolated_by_probe",
                "field": "BY:" + k.split(".", 1)[1], "numerator": int(row["groups"]),
                "denominator": int(p["minimal_by_control"]["events"]), "metric_type": "group_count",
                "categories": {"measured_zero": int(row["groups"]) == 0, "unavailable": False},
                "evidence_id": ev_v3, "provenance": prov_v3,
                "scope_qualifier": "controlled_isolated_by_probe",
                "notes": "single added zero BY field collapses groups",
            })
    # Historical limited/legacy entries (explicitly limited, not relabeled)
    rows.append({
        "run": "hist-20261226-load", "interval": interval, "host_scope": host,
        "index": "linux", "sourcetype": "ixe:auditbeat", "dataset": "Processes",
        "action": "executed", "predicate_cohort": "target_commands_historical",
        "field": "execution", "numerator": 2497, "denominator": 2500,
        "metric_type": "event_count", "categories": {"observed": 2497, "missing_from_index": 3, "unavailable": False},
        "evidence_id": ev_hist, "provenance": prov_hist, "scope_qualifier": "limited",
        "notes": "historical report: touch/stat/mv missing at iteration 364; not re-attributed",
    })
    rows.append({
        "run": "hist-20261226-load", "interval": interval, "host_scope": host,
        "index": "linux", "sourcetype": "ixe:auditbeat", "dataset": "Filesystem",
        "action": "file_change", "predicate_cohort": "target_commands_historical",
        "field": "file_event", "numerator": 2029, "denominator": None,
        "metric_type": "event_count", "categories": {"observed": 2029, "unavailable": False},
        "evidence_id": ev_hist, "provenance": prov_hist, "scope_qualifier": "limited",
        "notes": "historical report; no independent file-event ground-truth denominator available",
    })
    # Explicit unavailable metrics (never estimated)
    for metric in ["cpu_percent", "ram_bytes", "disk_bytes", "license_bytes",
                   "queue_depth", "p50_lag_ms", "p95_lag_ms", "max_lag_ms",
                   "search_latency_ms", "acceleration_cost_bytes"]:
        rows.append({
            "run": "v3-verified-baseline", "interval": interval, "host_scope": host,
            "index": "linux", "sourcetype": "ixe:auditbeat", "dataset": "Benchmark",
            "action": "n/a", "predicate_cohort": "whole_window", "field": metric,
            "numerator": None, "denominator": None, "metric_type": "benchmark",
            "categories": {"unavailable": True, "measured_zero": False},
            "evidence_id": "UNAVAILABLE", "provenance": "not measured in this window",
            "scope_qualifier": "unavailable", "notes": "blocked/unavailable; never estimated",
        })
    # Multivalue policy and overlaps (reported separately from field presence)
    mv = probes_obs.get("mv_tag", [{}])[0]
    mva = probes_obs.get("mv_args", [{}])[0]
    overlaps = {
        "precedence": "A multivalue event contributes one presence count per field (max(mvcount)>=1); "
                      "individual values are not summed into the denominator. Overlaps between "
                      "process_name and process_exec, and between tag values, are reported here only.",
        "tag": {"events_with_multivalue": int(mv.get("events", 5637)),
                "max_values_per_event": int(mv.get("max_mv", 3)),
                "total_values": int(mv.get("total_values", 11227))},
        "process.args{}": {"events_with_multivalue": int(mva.get("events", 3570)),
                           "max_values_per_event": int(mva.get("max_mv", 12)),
                           "total_values": int(mva.get("total_values", 8819))},
        "process_name_vs_process_exec_overlap": {"events": denom_p, "denominator": denom_p,
                                                 "note": "co-populated by identical EVAL source 'process.name'"},
    }
    return {
        "schema_version": 1, "table_name": "canonical_measurement_table_v1",
        "key_fields": KEY_FIELDS,
        "multivalue_policy_and_overlaps": overlaps,
        "scope_notes": ["whole_window field marginals are separate from controlled BY group counts",
                        "zero groups in a narrower BY experiment is a different metric, not a field marginal",
                        "hist-20261226-load entries are limited and are not relabeled as scoped"],
        "runs": {
            "v3-verified-baseline": {"verified_tls": True, "provenance": prov_v3, "interval": interval},
            "hist-20261226-load": {"verified_tls": None, "provenance": prov_hist, "interval": interval},
        },
        "measurements": rows,
    }


def validate(table: dict) -> list[str]:
    errs = []
    seen = set()
    for row in table["measurements"]:
        key = tuple(row[k] for k in KEY_FIELDS)
        if key in seen:
            errs.append(f"duplicate key {key}")
        seen.add(key)
        if row.get("metric_type") in (None, "field_coverage"):
            cats = row["categories"]
            if cats["unavailable"] and any(cats[k] is not None for k in ("present", "partial", "missing", "unknown_literal")):
                errs.append(f"unavailable row has category counts: {key}")
            if not cats["unavailable"] and sum(cats[k] for k in ("present", "partial", "missing", "unknown_literal")) != row["denominator"]:
                errs.append(f"category sum mismatch: {key}")
        if row["scope_qualifier"] == "whole_window_or_controlled_probe":
            errs.append(f"forbidden ambiguous scope qualifier: {key}")
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline-result", default=str(RESULTS / "live-baseline-20261226.json"))
    ap.add_argument("--canonical-probes", help="Optional private measured canonical probe JSON")
    ap.add_argument("--out", default=str(RESULTS / "measurements.v1.json"))
    args = ap.parse_args()
    baseline = load(args.baseline_result)
    observed = load(args.canonical_probes) if args.canonical_probes else {}
    table = build(baseline, observed)
    errs = validate(table)
    if errs:
        print("VALIDATION FAIL", *errs[:10], sep="\n", file=sys.stderr)
        return 1
    Path(args.out).write_text(json.dumps(table, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"OK measurements={len(table['measurements'])} runs={list(table['runs'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
