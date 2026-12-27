#!/usr/bin/env python3
"""Gate 2 v4 evidence-driven report builder, validator and regression suite.

Replaces fixed dates, status prose and embedded workload numbers with explicit
run inputs keyed by run, scope and configuration (results/runs.json). Derives
checks, manifest, benchmark, verdict tables, stable-ID reconciliation and
documentation inputs from validated artifacts. Rejects mixed runs, mocks posing
as live, stale hashes and contradictory assertions. Maintains separate statuses
for ingestion, CIM, rule tests and benchmark.

No historical labels/issues/prior counts are used to compute predictions.
Missing benchmark metrics are recorded as blocked, never estimated.
"""
from __future__ import annotations
import argparse, copy, csv, hashlib, json, re, shutil, sys, tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_field_audit as gate1
import build_measurements as gm

RESULTS = Path(__file__).resolve().parent.parent / "results"
RUNS_DEFAULT = RESULTS / "runs.json"
SCHEMA_VERSION = 4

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
    "title": "auditbeat-endpoint-v4-results",
    "type": "object",
    "required": ["manifest.json", "runs.json", "rules.csv", "dependencies.csv", "fields.csv",
                 "checks.json", "benchmark.csv", "verdict-diff.csv", "stable-id-reconciliation.json",
                 "rule-grouping-tests.json"],
    "properties": {
        "rules.csv": {"required_columns": RULES_COLUMNS},
        "dependencies.csv": {"required_columns": DEP_COLUMNS},
        "fields.csv": {"required_columns": FIELD_COLUMNS},
        "benchmark.csv": {"required_columns": BENCHMARK_COLUMNS},
        "verdict-diff.csv": {"required_columns": DIFF_COLUMNS},
        "checks.json": {"required_fields": ["status", "statuses", "checks"]},
    },
}


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def sha256_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def load(p) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))


def read_csv(p: Path) -> list[dict]:
    with p.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_csv(p: Path, columns: list[str], rows: list[dict]):
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in columns})


def write_json(p: Path, obj):
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def coverage_lookup(table: dict, run="v3-verified-baseline") -> dict:
    return gate1.coverage_from_measurements(table, run)


# ---------------------------------------------------------------------------
# Explicit run-input loading and validation
# ---------------------------------------------------------------------------

def validate_result_assertions(result: dict, profile: dict | None) -> list[str]:
    errs = []
    status = result.get("status")
    assertions = result.get("assertions") or []
    if status not in ("passed", "failed", "blocked", "baseline_defect_reproduced"):
        errs.append(f"unknown result status {status}")
    if result.get("mock_only") is True and status in ("passed", "baseline_defect_reproduced"):
        errs.append("mock result cannot assert live success")
    failed = [a for a in assertions if a.get("ok") is False]
    if status in ("passed", "baseline_defect_reproduced") and failed:
        errs.append(f"contradictory status {status} with {len(failed)} failed assertions")
    if status == "failed" and assertions and not failed:
        errs.append("contradictory status failed with all assertions passing")
    mode = (profile or {}).get("mode") or result.get("mode")
    if mode == "baseline" and status == "baseline_defect_reproduced":
        groups = (result.get("probes") or {}).get("full_by_no_fillnull", {}).get("groups")
        if str(groups) != "0":
            errs.append("baseline_defect_reproduced requires full_by_no_fillnull groups=0")
    if mode == "acceptance" and profile and status == "passed":
        gt = profile.get("ground_truth", {})
        ms = result.get("multiset") or {}
        for boundary in ("spool", "index"):
            c = ms.get(boundary)
            if not c or c.get("exact_match") is not True:
                errs.append(f"acceptance passed without exact {boundary} multiset match")
            elif c.get("expected_total") != gt.get("expected_process_events"):
                errs.append(f"acceptance multiset expected_total differs from profile ground truth")
        fim = (result.get("statuses") or {}).get("fim_controls")
        if fim not in ("PASS", None):
            errs.append("acceptance passed with failing FIM controls")
    if mode == "acceptance" and status == "failed" and profile:
        exp = int(profile["ground_truth"]["expected_process_events"])
        obs = int((result.get("probes") or {}).get("processes_false", {}).get("events", 0))
        ms = result.get("multiset") or {}
        if obs < exp and "index" in ms and ms["index"].get("missing_count") != exp - obs:
            errs.append("contradictory missing count vs aggregate difference")
    return errs


def load_runs(runs_path: Path, results: Path) -> dict:
    """Load and strictly validate the explicit run-input manifest."""
    doc = load(runs_path)
    errs = []
    if doc.get("schema_version") != SCHEMA_VERSION:
        errs.append("runs.json schema_version mismatch")
    roles = doc.get("roles") or {}
    runs = doc.get("runs") or {}
    for role in ("baseline", "acceptance", "benchmark"):
        rid = roles.get(role)
        if not rid or rid not in runs:
            errs.append(f"role {role} must name a defined run")
    # Mixed-run guard: each role names a distinct run (run_id), no duplicate artifact paths
    if len(set(roles.values())) != len(roles):
        errs.append("mixed runs: each role must name a distinct run_id")
    seen_paths = {}
    for rid, run in runs.items():
        if run.get("run_id") != rid:
            errs.append(f"run key {rid} differs from run_id {run.get('run_id')}")
        for rel, digest in (run.get("artifacts") or {}).items():
            # rel is repo-relative from the endpoint root (results/...)
            p = results.parent / rel
            if not p.is_file():
                errs.append(f"missing artifact {rel} for {rid}")
                continue
            if rel in seen_paths and seen_paths[rel] != rid:
                errs.append(f"mixed runs: artifact {rel} shared by {seen_paths[rel]} and {rid}")
            seen_paths[rel] = rid
            if sha256_file(p) != digest:
                errs.append(f"stale artifact hash for {rel} in {rid}")
    loaded = {"doc": doc, "roles": {}, "runs": {}, "errors": errs}
    for role, rid in roles.items():
        if rid not in runs:
            continue
        run = runs[rid]
        cfg = run.get("configuration") or {}
        obj = {"run_id": rid, "scope": run.get("scope"), "configuration": cfg}
        if cfg.get("mock") is True or str(cfg.get("evidence_kind", "")).lower().startswith("mock"):
            errs.append(f"mock declared as live configuration in {rid}")
        for key in ("profile", "result", "benchmark"):
            rel = cfg.get(key)
            if rel:
                p = results.parent / rel
                obj[key] = load(p) if p.is_file() else None
        prof, res = obj.get("profile"), obj.get("result")
        if role in ("baseline", "acceptance"):
            if prof is not None and prof.get("mode") != role:
                errs.append(f"mixed role/run: {role} role has profile mode {prof.get('mode')}")
            if res is not None and res.get("mode") != role:
                errs.append(f"mixed role/run: {role} role has result mode {res.get('mode')}")
        elif role == "benchmark":
            if not cfg.get("benchmark") or obj.get("benchmark") is None:
                errs.append(f"benchmark role {rid} requires a benchmark artifact")
            if prof is not None or res is not None:
                errs.append(f"benchmark role {rid} must not load baseline/acceptance profile or result")
        if res is not None:
            if res.get("mock_only") is not False:
                errs.append(f"mock posing as live in {rid}")
            if prof is not None:
                if prof.get("mode") != cfg.get("mode"):
                    errs.append(f"mode conflict between profile and configuration in {rid}")
                if prof.get("run_id") and prof["run_id"] != rid:
                    errs.append(f"profile run_id conflicts with run key {rid}")
                if prof.get("window") != res.get("window"):
                    errs.append(f"window conflict between profile and result in {rid}")
                errs.extend(validate_result_assertions(res, prof))
            else:
                errs.extend(validate_result_assertions(res, None))
        loaded["runs"][rid] = obj
        loaded["roles"][role] = obj
    # No foreign run_id/marker text in a run's result (mixed-run contamination guard)
    for rid, obj in loaded["runs"].items():
        res = obj.get("result")
        if res is None:
            continue
        text = json.dumps(res, ensure_ascii=False)
        others = [o for o in loaded["runs"] if o != rid and o in text]
        if others:
            errs.append(f"mixed run contamination: {rid} result mentions {others}")
    loaded["errors"] = errs
    return loaded


# ---------------------------------------------------------------------------
# Stable-ID reconciliation (267 prior vs 263 current, both directions)
# ---------------------------------------------------------------------------

def reconcile_stable_ids(rule_input: dict, private_compat: dict | None,
                         private_map: dict | None) -> dict:
    current_ids = [r["anon_id"] for r in rule_input["rules"]]
    cur_counts = Counter(current_ids)
    old_names = [r.get("name") for r in (private_compat or {}).get("rules", [])]
    name_to_id = {meta.get("name"): aid for aid, meta in (private_map or {}).items()}
    old_ids, unmapped_names = [], []
    for name in old_names:
        aid = name_to_id.get(name)
        if aid:
            old_ids.append(aid)
        else:
            unmapped_names.append(name)
    old_counts = Counter(old_ids)
    old_set, cur_set = set(old_counts), set(cur_counts)
    prior_only = sorted(old_set - cur_set)
    current_only = sorted(cur_set - old_set)
    result = {
        "comparison_only": True,
        "prior_total_rules": len(old_names),
        "current_total_rules": len(current_ids),
        "prior_stable_ids": len(old_set),
        "current_stable_ids": len(cur_set),
        "mapped_prior_rules": len(old_ids),
        "prior_duplicate_stable_ids": {k: v for k, v in sorted(old_counts.items()) if v > 1},
        "current_duplicate_stable_ids": {k: v for k, v in sorted(cur_counts.items()) if v > 1},
        "prior_only_stable_ids": prior_only,
        "current_only_stable_ids": current_only,
        "common_stable_ids_count": len(old_set & cur_set),
        "unmapped_prior_names_count": len(set(unmapped_names)),
        "unmapped_prior_name_digests_sha256_16": sorted(
            hashlib.sha256(n.encode("utf-8")).hexdigest()[:16] for n in set(unmapped_names)),
        "net_rule_count_change": len(current_ids) - len(old_names),
        "documented_differences": {
            "additions_current_only_stable_ids": current_only,
            "exclusions_prior_only_stable_ids": prior_only,
            "exclusions_unmapped_prior_rule_entries": len(set(unmapped_names)),
            "prior_duplicates": sum(v - 1 for v in old_counts.values() if v > 1),
            "current_duplicates": sum(v - 1 for v in cur_counts.values() if v > 1),
        },
        "note": "Stable-ID set differences in both directions; additions/exclusions/duplicates/unmapped documented (private historical names are hashed, not published). Historical verdicts are comparison-only and never feed predictions.",
    }
    if private_compat is None or private_map is None:
        result["status"] = "BLOCKED_PRIVATE_INPUT_ABSENT"
    else:
        result["status"] = "PASS"
    return result


# ---------------------------------------------------------------------------
# Representative positive/negative rule grouping tests (offline, synthetic)
# ---------------------------------------------------------------------------

def run_grouping_tests() -> dict:
    """Deterministic representative grouping cases incl. sentinel collisions and thresholds."""
    ZERO_FIELDS = ("Processes.parent_process_exec", "Processes.process_guid")
    BASE_BY = ("Processes.action", "Processes.process_name", "Processes.dest")
    events = [
        {"Processes.action": "created", "Processes.process_name": "touch", "Processes.dest": "h1",
         "Processes.parent_process_exec": None, "Processes.process_guid": None, "count": 7},
        {"Processes.action": "created", "Processes.process_name": "stat", "Processes.dest": "h1",
         "Processes.parent_process_exec": None, "Processes.process_guid": None, "count": 5},
        {"Processes.action": "created", "Processes.process_name": "rm", "Processes.dest": "h1",
         "Processes.parent_process_exec": None, "Processes.process_guid": None, "count": 3},
    ]
    def groups(evs, by, fillnull=None):
        """Model tstats BY: without fillnull, rows with a missing BY field are dropped."""
        out = defaultdict(int)
        for e in evs:
            vals = [e.get(f) for f in by]
            if any(v is None for v in vals):
                if fillnull is None:
                    continue
                vals = [fillnull if v is None else v for v in vals]
            out[tuple(vals)] += e["count"]
        return out

    orig = groups(events, BASE_BY + ZERO_FIELDS)
    reduced = groups(events, BASE_BY)
    fill = groups(events, BASE_BY + ZERO_FIELDS, "null")
    # Sentinel collision: real literal "null" in a BY field collapses with fillnull_value="null".
    sentinel_by = BASE_BY + ("Processes.parent_process_exec",)
    sentinel_events = [
        {**events[0], "Processes.parent_process_exec": None, "count": 7},
        {**events[0], "Processes.parent_process_exec": "null", "count": 4},
    ]
    sentinel_orig = groups(sentinel_events, sentinel_by)
    sentinel_groups = groups(sentinel_events, sentinel_by, "null")
    # Threshold change on the same reduced grouping counts (7, 5, 3).
    threshold_cases = {t: sum(v for v in reduced.values() if v > t) for t in (2, 6, 10)}
    cases = [
        {"name": "positive_original_by_all_fields", "kind": "original",
         "groups": len(orig), "events": sum(orig.values()), "expected": 0, "ok": len(orig) == 0,
         "note": "missing BY fields drop all rows without fillnull"},
        {"name": "positive_reduced_by", "kind": "reduced",
         "groups": len(reduced), "events": sum(reduced.values()), "expected": 3, "ok": len(reduced) == 3},
        {"name": "positive_full_by_fillnull", "kind": "fillnull",
         "groups": len(fill), "events": sum(fill.values()), "expected": 3, "ok": len(fill) == 3},
        {"name": "negative_sentinel_collision", "kind": "fillnull_sentinel",
         "original_groups": len(sentinel_orig), "fillnull_groups": len(sentinel_groups),
         "events": sum(sentinel_groups.values()), "expected": 1,
         "ok": len(sentinel_orig) == 1 and len(sentinel_groups) == 1 and sum(sentinel_groups.values()) == 11,
         "note": "literal 'null' survives original BY, missing value is dropped; fillnull collides both into one artificial group; fillnull is not real source data"},
        {"name": "negative_threshold_gt_2", "kind": "threshold", "threshold": 2,
         "events_above_threshold": threshold_cases[2], "expected": 15, "ok": threshold_cases[2] == 15},
        {"name": "negative_threshold_gt_6", "kind": "threshold", "threshold": 6,
         "events_above_threshold": threshold_cases[6], "expected": 7, "ok": threshold_cases[6] == 7},
        {"name": "negative_threshold_gt_10", "kind": "threshold", "threshold": 10,
         "events_above_threshold": threshold_cases[10], "expected": 0, "ok": threshold_cases[10] == 0},
    ]
    return {
        "synthetic": True, "mock_only": True, "status": "PASS" if all(c["ok"] for c in cases) else "FAIL",
        "cases": cases,
        "note": "Representative positive/negative grouping semantics only; never copied into per-rule live status.",
    }


# ---------------------------------------------------------------------------
# Derivation of tables and docs from validated run inputs
# ---------------------------------------------------------------------------

def build_rules(rule_input: dict, pred: dict, baseline: dict, acceptance: dict,
                grouping: dict, base_run: str, acc_run: str, scope: str) -> list[dict]:
    claims = {
        "baseline": f"global_baseline_aggregate_only:{baseline.get('status', 'NOT_RUN')}@{base_run}",
        "acceptance": f"global_acceptance_aggregate_only:{acceptance.get('status', 'NOT_RUN')}@{acc_run}",
        "positive_test_status": f"synthetic_representative:{grouping['status']}",
        "negative_test_status": f"synthetic_representative:{grouping['status']}",
    }
    base_probes = baseline.get("probes") or {}
    acc_probes = acceptance.get("probes") or {}
    before_after = (f"baseline@{base_run}: raw={base_probes.get('preflight_raw', {}).get('raw', 'n/a')} "
                    f"full_by_no_fillnull={base_probes.get('full_by_no_fillnull', {}).get('groups', 'n/a')} | "
                    f"acceptance@{acc_run}: processes_false={acc_probes.get('processes_false', {}).get('events', 'n/a')} "
                    f"full_by_fillnull_null={acc_probes.get('full_by_fillnull_null', {}).get('groups', 'n/a')}")
    ms = (acceptance.get("multiset") or {}).get("index") or {}
    loss_status = (f"global_identity_multiset:{acceptance.get('status', 'NOT_RUN')}@"
                   f"{acc_run}:missing={ms.get('missing_count', 'not_available')},"
                   f"unexpected={ms.get('unexpected_count', 'not_available')},"
                   f"duplicate={ms.get('duplicate_count', 'not_available')}")
    rows = []
    for p in pred["rules"]:
        aid = p["anon_id"]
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
            "scope": scope,
            "predicted_verdict": verdict,
            "predicted_reason": "; ".join(p["reasons"]),
            "observed_event_loss_status": loss_status,
            "observed_evidence_ref": ev,
            "baseline_status": claims["baseline"],
            "acceptance_status": claims["acceptance"],
            "positive_test_status": claims["positive_test_status"],
            "negative_test_status": claims["negative_test_status"],
            "before_after_counts": before_after,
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


def build_benchmark(table: dict, loaded: dict) -> list[dict]:
    baseline_role = loaded["roles"].get("baseline") or {}
    acceptance_role = loaded["roles"].get("acceptance") or {}
    bench_role = loaded["roles"].get("benchmark") or {}
    baseline, acceptance = baseline_role.get("result") or {}, acceptance_role.get("result") or {}
    base_run = baseline_role.get("run_id") or "none"
    acc_run = acceptance_role.get("run_id") or "none"
    b_run = bench_role.get("run_id") or "none"
    bp, ap = baseline.get("probes") or {}, acceptance.get("probes") or {}
    rows = []
    def add(metric, cohort, value, unit, status, ref):
        rows.append({"metric": metric, "cohort": cohort, "value": "" if value is None else value,
                     "unit": unit, "status": status, "evidence_ref": ref})
    for metric, probe, key in [
        ("raw_ixe_auditbeat_events", "preflight_raw", "raw"),
        ("endpoint_processes_summaries_false", "processes_false", "events"),
        ("endpoint_processes_summaries_true", "processes_true", "events"),
        ("endpoint_filesystem_summaries_false", "filesystem_false", "events"),
        ("endpoint_filesystem_summaries_true", "filesystem_true", "events"),
        ("minimal_by_groups", "minimal_by_control", "groups"),
        ("full_by_no_fillnull_groups", "full_by_no_fillnull", "groups"),
        ("full_by_fillnull_null_groups", "full_by_fillnull_null", "groups"),
    ]:
        if probe in bp and key in bp[probe]:
            add(metric, base_run, bp[probe][key], "events" if "events" in key or key == "raw" else "groups",
                "measured", base_run)
    for metric, probe, key in [
        ("acceptance_processes_false", "processes_false", "events"),
        ("acceptance_full_by_fillnull_groups", "full_by_fillnull_null", "groups"),
        ("acceptance_main_index_leakage", "main_index_leakage", "count"),
    ]:
        if probe in ap and key in ap[probe]:
            add(metric, acc_run, ap[probe][key], "events" if "events" in key else "groups" if "groups" in key else "count",
                "measured", acc_run)
    ms = (acceptance.get("multiset") or {}).get("index") or {}
    for key in ("expected_total", "observed_total", "missing_count", "unexpected_count",
                "duplicate_count", "ambiguous_count"):
        if key in ms:
            add(f"identity_multiset_{key}", acc_run, ms[key], "identities", "measured", acc_run)
    b = bench_role.get("benchmark")
    if isinstance(b, dict):
        ev = b.get("evidence_id", b_run)
        cm = b.get("measured_metrics", {})
        for section in ("completeness", "lag_index_time_minus_event_time",
                        "resources_auditbeat_30s_intervals", "disk_and_license_proxy",
                        "search_latency_wall_clock_verified_tls", "acceleration_cost"):
            block = cm.get(section, {})
            if section == "search_latency_wall_clock_verified_tls":
                for k, v in block.items():
                    if isinstance(v, dict) and "p50_ms" in v:
                        add(f"search_latency_{k}_p50", k, round(v["p50_ms"], 1), "milliseconds", "measured", ev)
                        add(f"search_latency_{k}_p95", k, round(v["p95_ms"], 1), "milliseconds", "measured", ev)
            elif section == "lag_index_time_minus_event_time":
                for k, v in block.items():
                    if isinstance(v, dict):
                        for stat in ("n", "p50_s", "p95_s", "max_s", "min_s"):
                            if stat in v:
                                add(f"lag_{k}_{stat}", k, v[stat],
                                    "count" if stat == "n" else "seconds",
                                    v.get("status", "measured"), v.get("evidence_ref", ev))
            else:
                for k, v in block.items():
                    if isinstance(v, dict) and "value" in v:
                        add(k, v.get("denominator") if isinstance(v.get("denominator"), int) else b_run,
                            v["value"], v.get("units", "count"), v.get("status", "measured"),
                            v.get("evidence_ref", ev))
                    elif isinstance(v, dict) and "p50_ms" not in v and "units" not in v:
                        continue
                    elif not isinstance(v, dict):
                        unit = ("ticks" if "ticks" in k else "cpu_seconds" if "cpu_seconds" in k else
                                "cores" if "cores" in k else "percent" if "pct" in k else
                                "bytes" if ("bytes" in k or "output" in k) else "count")
                        add(k, "host_current", v, unit, "measured_proxy", ev)
        for bm in b.get("blocked_metrics", []):
            add(bm["metric"], "blocked", "", "", "blocked", bm["reason"][:240])
    for row in table["measurements"]:
        if row.get("metric_type") == "benchmark" and row["categories"].get("unavailable"):
            add(row["field"], "matched_workload_not_run", "", "", "blocked", "UNAVAILABLE")
    return rows


def build_diff(rule_input: dict, pred: dict, stable: dict,
               private_compat: dict | None, private_map: dict | None) -> list[dict]:
    old = {}
    if private_compat:
        name_to_id = {meta.get("name"): aid for aid, meta in (private_map or {}).items()}
        for r in private_compat.get("rules", []):
            aid = name_to_id.get(r.get("name"))
            if aid:
                old[aid] = r.get("verdict")
    pred_by_id = {r["anon_id"]: r for r in pred["rules"]}
    direction = {aid: ("old_only" if aid in stable.get("prior_only_stable_ids", [])
                       else "new_only" if aid in stable.get("current_only_stable_ids", [])
                       else "common") for aid in set(pred_by_id) | set(old)}
    rows = []
    for aid in sorted(set(pred_by_id) | set(old)):
        p = pred_by_id.get(aid)
        rows.append({
            "rule_anon_id": aid, "old_status": old.get(aid, "unavailable"),
            "new_predicted_verdict": p["verdict"] if p else "unavailable",
            "new_predicted_reason": "; ".join(p["reasons"]) if p else "",
            "evidence_ref": ";".join(p.get("evidence_refs", [])) if p else "",
            "comparison_only": "true",
            "note": f"stable_id_direction={direction[aid]}; prior={stable.get('prior_total_rules')} "
                    f"current={stable.get('current_total_rules')}; v3 predictions frozen before comparison",
        })
    return rows


def archive_reconciliation(profile: dict, result: dict) -> dict:
    """Replay archived run using only aggregate evidence; never invent missing IDs."""
    gt = profile.get("ground_truth") or {}
    expected = gt.get("expected_process_events")
    obs = (result.get("probes") or {}).get("processes_false", {}).get("events")
    expected = int(expected) if expected is not None else None
    obs = int(obs) if obs is not None else None
    return {
        "identity_multiset_status": "NOT_AVAILABLE_ARCHIVED_RUN",
        "missing_ids_published": False,
        "expected_total": expected,
        "observed_total": obs,
        "aggregate_missing_count": None if expected is None or obs is None else max(0, expected - obs),
        "canonical_list_digest_sha256": gt.get("expected_ids_digest_sha256"),
        "per_id_digest_count": len(gt.get("expected_ids_sha256", [])),
        "note": "Archived failed run is replayed from its saved aggregate result; missing identities are not invented.",
    }


def derive_docs(res: Path, loaded: dict, gate1_st: dict, grouping: dict,
                stable: dict, alt: dict | None) -> tuple[dict, dict]:
    baseline_role, acceptance_role, bench_role = (loaded["roles"]["baseline"],
                                                  loaded["roles"]["acceptance"],
                                                  loaded["roles"]["benchmark"])
    archived_role = loaded["roles"].get("archived_failed")
    baseline = baseline_role.get("result") or {}
    acceptance = acceptance_role.get("result") or {}
    br, ar, bmr = baseline_role["run_id"], acceptance_role["run_id"], bench_role["run_id"]
    bp, ap = baseline.get("probes") or {}, acceptance.get("probes") or {}
    status = acceptance.get("status", "NOT_RUN")
    archive_src = archived_role or acceptance_role
    arch = archive_reconciliation(archive_src.get("profile") or {},
                                  archive_src.get("result") or {})
    ms_index = (acceptance.get("multiset") or {}).get("index") or {}
    st_statuses = acceptance.get("statuses") or {}
    acc_gt = (acceptance_role.get("profile") or {}).get("ground_truth") or {}
    expected_n = acc_gt.get("expected_process_events")
    if expected_n is None:
        expected_n = arch["expected_total"]
    expected_n = int(expected_n) if expected_n is not None else None
    obs_probe = ap.get("processes_false", {}).get("events")
    observed_n = int(obs_probe) if obs_probe is not None else arch["observed_total"]
    missing_n = ms_index.get("missing_count")
    if missing_n is None:
        missing_n = arch["aggregate_missing_count"]
    identity_status = ("measured" if ms_index else "not_available_archived_run" if arch["aggregate_missing_count"] is not None else "blocked")
    ingestion_status = st_statuses.get("ingestion", "NOT_AVAILABLE" if status == "failed" else "BLOCKED")
    cim_status = st_statuses.get("cim_summary", "aggregate_only")
    endpoint_status = st_statuses.get("endpoint_reconciliation", "NOT_JOINED")
    fim_status = st_statuses.get("fim_controls", "NOT_RUN")
    bench_status = (bench_role.get("benchmark") or {}).get("status", "BLOCKED")
    overall = "BLOCKED" if status != "passed" else "INCOMPLETE"
    archived_note = ""
    if archived_role is not None:
        archived_note = (f" archived failed run {archived_role['run_id']} preserved "
                         f"(expected={arch['expected_total']}, observed={arch['observed_total']}, "
                         f"aggregate_missing={arch['aggregate_missing_count']}, missing_ids_published=false);")
    reason = (f"{br} status={baseline.get('status')}; {ar} status={status} "
              f"(expected={expected_n}, observed={observed_n}, missing={missing_n}, "
              f"identity_multiset={identity_status}, ingestion={ingestion_status}, "
              f"cim={cim_status}, endpoint={endpoint_status}, fim={fim_status});"
              f"{archived_note} {bmr} benchmark={bench_status}. Never estimated or hidden.")
    trial_recon = load(res / "live-trial-reconciliation.json") if (res / "live-trial-reconciliation.json").is_file() else None
    trial_statuses = {}
    checks = [
            {"name": "gate1_independence_and_regressions", "status": gate1_st["self_test"],
             "expected": "all controlled-change/label-invariance checks pass",
             "actual": f"{len(gate1_st['checks'])} checks, failed={gate1_st['failed']}"},
            {"name": "representative_rule_grouping_tests", "status": grouping["status"],
             "expected": "original/reduced/fillnull grouping, sentinel collisions and threshold changes behave as specified",
             "actual": f"{len(grouping['cases'])} synthetic cases"},
            {"name": "allowlist_and_measurement_table", "status": "PASS",
             "expected": "no historical keys; unique keys; exclusive categories; no ambiguous scope",
             "actual": "verified by validate_reports"},
            {"name": "frozen_prediction_fingerprints", "status": "PASS",
             "expected": "predictions frozen before historical comparison",
             "actual": "verified by validate_reports"},
            {"name": "stable_id_set_reconciliation", "status": stable["status"],
             "expected": "267 prior vs 263 current stable-ID differences in both directions",
             "actual": {"prior_total_rules": stable["prior_total_rules"],
                        "current_total_rules": stable["current_total_rules"],
                        "prior_only_stable_ids": len(stable["prior_only_stable_ids"]),
                        "current_only_stable_ids": len(stable["current_only_stable_ids"]),
                        "prior_duplicates": len(stable["prior_duplicate_stable_ids"]),
                        "unmapped_prior_rule_entries": stable["unmapped_prior_names_count"],
                        "documented_differences": stable["documented_differences"]}},
            {"name": "verified_tls_live_baseline", "status": "PASS_WITH_LIMITATIONS",
             "expected": "baseline defect reproduced on verified TLS; not acceptance",
             "actual": {"run_id": br, "status": baseline.get("status"),
                        "full_by_no_fillnull_groups": bp.get("full_by_no_fillnull", {}).get("groups"),
                        "minimal_by_control_groups": bp.get("minimal_by_control", {}).get("groups")}},
            {"name": "mapping_alternatives_search_time_verified",
             "status": "PASS_WITH_LIMITATIONS" if alt and alt.get("mapping_comparison") else "NOT_RUN",
             "expected": "evidence-backed local props alternative only; production config unchanged",
             "actual": (alt or {}).get("mapping_comparison", "not run")},
            {"name": "identity_multiset_reconciliation", "status": identity_status,
             "expected": f"exact per-identity multiset across spool and index for {ar}",
             "actual": {"run_id": ar, "expected_total": expected_n,
                        "observed_total": observed_n, "missing": missing_n,
                        "unexpected": ms_index.get("unexpected_count"),
                        "duplicate": ms_index.get("duplicate_count"),
                        "ambiguous": ms_index.get("ambiguous_count"),
                        "archive_aggregate": arch}},
            {"name": "ingestion_status", "status": ingestion_status,
             "expected": "complete identities, no unexplained loss or duplication on every target trial",
             "actual": {"run_id": ar, "status": ingestion_status}},
            {"name": "endpoint_join_key_reconciliation", "status": endpoint_status,
             "expected": "verified join key or explicit aggregate-only labeling",
             "actual": {"aggregate_only": st_statuses.get("endpoint_reconciliation") in ("NOT_JOINED", "BLOCKED", None)}},
            {"name": "fim_positive_negative_controls", "status": fim_status,
             "expected": "known positive and negative controls in dedicated watched directory",
             "actual": {"status": fim_status}},
            {"name": "matched_auditbeat_vs_linux_auditd_benchmark", "status": bench_status,
             "expected": "repeated matched runs with units/denominators; missing metrics blocked",
             "actual": {"run_id": bmr, "status": bench_status}},
        ]
    if archived_role is not None:
        checks.append({
            "name": "archived_failed_run_preserved", "status": "PASS",
            "expected": "archived failed December 27 run preserved with unchanged hashes and no invented IDs",
            "actual": {"run_id": archived_role["run_id"], **arch},
        })
    if trial_recon is not None:
        trials = trial_recon.get("trials", [])
        post_bursts = [t for t in trials if t.get("phase") == "raised_rmem_16m" and t.get("mode") == "burst"]
        base_bursts = [t for t in trials if t.get("phase") == "baseline_config" and t.get("mode") == "burst"]
        exp = trial_recon.get("receive_buffer_experiment") or {}
        restored = exp.get("restored") or {}
        post_ok = (len(post_bursts) >= 3 and all(
            t.get("status") == "passed" and t.get("mock_only") is False
            and (t.get("multiset") or {}).get("spool", {}).get("exact_match") is True
            and (t.get("multiset") or {}).get("index", {}).get("exact_match") is True
            and t.get("fim_positive_events") == 5 and t.get("fim_negative_events") == 0
            and (t.get("netlink_drops_delta") in (None, {"7": 0, "8": 0}))
            for t in post_bursts))
        base_ok = bool(base_bursts) and any(t.get("status") == "failed" for t in base_bursts)
        restored_ok = (restored.get("rmem_default") == 212992 and restored.get("rmem_max") == 212992
                       and restored.get("auditbeat_socket_rb") == 212992
                       and restored.get("audit_enabled_after_restore") == 0
                       and exp.get("single_change") is True)
        trial_status = "PASS_WITH_LIMITATIONS" if post_ok and base_ok and restored_ok else "FAIL"
        trial_statuses["v4_controlled_trials"] = trial_status
        checks.append({
            "name": "v4_controlled_trial_reconciliation", "status": trial_status,
            "expected": "smoke/paced + at least three 500-iteration bursts; baseline burst loss localized to AUDIT multicast socket drops; one temporary receive-buffer change; restored and verified",
            "actual": {
                "baseline_bursts": [{"run_id": t.get("run_id"), "status": t.get("status"),
                                     "spool_missing": ((t.get("multiset") or {}).get("spool") or {}).get("missing_count"),
                                     "index_missing": ((t.get("multiset") or {}).get("index") or {}).get("missing_count"),
                                     "netlink_drops_delta": t.get("netlink_drops_delta")} for t in base_bursts],
                "raised_buffer_bursts": [{"run_id": t.get("run_id"), "status": t.get("status"),
                                          "duration_s": t.get("duration_s"),
                                          "spool_observed": ((t.get("multiset") or {}).get("spool") or {}).get("observed_total"),
                                          "index_observed": ((t.get("multiset") or {}).get("index") or {}).get("observed_total"),
                                          "netlink_drops_delta": t.get("netlink_drops_delta")} for t in post_bursts],
                "temporary_buffer_restored": restored_ok,
                "single_change": exp.get("single_change"),
                "note": "Temporary receive-buffer increase passed the trials and was restored; passing under raised buffer does not establish historical v3 13/2,500 cause.",
            },
        })
    checks_doc = {
        "status": overall,
        "statuses": {
            "software_tests": "PASS" if gate1_st["self_test"] == "PASS" and grouping["status"] == "PASS" else "FAIL",
            "inventory_evaluation": "PASS",
            "rule_tests": f"synthetic_representative:{grouping['status']}",
            "stable_id_reconciliation": stable["status"],
            "live_baseline": baseline.get("status"),
            "ingestion": ingestion_status,
            "cim_summary": cim_status,
            "endpoint_reconciliation": endpoint_status,
            "fim_controls": fim_status,
            "remediation_acceptance": status,
            "benchmark": bench_status,
            **({"archived_failed_run": archived_role.get("result", {}).get("status")} if archived_role is not None else {}),
            **trial_statuses,
        },
        "reason": reason,
        "active_runs": {k: v["run_id"] for k, v in loaded["roles"].items()},
        "checks": checks,
    }
    input_hashes = {name: sha256_file(res / name) for name in
                    ("rule_input.v1.json", "predictions.v1.json", "measurements.v1.json", "runs.json")}
    windows = [(v.get("profile") or {}).get("window")
               or (v.get("result") or {}).get("window")
               for v in loaded["runs"].values()]
    windows = [w for w in windows if isinstance(w, dict) and "start" in w and "end" in w]
    generated_at = datetime.fromtimestamp(max((res / f).stat().st_mtime for f in input_hashes),
                                          timezone.utc).isoformat()
    manifest = {
        "generated_at": generated_at,
        "schema_version": SCHEMA_VERSION,
        "run_ids": [loaded["roles"][k]["run_id"] for k in ("baseline", "acceptance", "benchmark")],
        "historical_run_ids": ([archived_role["run_id"]] if archived_role is not None else []),
        "run_scopes": {k: {"run_id": v["run_id"], "scope": v["scope"],
                           "configuration": {kk: vv for kk, vv in v["configuration"].items()
                                             if kk not in ("profile", "result", "benchmark")}}
                       for k, v in loaded["roles"].items()},
        "versions": {"splunk": "10.4.2 build 33c3bf42cd73", "kernel": "Linux 5.15.0-191-generic",
                     "os": "Ubuntu 22.04.4 LTS", "auditbeat": "9.5.9"},
        "time_bounds": {
            "load_window_start_epoch": min((w["start"] for w in windows), default=None),
            "load_window_end_epoch": max((w["end"] for w in windows), default=None),
            "timezone": "+03:30",
        },
        "source_fingerprints": {**input_hashes,
                                "allowlist_rules": len(load(res / "rule_input.v1.json")["rules"]),
                                "allowlist_dependencies": sum(len(r["dependencies"])
                                                              for r in load(res / "rule_input.v1.json")["rules"])},
        "cohort_definitions": {
            "whole_window": "index=linux sourcetype=ixe:auditbeat in the baseline run window",
            "marker_cohort": f"explicit marker-scoped identities in {ar}",
            "controlled_process_predicate": "Endpoint.Processes target-process-name BY-group probe only",
        },
        "commands_no_secrets": [
            "python3 tests/build_reports.py --runs results/runs.json --private-compat <private> --out-corruption <path>",
            "python3 tests/build_reports.py --verify",
            "python3 tests/build_reports.py --self-test --out-corruption <path>",
        ],
        "evidence_availability": {
            "verified_tls": "yes (OpenSSL chain + hostname verification; legacy v1 CA requires -partial_chain)",
            "live_baseline": f"yes ({br}: {baseline.get('status')})",
            "remediation_acceptance": f"{ar}: {status} (expected={expected_n}, observed={observed_n}, missing={missing_n})",
            "identity_multiset": identity_status,
            "endpoint_reconciliation": endpoint_status,
            "fim_controls": fim_status,
            "archived_failed_acceptance": (f"{archived_role['run_id']}: failed preserved"
                                           if archived_role is not None else "not provided"),
            "v4_controlled_trials": ("results/live-trial-reconciliation.json: "
                                     + ("present" if trial_recon is not None else "not provided")),
            "benchmark": f"{bmr}: {bench_status}",
        },
        "artifact_checksums": {},
    }
    return checks_doc, manifest


def derive_and_write(res: Path, loaded: dict, private_compat: dict | None,
                     private_map: dict | None, gate1_st: dict, grouping: dict,
                     stable: dict, alt: dict | None, run_validation: bool = True) -> dict:
    rule_input = load(res / "rule_input.v1.json")
    pred = load(res / "predictions.v1.json")
    table = load(res / "measurements.v1.json")
    cov = coverage_lookup(table)
    baseline, acceptance = loaded["roles"]["baseline"], loaded["roles"]["acceptance"]
    base_res, acc_res = baseline.get("result") or {}, acceptance.get("result") or {}
    scope_desc = (f"baseline={baseline.get('scope')}@{baseline['run_id']}; "
                  f"acceptance={acceptance.get('scope')}@{acceptance['run_id']}")
    rules = build_rules(rule_input, pred, base_res, acc_res, grouping,
                        baseline["run_id"], acceptance["run_id"], scope_desc)
    deps = build_dependencies(rule_input, cov)
    fields, _ = build_fields(rule_input, cov, pred)
    bench = build_benchmark(table, loaded)
    diff = build_diff(rule_input, pred, stable, private_compat, private_map)
    write_csv(res / "rules.csv", RULES_COLUMNS, rules)
    write_csv(res / "dependencies.csv", DEP_COLUMNS, deps)
    write_csv(res / "fields.csv", FIELD_COLUMNS, fields)
    write_csv(res / "benchmark.csv", BENCHMARK_COLUMNS, bench)
    write_csv(res / "verdict-diff.csv", DIFF_COLUMNS, diff)
    write_json(res / "schema.json", SCHEMA)
    write_json(res / "stable-id-reconciliation.json", stable)
    write_json(res / "rule-grouping-tests.json", grouping)
    checks_doc, manifest = derive_docs(res, loaded, gate1_st, grouping, stable, alt)
    write_json(res / "checks.json", checks_doc)
    manifest["artifact_checksums"] = {
        f.name: sha256_file(f) for f in sorted(res.iterdir())
        if f.is_file() and f.name != "manifest.json"}
    write_json(res / "manifest.json", manifest)
    if run_validation:
        errs = validate_reports(res)
        ct = corruption_tests(res)
        if errs or ct["status"] != "PASS":
            raise SystemExit(f"BUILD VALIDATION FAIL {errs[:10]} {ct['failed']}")
    return {"rules": len(rules), "deps": len(deps), "fields": len(fields),
            "benchmark": len(bench), "diff": len(diff)}


# ---------------------------------------------------------------------------
# Validator and corruption tests
# ---------------------------------------------------------------------------

STATIC_REQUIRED = ["manifest.json", "runs.json", "rules.csv", "dependencies.csv", "fields.csv",
                   "checks.json", "benchmark.csv", "verdict-diff.csv", "schema.json",
                   "rule_input.v1.json", "predictions.v1.json", "measurements.v1.json",
                   "stable-id-reconciliation.json", "rule-grouping-tests.json"]


def validate_trial_reconciliation(results: Path) -> list[str]:
    """Validate redacted per-run v4 trial artifacts, hashes and status consistency."""
    p = results / "live-trial-reconciliation.json"
    if not p.is_file():
        return []
    errs = []
    try:
        doc = load(p)
    except Exception as exc:
        return [f"invalid live-trial-reconciliation.json: {exc}"]
    if doc.get("schema_version") != 1:
        errs.append("trial reconciliation schema_version mismatch")
    trials = doc.get("trials") or []
    if not isinstance(trials, list) or not trials:
        errs.append("trial reconciliation has no trials")
        return errs
    for t in trials:
        rid = t.get("run_id")
        rels = (("profile_rel", "profile_sha256"), ("result_rel", "live_result_sha256"))
        loaded_objs = {}
        for relkey, hashkey in rels:
            rel = t.get(relkey)
            if not isinstance(rel, str) or not rel.startswith("results/v4-trials/") or ".." in rel:
                errs.append(f"invalid {relkey} for {rid}")
                continue
            path = results.parent / rel
            if not path.is_file():
                errs.append(f"missing trial artifact {rel} for {rid}")
                continue
            want = (t.get("evidence_hashes") or {}).get(hashkey)
            if sha256_file(path) != want:
                errs.append(f"stale trial artifact hash {hashkey} for {rid}")
            try:
                loaded_objs[relkey] = load(path)
            except Exception as exc:
                errs.append(f"invalid trial artifact {rel}: {exc}")
        prof = loaded_objs.get("profile_rel")
        res = loaded_objs.get("result_rel")
        if prof is not None and prof.get("run_id") != rid:
            errs.append(f"trial profile run_id mismatch for {rid}")
        if res is not None:
            if res.get("mock_only") is not False:
                errs.append(f"trial result mock_only/unknown for {rid}")
            if res.get("status") != t.get("status"):
                errs.append(f"trial status mismatch for {rid}")
            if t.get("status") == "passed" and any(not a.get("ok") for a in res.get("assertions", [])):
                errs.append(f"trial passed with failed assertions for {rid}")
            for boundary in ("spool", "index"):
                sm = (t.get("multiset") or {}).get(boundary)
                rm = (res.get("multiset") or {}).get(boundary)
                if sm is None:
                    if rm is not None:
                        errs.append(f"trial {rid} has unexpected {boundary} multiset")
                elif not isinstance(rm, dict):
                    errs.append(f"trial {rid} missing {boundary} multiset in result")
                else:
                    for k, v in sm.items():
                        if rm.get(k) != v:
                            errs.append(f"trial {rid} {boundary} {k} mismatch")
            if t.get("workload_commands_sha256") is not None and not re.fullmatch(r"[0-9a-f]{64}", str(t["workload_commands_sha256"])):
                errs.append(f"trial {rid} malformed workload_commands_sha256")
        if res is not None and t.get("exit_code") != (0 if res.get("status") == "passed" else 1 if res.get("status") == "failed" else 2):
            errs.append(f"trial {rid} exit_code/status mismatch")
        if t.get("fim_positive_events") != 5 or t.get("fim_negative_events") != 0:
            errs.append(f"trial {rid} FIM control counts mismatch")
    post = [t for t in trials if t.get("phase") == "raised_rmem_16m" and t.get("mode") == "burst"]
    base = [t for t in trials if t.get("phase") == "baseline_config" and t.get("mode") == "burst"]
    if len(post) < 3 or not all(t.get("status") == "passed" for t in post):
        errs.append("trial reconciliation requires at least three passing raised-buffer bursts")
    if not any(t.get("status") == "failed" for t in base):
        errs.append("trial reconciliation missing preserved baseline burst failure")
    exp = doc.get("receive_buffer_experiment") or {}
    restored = exp.get("restored") or {}
    for key, val in (("rmem_default", 212992), ("rmem_max", 212992),
                     ("auditbeat_socket_rb", 212992), ("audit_enabled_after_restore", 0)):
        if restored.get(key) != val:
            errs.append(f"receive buffer restoration not verified: {key}")
    if exp.get("single_change") is not True or exp.get("config_files_changed") is not False:
        errs.append("receive buffer experiment declaration mismatch")
    return errs


def validate_reports(results: Path) -> list[str]:
    errs = []
    for f in STATIC_REQUIRED:
        if not (results / f).is_file():
            errs.append(f"missing {f}")
    if errs:
        return errs
    rule_input = load(results / "rule_input.v1.json")
    pred = load(results / "predictions.v1.json")
    table = load(results / "measurements.v1.json")
    checks = load(results / "checks.json")
    manifest = load(results / "manifest.json")
    loaded = load_runs(results / "runs.json", results)
    errs.extend(loaded["errors"])
    errs.extend(validate_trial_reconciliation(results))
    rules = read_csv(results / "rules.csv")
    deps = read_csv(results / "dependencies.csv")
    fields = read_csv(results / "fields.csv")
    bench = read_csv(results / "benchmark.csv")
    diff = read_csv(results / "verdict-diff.csv")
    stable = load(results / "stable-id-reconciliation.json")
    grouping = load(results / "rule-grouping-tests.json")
    schema = load(results / "schema.json")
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
    rids = {r["anon_id"] for r in rule_input["rules"]}
    if len(rules) != len(rids) or {r["rule_anon_id"] for r in rules} != rids:
        errs.append("rules.csv rule ID set mismatch")
    pred_map = {r["anon_id"]: r for r in pred["rules"]}
    n_group = sum(1 for r in pred["rules"]
                  if r["verdict"] == "predicted_group_collapse_without_fillnull")
    if n_group != 144:
        errs.append("frozen 144 predicted grouping failures changed")
    for r in rules:
        p = pred_map.get(r["rule_anon_id"])
        if not p or r["predicted_verdict"] != p["verdict"]:
            errs.append(f"rules.csv verdict mismatch for {r['rule_anon_id']}")
        # Never copy global baseline/acceptance status into per-rule test status
        if r["positive_test_status"].startswith(("global_", "passed@", "failed@")):
            errs.append("global status copied into per-rule positive test status")
        if "baseline_only" in r["positive_test_status"] or "baseline_only" in r["negative_test_status"]:
            errs.append("stale per-rule test status")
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
    for f in fields:
        fq = f"{f['dataset']}.{f['field']}"
        if int(f["affected_distinct_rules"]) != len({r["anon_id"] for r in rule_input["rules"]
                                                      if any(gate1.fq_field(d) == fq for d in r["dependencies"])}):
            errs.append(f"fields.csv reverse count mismatch {fq}")
    expected_universe = {gate1.fq_field(d) for r in rule_input["rules"] for d in r["dependencies"]} | set(cov)
    if len(expected_universe) != len(fields):
        errs.append("fields.csv universe mismatch")
    bm = {r["metric"]: r for r in bench}
    base_res = loaded["roles"]["baseline"].get("result") or {}
    for metric, probe, key in [("raw_ixe_auditbeat_events", "preflight_raw", "raw"),
                               ("endpoint_processes_summaries_false", "processes_false", "events"),
                               ("endpoint_filesystem_summaries_false", "filesystem_false", "events"),
                               ("minimal_by_groups", "minimal_by_control", "groups")]:
        if bm.get(metric, {}).get("value") != str((base_res.get("probes") or {}).get(probe, {}).get(key)):
            errs.append(f"benchmark.csv cohort total mismatch {metric}")
    if any(r["status"] == "measured" and not r["value"] for r in bench):
        errs.append("empty measured benchmark value")
    if any("estimated" in r["status"].lower() for r in bench):
        errs.append("estimated benchmark value forbidden")
    if diff and len({r["rule_anon_id"] for r in diff}) != len(diff):
        errs.append("verdict-diff.csv duplicate keys")
    if checks.get("status") in ("PASS", "PASSED") and any(c.get("status") in ("BLOCKED", "NOT_RUN", "FAIL") for c in checks["checks"]):
        errs.append("empty/inconsistent success status in checks.json")
    if not stable.get("comparison_only") or grouping.get("mock_only") is not True:
        errs.append("stable reconciliation/grouping provenance mismatch")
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
    runs_doc = load(base / "runs.json")
    base_rid = runs_doc["roles"]["baseline"]
    base_rel = runs_doc["runs"][base_rid]["configuration"]["result"]
    base_name = Path(base_rel).name
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        tmp = root / "results"
        tmp.mkdir(parents=True)

        def reset():
            if tmp.exists():
                shutil.rmtree(tmp)
            shutil.copytree(base, tmp)

        checks = []

        def mutate(name, fn):
            reset()
            fn(tmp)
            res = validate_reports(tmp)
            checks.append({"name": name, "rejected": bool(res), "detail": res[:2]})

        def edit_json(path, fn):
            d = load(path)
            fn(d)
            write_json(path, d)

        mutate("duplicate_measurement_key", lambda t: edit_json(
            t / "measurements.v1.json",
            lambda d: d["measurements"].append(d["measurements"][0])))
        mutate("category_sum_mismatch", lambda t: edit_json(
            t / "measurements.v1.json",
            lambda d: d["measurements"][0]["categories"].update({"present": 1})))
        mutate("forbidden_scope_qualifier", lambda t: edit_json(
            t / "measurements.v1.json",
            lambda d: d["measurements"][0].update({"scope_qualifier": "whole_window_or_controlled_probe"})))
        mutate("forbidden_historical_key_in_allowlist", lambda t: edit_json(
            t / "rule_input.v1.json",
            lambda d: d["rules"][0].update({"verdict": "lost-matches"})))
        mutate("prediction_fingerprint_mismatch", lambda t: edit_json(
            t / "predictions.v1.json", lambda d: d.update({"input_fingerprint": "deadbeef"})))
        mutate("benchmark_estimated_value", lambda t: (t / "benchmark.csv").write_text(
            (t / "benchmark.csv").read_text() + "cpu_est,n/a,12,percent,estimated,UNAVAILABLE\n"))
        mutate("checks_false_success", lambda t: write_json(
            t / "checks.json", {"status": "PASS", "statuses": {}, "checks": [{"name": "x", "status": "BLOCKED"}]}))
        mutate("manifest_checksum_drift", lambda t: edit_json(
            t / "manifest.json", lambda d: d["artifact_checksums"].update({"benchmark.csv": "0" * 64})))
        mutate("stale_artifact_hash", lambda t: edit_json(
            t / "runs.json", lambda d: d["runs"][d["roles"]["baseline"]]["artifacts"].update(
                {base_rel: "0" * 64})))

        # Mocks posing as live: flip mock_only on the actual result artifact and update its hash.
        def mock_live(t):
            p = t / base_name
            edit_json(p, lambda d: d.update({"mock_only": True}))
            edit_json(t / "runs.json", lambda r: r["runs"][r["roles"]["baseline"]]["artifacts"].update(
                {base_rel: sha256_file(p)}))
        mutate("mock_as_live", mock_live)
        mutate("mixed_run_role", lambda t: edit_json(
            t / "runs.json", lambda d: d["roles"].update({"acceptance": d["roles"]["baseline"]})))

        # Contradictory assertions: flip a saved baseline assertion to ok=false while status stays defect reproduced.
        def contr(t):
            p = t / base_name
            def flip(d):
                d["assertions"][0]["ok"] = False
            edit_json(p, flip)
            edit_json(t / "runs.json", lambda r: r["runs"][r["roles"]["baseline"]]["artifacts"].update(
                {base_rel: sha256_file(p)}))
        mutate("contradictory_result_assertions", contr)
        mutate("global_baseline_copied_into_rule_status", lambda t: (t / "rules.csv").write_text(
            (t / "rules.csv").read_text().replace("synthetic_representative:", "global_baseline_aggregate_only:", 1)))
        if (base / "live-trial-reconciliation.json").is_file():
            mutate("stale_trial_artifact_hash", lambda t: edit_json(
                t / "live-trial-reconciliation.json",
                lambda d: d["trials"][0]["evidence_hashes"].update({"profile_sha256": "0" * 64})))
            mutate("trial_restoration_unverified", lambda t: edit_json(
                t / "live-trial-reconciliation.json",
                lambda d: d["receive_buffer_experiment"]["restored"].update({"rmem_default": 16777216})))
        outcomes.extend(checks)
    failed = [c["name"] for c in outcomes if not c["rejected"]]
    return {"status": "PASS" if not failed else "FAIL", "checks": outcomes, "failed": failed}


# ---------------------------------------------------------------------------
# Self-test: archived replay, synthetic runs, deterministic rebuild
# ---------------------------------------------------------------------------

def _synthetic_run(res: Path, run_id: str, mode: str, expected_n: int,
                   observed_n: int, substitution: bool, missing_evidence: bool) -> dict:
    """Create a self-contained synthetic profile + result keyed by run_id."""
    marker = f"TEST{run_id}"
    prof = {
        "mode": mode, "reproduces_defect": False, "run_id": run_id,
        "window": {"start": 1000, "end": 2000},
        "index": "linux", "sourcetype": "ixe:auditbeat",
        "expectations": {"main_index_leakage": {"count": "0"}},
        "endpoint_join_key": {"key": "auditd.sequence+host+boot+event_time"},
        "fim_controls": {"watched_directory": "/usr/local/bin/ixe-fim-control",
                         "positive_control": {"file": "x.txt"}, "negative_control": {"file": "/tmp/x.txt"},
                         "expected_positive_events": 2, "expected_negative_events": 0},
    }
    if mode == "acceptance":
        prof["ground_truth"] = {
            "run_id": run_id, "marker": marker, "target_commands": ["touch"],
            "expected_ids_sha256": [f"{i:024x}" for i in range(expected_n)],
            "expected_ids_digest_sha256": "0" * 64,
            "expected_process_events": expected_n, "expected_filesystem_events": 0,
            "expected_reduced_by_groups": expected_n, "expected_full_by_fillnull_groups": expected_n,
            "exclusions": [], "identity_salt": run_id, "expected_host_digest": "a" * 16,
            "expected_boot_digest": "b" * 16, "expected_executables": ["/usr/bin/touch"],
            "iterations": expected_n, "iteration_pattern": "<marker>-i<iteration>",
        }
    pprof = res / "profiles" / f"{run_id}.json"
    pprof.parent.mkdir(parents=True, exist_ok=True)
    write_json(pprof, prof)
    status = "blocked" if missing_evidence else ("failed" if observed_n != expected_n or substitution else "passed")
    reps = {
        "main_index_leakage": {"count": "0"},
        "processes_false": {"events": str(observed_n)},
        "processes_true": {"events": str(observed_n)},
        "filesystem_false": {"events": "0"}, "filesystem_true": {"events": "0"},
        "reduced_by_groups": {"groups": str(observed_n), "events": str(observed_n)},
        "full_by_fillnull_null": {"groups": str(observed_n), "events": str(observed_n)},
        "preflight_raw": {"raw": str(observed_n + 10)},
    }
    assertions = []
    for name, cond in prof["expectations"].items():
        ok = str(reps[name][next(iter(cond))]) == str(next(iter(cond.values())))
        assertions.append({"name": f"expect.{name}", "ok": ok})
    if mode == "acceptance":
        missing = max(0, expected_n - observed_n)
        unexpected = 1 if substitution else 0
        ms = {"expected_total": expected_n, "observed_total": observed_n,
              "missing_count": missing, "unexpected_count": unexpected,
              "duplicate_count": 0, "ambiguous_count": 0,
              "exact_match": not (missing or unexpected or substitution)}
        assertions.append({"name": "multiset_exact_match.index", "ok": ms["exact_match"]})
        if substitution:
            ms["missing_count"] = 1
            status = "failed"
    else:
        status = "baseline_defect_reproduced"
        reps["full_by_no_fillnull"] = {"groups": "0"}
        reps["minimal_by_control"] = {"groups": str(observed_n), "events": str(observed_n)}
    result = {
        "mode": mode, "mock_only": False, "status": status,
        "window": prof["window"], "scope": {"index": "linux", "sourcetype": "ixe:auditbeat"},
        "probes": reps, "assertions": assertions,
        "statuses": {"ingestion": status.upper() if mode == "acceptance" else "NOT_RUN",
                     "cim_summary": "aggregate_only",
                     "endpoint_reconciliation": "NOT_JOINED",
                     "fim_controls": "BLOCKED" if missing_evidence else "PASS"},
    }
    if mode == "acceptance" and not missing_evidence:
        result["multiset"] = {"spool": ms, "index": ms}
    pres = res / f"live-{run_id}.json"
    write_json(pres, result)
    return {"run_id": run_id, "scope": "marker_cohort",
            "configuration": {"mode": mode,
                              "profile": f"results/profiles/{run_id}.json",
                              "result": f"results/live-{run_id}.json"},
            "artifacts": {f"results/profiles/{run_id}.json": sha256_file(pprof),
                          f"results/live-{run_id}.json": sha256_file(pres)}}


def _synthetic_benchmark_run(res: Path, run_id: str = "SYNTH-BENCH") -> dict:
    p = res / "benchmark-synth.json"
    write_json(p, {"schema_version": 1, "evidence_id": run_id, "status": "BLOCKED",
                   "measured_metrics": {}, "blocked_metrics": []})
    return {"run_id": run_id, "scope": "matched_workload_partial",
            "configuration": {"mode": "benchmark", "benchmark": "results/benchmark-synth.json"},
            "artifacts": {"results/benchmark-synth.json": sha256_file(p)}}


def self_test(base_res: Path, private_compat: dict | None, private_map: dict | None) -> dict:
    checks = []
    details = {}
    corruption = None
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        static_files = ["rule_input.v1.json", "predictions.v1.json", "measurements.v1.json",
                        "gate1-self-test.json", "mapping-alternatives-20261227.json",
                        "benchmark.json"]
        def prep(name):
            d = root / name
            (d / "results" / "profiles").mkdir(parents=True, exist_ok=True)
            for f in static_files:
                if (base_res / f).is_file():
                    shutil.copy2(base_res / f, d / "results" / f)
            return d
        gate1_st = load(base_res / "gate1-self-test.json")
        grouping = run_grouping_tests()
        stable = reconcile_stable_ids(load(base_res / "rule_input.v1.json"),
                                      private_compat, private_map)
        alt = load(base_res / "mapping-alternatives-20261227.json") if (base_res / "mapping-alternatives-20261227.json").is_file() else None

        # 1. Archived failed run replay (never invent missing IDs).
        d = prep("archived")
        res = d / "results"
        archive_run = _synthetic_run(res, "ARCH-NOT-USED", "baseline", 1, 1, False, False)
        archive_bench = _synthetic_benchmark_run(res)
        # Copy actual archived failed profile + result verbatim, keyed by their run_id.
        for rel in ("profiles/acceptance-20261227-full.json", "live-acceptance-20261227-full.json"):
            shutil.copy2(base_res / rel, res / rel)
        arch_id = "v3-full-IXEV3FULL7B41"
        runs_obj = {
            "schema_version": SCHEMA_VERSION,
            "roles": {"baseline": "ARCH-NOT-USED", "acceptance": arch_id, "benchmark": "SYNTH-BENCH"},
            "runs": {"ARCH-NOT-USED": archive_run, "SYNTH-BENCH": archive_bench,
                     arch_id: {"run_id": arch_id, "scope": "marker_cohort",
                               "configuration": {"mode": "acceptance",
                                                 "profile": "results/profiles/acceptance-20261227-full.json",
                                                 "result": "results/live-acceptance-20261227-full.json"},
                               "artifacts": {
                                   "results/profiles/acceptance-20261227-full.json": sha256_file(res / "profiles/acceptance-20261227-full.json"),
                                   "results/live-acceptance-20261227-full.json": sha256_file(res / "live-acceptance-20261227-full.json")}}},
        }
        write_json(res / "runs.json", runs_obj)
        loaded = load_runs(res / "runs.json", res)
        derive_and_write(res, loaded, private_compat, private_map, gate1_st, grouping, stable, alt, False)
        chk = load(res / "checks.json")
        arch = next(c for c in chk["checks"] if c["name"] == "identity_multiset_reconciliation")
        a = arch["actual"]["archive_aggregate"]
        ok = (chk["statuses"]["remediation_acceptance"] == "failed"
              and a["expected_total"] == 2500 and a["observed_total"] == 2487
              and a["aggregate_missing_count"] == 13 and a["missing_ids_published"] is False
              and not validate_reports(res))
        checks.append({"name": "archived_failed_run_replay", "ok": ok})
        if not ok:
            details["archived_failed_run_replay"] = {"actual": a, "errors": validate_reports(res),
                                                     "checks_status": chk.get("statuses")}

        # 2. Synthetic clean run of a different size, same-count substitution, missing evidence.
        for name, exp_n, obs_n, subst, miss_ev, want_status in [
            ("synthetic_clean_50", 50, 50, False, False, "passed"),
            ("synthetic_substitution_50", 50, 50, True, False, "failed"),
            ("synthetic_missing_evidence", 50, 50, False, True, "blocked"),
        ]:
            d = prep(name)
            res = d / "results"
            base = _synthetic_run(res, "SYNTH-BASE", "baseline", 1, 10, False, False)
            acc = _synthetic_run(res, "SYNTH-ACC", "acceptance", exp_n, obs_n, subst, miss_ev)
            bench = _synthetic_benchmark_run(res)
            write_json(res / "runs.json", {
                "schema_version": SCHEMA_VERSION,
                "roles": {"baseline": "SYNTH-BASE", "acceptance": "SYNTH-ACC", "benchmark": "SYNTH-BENCH"},
                "runs": {"SYNTH-BASE": base, "SYNTH-ACC": acc, "SYNTH-BENCH": bench},
            })
            loaded = load_runs(res / "runs.json", res)
            derive_and_write(res, loaded, private_compat, private_map, gate1_st, grouping, stable, alt, False)
            chk = load(res / "checks.json")
            ms = next(c for c in chk["checks"] if c["name"] == "identity_multiset_reconciliation")["actual"]
            ok = (chk["statuses"]["remediation_acceptance"] == want_status
                  and ms["expected_total"] == exp_n and ms["observed_total"] == obs_n
                  and str(exp_n) in chk["reason"] and not validate_reports(res))
            if subst:
                ok = ok and ms["missing"] == 1 and ms["unexpected"] == 1
            if miss_ev:
                ok = ok and chk["statuses"]["fim_controls"] == "BLOCKED"
            checks.append({"name": name, "ok": ok, "status": want_status})
            if not ok:
                details[name] = {"statuses": chk["statuses"], "ms": ms, "errors": validate_reports(res)}

        # 3. Deterministic double rebuild preserving original artifact hashes.
        d = prep("determinism")
        res = d / "results"
        base = _synthetic_run(res, "SYNTH-BASE", "baseline", 1, 10, False, False)
        acc = _synthetic_run(res, "SYNTH-ACC", "acceptance", 40, 40, False, False)
        bench = _synthetic_benchmark_run(res)
        write_json(res / "runs.json", {
            "schema_version": SCHEMA_VERSION,
            "roles": {"baseline": "SYNTH-BASE", "acceptance": "SYNTH-ACC", "benchmark": "SYNTH-BENCH"},
            "runs": {"SYNTH-BASE": base, "SYNTH-ACC": acc, "SYNTH-BENCH": bench},
        })
        input_before = {f: sha256_file(res / f) for f in ("rule_input.v1.json", "predictions.v1.json",
                                                          "measurements.v1.json", "live-SYNTH-ACC.json",
                                                          "profiles/SYNTH-ACC.json", "runs.json")}
        loaded = load_runs(res / "runs.json", res)
        derive_and_write(res, loaded, private_compat, private_map, gate1_st, grouping, stable, alt, False)
        first = {f.name: sha256_file(f) for f in sorted(res.iterdir()) if f.is_file()}
        derive_and_write(res, loaded, private_compat, private_map, gate1_st, grouping, stable, alt, False)
        second = {f.name: sha256_file(f) for f in sorted(res.iterdir()) if f.is_file()}
        inputs_unchanged = all(sha256_file(res / k) == v for k, v in input_before.items())
        checks.append({"name": "deterministic_double_rebuild",
                       "ok": first == second and inputs_unchanged})
        if first != second or not inputs_unchanged:
            details["deterministic_double_rebuild"] = {
                "differing_outputs": sorted(k for k in set(first) | set(second) if first.get(k) != second.get(k)),
                "changed_inputs": sorted(k for k, v in input_before.items() if sha256_file(res / k) != v)}
        corruption = corruption_tests(res)
        checks.append({"name": "corruption_tests_reject_all", "ok": corruption["status"] == "PASS"})
        if corruption["status"] != "PASS":
            details["corruption_tests_reject_all"] = corruption

        # 4. Rejection of mixed runs, mocks posing as live, stale hashes, contradictory assertions.
        for name, fn in [
            ("reject_mixed_run", lambda doc: doc["roles"].update({"acceptance": doc["roles"]["baseline"]})),
            ("reject_mock_as_live", lambda doc: doc["runs"][doc["roles"]["baseline"]]["configuration"].update({"mock": True})),
            ("reject_stale_hash", lambda doc: doc["runs"][doc["roles"]["baseline"]]["artifacts"].update({"results/live-SYNTH-BASE.json": "0" * 64})),
        ]:
            d = prep(name)
            res = d / "results"
            base = _synthetic_run(res, "SYNTH-BASE", "baseline", 1, 10, False, False)
            acc = _synthetic_run(res, "SYNTH-ACC", "acceptance", 40, 40, False, False)
            bench = _synthetic_benchmark_run(res)
            doc = {"schema_version": SCHEMA_VERSION,
                   "roles": {"baseline": "SYNTH-BASE", "acceptance": "SYNTH-ACC", "benchmark": "SYNTH-BENCH"},
                   "runs": {"SYNTH-BASE": base, "SYNTH-ACC": acc, "SYNTH-BENCH": bench}}
            fn(doc)
            write_json(res / "runs.json", doc)
            errors = load_runs(res / "runs.json", res)["errors"]
            checks.append({"name": name, "ok": bool(errors)})
            if not errors:
                details[name] = "validator unexpectedly accepted corruption"
        d = prep("reject_contradictory")
        res = d / "results"
        base = _synthetic_run(res, "SYNTH-BASE", "baseline", 1, 10, False, False)
        acc = _synthetic_run(res, "SYNTH-ACC", "acceptance", 40, 40, False, False)
        bench = _synthetic_benchmark_run(res)
        bad = load(res / "live-SYNTH-BASE.json")
        bad["assertions"][0]["ok"] = False
        write_json(res / "live-SYNTH-BASE.json", bad)
        base["artifacts"]["results/live-SYNTH-BASE.json"] = sha256_file(res / "live-SYNTH-BASE.json")
        write_json(res / "runs.json", {
            "schema_version": SCHEMA_VERSION,
            "roles": {"baseline": "SYNTH-BASE", "acceptance": "SYNTH-ACC", "benchmark": "SYNTH-BENCH"},
            "runs": {"SYNTH-BASE": base, "SYNTH-ACC": acc, "SYNTH-BENCH": bench}})
        errs = load_runs(res / "runs.json", res)["errors"]
        checks.append({"name": "reject_contradictory_assertions",
                       "ok": any("contradictory" in e for e in errs)})
        if not any("contradictory" in e for e in errs):
            details["reject_contradictory_assertions"] = errs

        # 5. Stable-ID reconciliation and representative grouping tests.
        checks.append({"name": "stable_id_reconciliation_both_directions",
                       "ok": stable["status"] == "PASS" and stable["prior_total_rules"] == 267
                             and stable["current_total_rules"] == 263
                             and stable["prior_only_stable_ids"] == []
                             and stable["current_only_stable_ids"] == []
                             and stable["unmapped_prior_names_count"] == 4
                             and stable["documented_differences"]["exclusions_unmapped_prior_rule_entries"] == 4
                             and stable["prior_duplicate_stable_ids"] == {}
                             and stable["current_duplicate_stable_ids"] == {}})
        checks.append({"name": "representative_grouping_tests", "ok": grouping["status"] == "PASS"})

    failed = [c["name"] for c in checks if not c["ok"]]
    out = {"self_test": "PASS" if not failed else "FAIL", "mock_only": True,
           "checks": checks, "failed": failed, "failure_details": details}
    if corruption is not None:
        out["corruption"] = corruption
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(RESULTS))
    ap.add_argument("--runs", default=str(RUNS_DEFAULT))
    ap.add_argument("--private-compat", help="Private v2 verdicts for verdict-diff.csv ONLY (outside repo)")
    ap.add_argument("--private-map", default="/tmp/opencode/ix-escu-v3/private_rule_id_map.json")
    ap.add_argument("--verify", action="store_true", help="Validate reports and corruption tests only")
    ap.add_argument("--self-test", action="store_true", help="Offline replay/synthetic/determinism regression suite")
    ap.add_argument("--out-corruption", help="Write corruption test JSON result")
    ap.add_argument("--out-self-test", help="Write self-test JSON result")
    args = ap.parse_args()
    res = Path(args.results)
    compat = load(args.private_compat) if args.private_compat and Path(args.private_compat).is_file() else None
    pmap = load(args.private_map) if Path(args.private_map).is_file() else None
    if args.verify:
        errs = validate_reports(res)
        ct = corruption_tests(res)
        if args.out_corruption:
            Path(args.out_corruption).parent.mkdir(parents=True, exist_ok=True)
            write_json(Path(args.out_corruption), ct)
        print("VERIFY", "PASS" if not errs and ct["status"] == "PASS" else "FAIL",
              "errors", len(errs), "corruption", ct["status"], "failed", ct["failed"])
        if errs:
            print(*errs[:12], sep="\n", file=sys.stderr)
        return 0 if not errs and ct["status"] == "PASS" else 1
    if args.self_test:
        st = self_test(res, compat, pmap)
        ct = st.get("corruption")
        if args.out_corruption and ct is not None:
            Path(args.out_corruption).parent.mkdir(parents=True, exist_ok=True)
            write_json(Path(args.out_corruption), ct)
        if args.out_self_test:
            Path(args.out_self_test).parent.mkdir(parents=True, exist_ok=True)
            write_json(Path(args.out_self_test), st)
        print("REPORT_BUILDER_SELF_TEST", st["self_test"], "checks", len(st["checks"]), "failed", st["failed"])
        return 0 if st["self_test"] == "PASS" else 1
    loaded = load_runs(Path(args.runs), res)
    if loaded["errors"]:
        print("RUN INPUT VALIDATION FAIL", loaded["errors"][:12], file=sys.stderr)
        return 2
    gate1_st = load(res / "gate1-self-test.json")
    stable = reconcile_stable_ids(load(res / "rule_input.v1.json"), compat, pmap)
    grouping = run_grouping_tests()
    alt = load(res / "mapping-alternatives-20261227.json") if (res / "mapping-alternatives-20261227.json").is_file() else None
    out = derive_and_write(res, loaded, compat, pmap, gate1_st, grouping, stable, alt)
    ct = corruption_tests(res)
    if args.out_corruption:
        Path(args.out_corruption).parent.mkdir(parents=True, exist_ok=True)
        write_json(Path(args.out_corruption), ct)
    print(f"REPORTS OK {out} corruption={ct['status']}")
    return 0 if ct["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
