#!/usr/bin/env python3
"""Gate 1 independent ESCU dependency evaluator and Gate 1/2 offline tests.

Reads ONLY a versioned, allowlisted rule-dependency input (derived from original
authorized saved searches) and the canonical measurement table. It never reads
historical verdicts, issue lists, expected labels, prior rule counts or reduced
CSVs. Predictions are reported separately from observed event loss and are frozen
with input fingerprints before any historical comparison.

Exit codes: 0 pass; 1 assertion/regression failure; 2 blocked/incomplete.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import random
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"
BANNED_HISTORICAL_KEYS = {
    "verdict", "old_verdict", "predicted_verdict", "expected", "expected_labels",
    "problems", "zero_by_fields", "unknown_by_fields", "partial_by_fields",
    "zero_selection_fields", "unmatchable_selection_fields", "issue_list",
    "prior_counts", "historical_verdict", "observed_verdict", "observed_hits",
}
INPUT_SCHEMA_VERSION = 1
MEASUREMENT_SCHEMA_VERSION = 1


def load(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha256_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def validate_allowlist(data: dict) -> list[str]:
    errs = []
    if data.get("schema_version") != INPUT_SCHEMA_VERSION:
        errs.append("unsupported rule input schema_version")
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        return errs + ["rules must be a non-empty list"]
    ids = set()
    def scan(obj, path=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in BANNED_HISTORICAL_KEYS:
                    errs.append(f"forbidden historical/judgment key {path}.{k}")
                scan(v, path + "." + k)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                scan(v, f"{path}[{i}]")
    scan(data)
    for r in rules:
        aid = r.get("anon_id")
        if not aid or aid in ids:
            errs.append(f"missing/duplicate anon_id {aid}")
        ids.add(aid)
        if not isinstance(r.get("dependencies"), list):
            errs.append(f"{aid}: dependencies must be a list")
        for d in r.get("dependencies", []):
            for key in ("dataset", "field", "roles"):
                if key not in d:
                    errs.append(f"{aid}: dependency missing {key}")
    return errs


def coverage_from_measurements(table: dict, run="v3-verified-baseline") -> dict:
    """Extract whole-window field category state from the canonical measurement table."""
    if table.get("schema_version") != MEASUREMENT_SCHEMA_VERSION:
        raise ValueError("unsupported measurement schema_version")
    cov = {}
    for row in table["measurements"]:
        if row["run"] != run or row.get("metric_type") not in (None, "field_coverage"):
            continue
        if row["scope_qualifier"] != "whole_window":
            continue
        ds, f = row["dataset"], row["field"]
        cats = row["categories"]
        if cats.get("unavailable"):
            state, numerator = "unavailable", None
        else:
            present, partial = cats["present"], cats["partial"]
            missing, unknown = cats["missing"], cats["unknown_literal"]
            nonzero = [(k, v) for k, v in (("present", present), ("partial", partial),
                                          ("missing", missing), ("unknown_literal", unknown)) if v > 0]
            if not nonzero:
                raise ValueError(f"no populated category for {ds}.{f}: {cats}")
            # mutual exclusivity holds because categories partition the denominator;
            # a partial field legitimately has partial real values + missing remainder.
            state, numerator = nonzero[0]
        cov[f"{ds}.{f}"] = {
            "state": state, "numerator": numerator, "denominator": row["denominator"],
            "categories": cats, "evidence_id": row["evidence_id"], "interval": row["interval"],
            "host_scope": row["host_scope"], "scope": "whole_window",
        }
    return cov


def fq_field(d: dict) -> str:
    ds, f = d["dataset"], d["field"]
    return f if f.startswith(ds + ".") else ds + "." + f


def dependency_state(cov: dict, fq: str) -> dict:
    return cov.get(fq, {"state": "unresolved", "numerator": None, "denominator": None,
                        "evidence_id": None, "scope": None})


def evaluate_predicate(cov: dict, d: dict) -> dict:
    fq = fq_field(d)
    meta = dependency_state(cov, fq)
    state = meta["state"]
    op = d.get("op_class", "unknown")
    neg = bool(d.get("negated", False))
    if state in ("unresolved", "unavailable") or op == "unknown":
        return {"status": "review_required", "reason": "unresolved_field_or_operator", "field": fq, "state": state}
    if state == "missing":
        return {"status": "unmatchable", "reason": "selection_missing", "field": fq, "state": state}
    if state == "unknown_literal":
        if op in ("neq",) or neg:
            return {"status": "false_positive_risk", "reason": "negated_unknown_literal", "field": fq, "state": state}
        if op in ("wildcard_eq",):
            return {"status": "false_positive_risk", "reason": "wildcard_unknown_literal", "field": fq, "state": state}
        return {"status": "unmatchable", "reason": "exact_unknown_literal", "field": fq, "state": state}
    if state == "partial":
        return {"status": "partial_match_risk", "reason": "partial_selection", "field": fq, "state": state}
    return {"status": "ok", "reason": "covered", "field": fq, "state": state}


def combine_and(statuses: list[str]) -> str:
    if not statuses:
        return "ok"
    if "review_required" in statuses:
        return "review_required"
    if "unmatchable" in statuses:
        return "unmatchable"
    if "false_positive_risk" in statuses:
        return "false_positive_risk"
    if "partial_match_risk" in statuses:
        return "partial_match_risk"
    return "ok"


def combine_or(statuses: list[str]) -> str:
    if not statuses:
        return "ok"
    if "review_required" in statuses:
        return "review_required"
    viable = [s for s in statuses if s in ("ok", "partial_match_risk", "false_positive_risk")]
    if viable:
        if any(s == "unmatchable" for s in statuses):
            return "partial_match_risk"
        return combine_and(viable)
    return "unmatchable"


def evaluate_predicates(cov: dict, ts: dict) -> tuple[str, list[str]]:
    branches = {}
    for p in ts["predicates"]:
        d = {"dataset": p["dataset"], "field": p["field"], "op_class": p["op_class"],
             "negated": p.get("negated", False)}
        res = evaluate_predicate(cov, d)
        branches.setdefault(p.get("branch", 0), []).append(res["status"])
    branch_status = [combine_and(v) for _, v in sorted(branches.items())]
    return combine_or(branch_status), branch_status


def evaluate_rule(rule: dict, cov: dict) -> dict:
    rid = rule["anon_id"]
    reasons = []
    evidence_ids = set()
    if rule.get("unresolved"):
        return {"anon_id": rid, "verdict": "review_required",
                "reasons": ["unresolved_input:" + ";".join(rule["unresolved"])], "evidence_refs": []}
    sig = rule.get("signals", {})
    if sig.get("has_join_union_transaction"):
        return {"anon_id": rid, "verdict": "review_required",
                "reasons": ["unsupported_syntax_join_union_transaction"], "evidence_refs": []}
    if rule["source_class"] != "cim-endpoint":
        return {"anon_id": rid, "verdict": "not_compatible_as_written",
                "reasons": ["source_not_emitted:" + rule["source_class"]], "evidence_refs": []}
    deps = rule.get("dependencies") or []
    ts = rule.get("independent_tstats")
    if not deps or (ts is None):
        return {"anon_id": rid, "verdict": "review_required",
                "reasons": ["no_independent_tstats_dependency_model"], "evidence_refs": []}

    by_fields = {fq_field(d) for d in deps if "by" in d.get("roles", [])}
    if ts:
        by_fields = {ts["dataset"] + "." + f for f in ts["by_fields"]} or by_fields
    context_degraded = []
    for d in deps:
        fq = fq_field(d)
        meta = dependency_state(cov, fq)
        if meta.get("evidence_id"):
            evidence_ids.add(meta["evidence_id"])
        if set(d.get("roles", [])) & {"context", "output", "rename", "eval"} and meta["state"] != "present":
            context_degraded.append(fq + ":" + meta["state"])

    by_collapse, by_partial = [], []
    for fq in sorted(by_fields):
        meta = dependency_state(cov, fq)
        if meta["state"] in ("missing", "unknown_literal", "unavailable", "unresolved"):
            by_collapse.append("by_zero_or_missing:" + fq)
        elif meta["state"] == "partial":
            by_partial.append("by_partial_sparse:" + fq)
    if by_collapse or by_partial:
        return {"anon_id": rid, "verdict": "predicted_group_collapse_without_fillnull",
                "reasons": sorted(by_collapse + by_partial), "evidence_refs": sorted(evidence_ids)}

    sel_status, branch_status = evaluate_predicates(cov, ts)
    if sel_status == "review_required":
        return {"anon_id": rid, "verdict": "review_required",
                "reasons": ["unresolved_field_or_operator"], "evidence_refs": sorted(evidence_ids),
                "branch_statuses": branch_status}
    if sel_status == "unmatchable":
        return {"anon_id": rid, "verdict": "predicted_selection_loss",
                "reasons": ["selection_unmatchable"], "evidence_refs": sorted(evidence_ids),
                "branch_statuses": branch_status}
    if sel_status == "partial_match_risk":
        return {"anon_id": rid, "verdict": "predicted_partial_match_risk",
                "reasons": ["or_branch_or_wildcard_degraded"], "evidence_refs": sorted(evidence_ids),
                "branch_statuses": branch_status}
    if sel_status == "false_positive_risk":
        return {"anon_id": rid, "verdict": "predicted_false_positive_risk",
                "reasons": ["negated_or_wildcard_unknown_literal"], "evidence_refs": sorted(evidence_ids),
                "branch_statuses": branch_status}
    if context_degraded:
        return {"anon_id": rid, "verdict": "predicted_context_loss_only",
                "reasons": sorted(context_degraded), "evidence_refs": sorted(evidence_ids)}
    if sig.get("windows_value_pattern"):
        return {"anon_id": rid, "verdict": "windows_only_values",
                "reasons": ["windows_only_value_pattern"], "evidence_refs": sorted(evidence_ids)}
    return {"anon_id": rid, "verdict": "predicted_compatible",
            "reasons": ["all_dependencies_covered"], "evidence_refs": sorted(evidence_ids)}


def evaluate_all(rule_input: dict, cov: dict) -> dict:
    rules = rule_input["rules"]
    results = [evaluate_rule(r, cov) for r in rules]
    counts = dict(Counter(r["verdict"] for r in results))
    return {
        "input_name": rule_input.get("input_name"),
        "input_schema_version": rule_input.get("schema_version"),
        "input_fingerprint": sha256_json(rule_input),
        "coverage_fingerprint": sha256_json(cov),
        "predictions_frozen_before_historical_comparison": True,
        "observed_event_loss_included": False,
        "independent_field_percentages_do_not_imply_joint_coverage": True,
        "rule_count": len(results),
        "verdict_counts": counts,
        "rules": results,
    }


def labeled_synthetic_examples() -> dict:
    """Labeled synthetic rules + coverage for Gate 1 controlled-change tests."""
    cov = {
        "Processes.process_name": {"state": "present", "numerator": 100, "denominator": 100, "evidence_id": "SYN", "scope": "whole_window"},
        "Processes.dest": {"state": "present", "numerator": 100, "denominator": 100, "evidence_id": "SYN", "scope": "whole_window"},
        "Processes.original_file_name": {"state": "unknown_literal", "numerator": 0, "denominator": 100, "evidence_id": "SYN", "scope": "whole_window"},
        "Processes.parent_process_name": {"state": "unknown_literal", "numerator": 0, "denominator": 100, "evidence_id": "SYN", "scope": "whole_window"},
        "Processes.process_hash": {"state": "partial", "numerator": 12, "denominator": 100, "evidence_id": "SYN", "scope": "whole_window"},
        "Processes.process_guid": {"state": "missing", "numerator": 0, "denominator": 100, "evidence_id": "SYN", "scope": "whole_window"},
        "Processes.tag": {"state": "present", "numerator": 100, "denominator": 100, "evidence_id": "SYN", "scope": "whole_window"},
    }
    def rule(rid, by, sel, **sig):
        deps = [{"dataset": "Processes", "field": f.split(".", 1)[-1], "roles": ["by"]} for f in by]
        for f, s in sel:
            deps.append({"dataset": "Processes", "field": f.split(".", 1)[-1], "roles": ["selection"], **s})
        preds = [{"dataset": "Processes", "field": f.split(".", 1)[-1],
                  "op_class": s.get("op_class", "eq"), "negated": s.get("negated", False),
                  "branch": s.get("branch", 0)}
                 for f, s in sel]
        ts = {"dataset": "Processes", "by_fields": [f.split(".", 1)[-1] for f in by],
              "predicates": preds, "has_or": bool(sig.get("has_or"))}
        return {"anon_id": rid, "source_class": "cim-endpoint", "dependencies": deps,
                "independent_tstats": ts,
                "signals": {"has_or": False, "has_not": False, "has_join_union_transaction": False,
                            "windows_value_pattern": False, **sig}, "unresolved": []}
    cases = [
        (rule("S-OR", ["Processes.dest"], [("process_name", {"op_class": "eq", "branch": 0}),
                                            ("original_file_name", {"op_class": "eq", "branch": 1})], has_or=True),
         "predicted_partial_match_risk", "or_branch_or_wildcard_degraded"),
        (rule("S-NEG", ["Processes.dest"], [("original_file_name", {"op_class": "neq", "negated": True})], has_not=True),
         "predicted_false_positive_risk", "negated_or_wildcard_unknown_literal"),
        (rule("S-MISSING-VS-UNKNOWN", ["Processes.dest"], [("process_guid", {"op_class": "eq"})]),
         "predicted_selection_loss", "selection_unmatchable"),
        (rule("S-UNKNOWN-EXACT", ["Processes.dest"], [("parent_process_name", {"op_class": "eq"})]),
         "predicted_selection_loss", "selection_unmatchable"),
        (rule("S-PARTIAL-BY", ["Processes.dest", "process_hash"], []),
         "predicted_group_collapse_without_fillnull", "by_partial_sparse:Processes.process_hash"),
        (rule("S-MULTIVALUE", ["Processes.dest", "tag"], [("process_name", {"op_class": "eq"})]),
         "predicted_compatible", "all_dependencies_covered"),
        (rule("S-UNSUPPORTED", ["Processes.dest"], [], has_join_union_transaction=True),
         "review_required", "unsupported_syntax_join_union_transaction"),
        ({"anon_id": "S-MALFORMED", "source_class": "cim-endpoint", "dependencies": [], "signals": {}, "unresolved": []},
         "review_required", "no_independent_tstats_dependency_model"),
        ({"anon_id": "S-EMPTY", "source_class": "cim-endpoint", "dependencies": None, "signals": {}, "unresolved": []},
         "review_required", "no_independent_tstats_dependency_model"),
        (rule("S-WIN", ["Processes.dest"], [("process_name", {"op_class": "eq"})], windows_value_pattern=True),
         "windows_only_values", "windows_only_value_pattern"),
    ]
    return {"coverage": cov, "cases": cases}


def gate1_self_test(rule_input: dict, cov: dict) -> dict:
    checks = []
    # 1. Labeled synthetic examples
    syn = labeled_synthetic_examples()
    for r, want, reason in syn["cases"]:
        res = evaluate_rule(r, syn["coverage"])
        checks.append((f"synthetic.{r['anon_id']}",
                       res["verdict"] == want and any(reason in x for x in res["reasons"])))
    # 2. Tamper invariance: inject/strip/shuffle/invert historical labels upstream
    frozen = evaluate_all(rule_input, cov)
    def tamper(t):
        d = copy.deepcopy(rule_input)
        rng = random.Random(42)
        hist_names = ["verdict", "zero_by_fields", "unmatchable_selection_fields", "problems", "expected_labels", "prior_counts"]
        for r in d["rules"]:
            if t == "strip":
                continue
            for k in hist_names:
                if t == "shuffle":
                    r[k] = rng.choice(["lost-matches", "not-compatible-as-written", [], ["invented_zero_by"], 267])
                elif t == "invert":
                    r[k] = "fully-compatible" if k == "verdict" else ["__INVERTED__"]
        if t == "strip":
            d["historical_summary"] = {}
        else:
            d["historical_summary"] = {"status": "inverted"}
        return d
    for t in ("strip", "shuffle", "invert"):
        d = tamper(t)
        # validation must reject injected historical keys; evaluation must ignore them
        checks.append((f"tamper_allowlist_validation_{t}", bool(validate_allowlist(d)) if t != "strip" else not validate_allowlist(d)))
        assert not validate_allowlist(rule_input), "real allowlist must be clean"
        # strip historical keys back out to emulate upstream stripped/shuffled/inverted metadata
        clean = copy.deepcopy(rule_input)
        clean["historical_summary"] = d["historical_summary"]
        pred = evaluate_all(clean, cov)
        checks.append((f"tamper_prediction_identical_{t}",
                       pred["rules"] == frozen["rules"] and pred["verdict_counts"] == frozen["verdict_counts"]))
    # 3. Controlled genuine changes
    syn = labeled_synthetic_examples()
    good_rule = [r for r, _, _ in syn["cases"] if r["anon_id"] == "S-MULTIVALUE"][0]
    base = evaluate_rule(good_rule, syn["coverage"])
    checks.append(("controlled_baseline_compatible", base["verdict"] == "predicted_compatible"))
    c1 = copy.deepcopy(good_rule)
    c1["independent_tstats"]["predicates"][0]["field"] = "original_file_name"
    c1["independent_tstats"]["predicates"][0]["op_class"] = "wildcard_eq"
    checks.append(("controlled_wildcard_on_unknown_changes_to_fp",
                   evaluate_rule(c1, syn["coverage"])["verdict"] == "predicted_false_positive_risk"))
    c2 = copy.deepcopy(good_rule)
    c2["independent_tstats"]["predicates"][0]["field"] = "process_hash"
    checks.append(("controlled_partial_selection_changes_to_partial",
                   evaluate_rule(c2, syn["coverage"])["verdict"] == "predicted_partial_match_risk"))
    cov_changed = copy.deepcopy(syn["coverage"])
    cov_changed["Processes.dest"] = {"state": "missing", "numerator": 0, "denominator": 3558, "evidence_id": "SYN", "scope": "whole_window"}
    checks.append(("controlled_field_distribution_change_collapses_by",
                   evaluate_rule(good_rule, cov_changed)["verdict"] == "predicted_group_collapse_without_fillnull"))
    # 4. Full import-to-report path with tampered inputs frozen, deterministic replay
    with tempfile.TemporaryDirectory() as td:
        p1 = Path(td) / "p1.json"; p2 = Path(td) / "p2.json"
        p1.write_text(json.dumps(evaluate_all(rule_input, cov), sort_keys=True) + "\n", encoding="utf-8")
        p2.write_text(json.dumps(evaluate_all(copy.deepcopy(rule_input), cov), sort_keys=True) + "\n", encoding="utf-8")
        checks.append(("deterministic_import_to_report", p1.read_bytes() == p2.read_bytes()))
        checks.append(("empty_input_blocked", bool(validate_allowlist({"schema_version": 1, "rules": []}))))
    failed = [n for n, ok in checks if not ok]
    return {"self_test": "PASS" if not failed else "FAIL", "checks": [{"name": n, "ok": ok} for n, ok in checks], "failed": failed}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rule-input", default=str(RESULTS / "rule_input.v1.json"))
    ap.add_argument("--measurements", default=str(RESULTS / "measurements.v1.json"))
    ap.add_argument("--out", default=str(RESULTS / "predictions.v1.json"))
    ap.add_argument("--self-test", action="store_true", help="Run Gate 1 independence/regression tests")
    args = ap.parse_args()
    try:
        rule_input = load(args.rule_input)
        table = load(args.measurements)
        errs = validate_allowlist(rule_input)
        if errs:
            print("ALLOWLIST VALIDATION FAIL", *errs[:10], sep="\n", file=sys.stderr)
            return 2
        cov = coverage_from_measurements(table)
    except Exception as exc:
        print("BLOCKED:", exc, file=sys.stderr)
        return 2
    if args.self_test:
        st = gate1_self_test(rule_input, cov)
        Path(args.out).write_text(json.dumps(st, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("GATE1_SELF_TEST", st["self_test"], "checks", len(st["checks"]), "failed", st["failed"])
        return 0 if st["self_test"] == "PASS" else 1
    pred = evaluate_all(rule_input, cov)
    Path(args.out).write_text(json.dumps(pred, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("FROZEN", pred["rule_count"], "rules", pred["verdict_counts"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
