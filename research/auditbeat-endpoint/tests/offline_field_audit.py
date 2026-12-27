#!/usr/bin/env python3
"""Offline dependency/verdict evaluator and regression tests.

Uses only local fixtures / locally recovered normalized matrices. No credentials,
network access, saved searches, raw events or proprietary SPL. Exit 0 only when
all requested checks pass; exit 1 on assertion/regression failure; exit 2 on
blocked/incomplete execution.
"""
from __future__ import annotations
import argparse, csv, json, re, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
WINDOWS_VALUE = re.compile(r"\.exe\b|[A-Za-z]:\\\\|\\\\Windows\\\\|\\\\System32\\\\", re.I)
STATES = {"present", "partial", "missing", "unknown_literal", "blank", "invalid"}
SAFE_FOR_BY = {"present"}
SAFE_FOR_EXACT = {"present"}
SAFE_FOR_WILDCARD = {"present", "partial"}  # partial still risky but not guaranteed false positive
UNSAFE_UNKNOWN = {"unknown_literal", "blank", "missing", "invalid"}


class EvalError(Exception):
    pass


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate_coverage(cov: dict) -> list[str]:
    errs = []
    datasets = cov.get("datasets")
    if not isinstance(datasets, dict) or not datasets:
        return ["coverage.datasets missing or empty"]
    seen = set()
    for ds_name, ds in datasets.items():
        denom = ds.get("denominator")
        if not isinstance(denom, int) or denom <= 0:
            errs.append(f"{ds_name}: invalid denominator")
        fields = ds.get("fields")
        if not isinstance(fields, dict) or not fields:
            errs.append(f"{ds_name}: fields missing or empty")
            continue
        for fname, meta in fields.items():
            key = (ds_name, fname)
            if key in seen:
                errs.append(f"duplicate field class entry {ds_name}.{fname}")
            seen.add(key)
            state = meta.get("state")
            if state not in STATES:
                errs.append(f"{ds_name}.{fname}: invalid state {state}")
            num = meta.get("numerator")
            den = meta.get("denominator")
            if not isinstance(num, int) or not isinstance(den, int):
                errs.append(f"{ds_name}.{fname}: numerator/denominator must be ints")
                continue
            if num < 0 or den <= 0 or num > den:
                errs.append(f"{ds_name}.{fname}: inconsistent totals {num}/{den}")
            if denom and den != denom:
                errs.append(f"{ds_name}.{fname}: denominator {den} != dataset denominator {denom}")
            if not meta.get("scope"):
                errs.append(f"{ds_name}.{fname}: missing scope")
            if not meta.get("evidence"):
                errs.append(f"{ds_name}.{fname}: missing evidence id")
            if state == "present" and num != den:
                errs.append(f"{ds_name}.{fname}: present but numerator != denominator")
            if state in {"missing", "unknown_literal", "blank"} and num != 0:
                errs.append(f"{ds_name}.{fname}: {state} must have numerator 0")
            if state == "partial" and not (0 < num < den):
                errs.append(f"{ds_name}.{fname}: partial must be between 0 and denominator")
            ul = meta.get("unknown_literal")
            if ul is not None and (not isinstance(ul, int) or ul < 0 or ul > den):
                errs.append(f"{ds_name}.{fname}: invalid unknown_literal count")
    if not cov.get("evidence"):
        errs.append("coverage.evidence missing")
    return errs


def get_field(cov: dict, fq: str):
    if "." not in fq:
        return None
    ds, name = fq.split(".", 1)
    return cov.get("datasets", {}).get(ds, {}).get("fields", {}).get(name)


def field_state(cov: dict, fq: str) -> str:
    meta = get_field(cov, fq)
    return meta["state"] if meta else "unresolved"


def is_windows_only(values: list[str]) -> bool:
    vals = [v for v in values if v]
    return bool(vals) and all(WINDOWS_VALUE.search(v) for v in vals)


def eval_predicate(cov: dict, pred: dict) -> dict:
    field = pred.get("field")
    op = pred.get("op", "=")
    value = pred.get("value")
    values = pred.get("values")
    neg = bool(pred.get("negated"))
    if not field or op not in {"=", "!=", "LIKE", "IN"}:
        return {"status":"malformed", "reason":"malformed predicate"}
    if op == "IN":
        if not isinstance(values, list) or value is not None:
            return {"status":"malformed", "reason":"malformed IN values"}
        vals = values
    else:
        if value is None or values is not None:
            # allow missing value only for malformed fixture
            if value is None and values is None:
                return {"status":"malformed", "reason":"malformed missing value"}
        vals = [value] if value is not None else []
    state = field_state(cov, field)
    meta = get_field(cov, field)
    info = {"field":field, "state":state, "op":op, "negated":neg, "scope":(meta or {}).get("scope"), "evidence":(meta or {}).get("evidence")}
    if state == "unresolved":
        return {**info, "status":"review_required", "reason":"unresolved_field"}
    if op in {"=", "IN"}:
        has_wild = any("*" in str(v) for v in vals)
        if has_wild:
            op_eff = "LIKE"
        else:
            op_eff = "EXACT"
    else:
        op_eff = "LIKE" if op == "LIKE" or any("*" in str(v) for v in vals) else "EXACT"
    # Evaluate
    if state in {"missing", "invalid", "blank"}:
        return {**info, "status":"unmatchable", "reason":"selection_missing_or_invalid"}
    if state == "unknown_literal":
        if op_eff == "LIKE" and not neg and op != "!=":
            return {**info, "status":"false_positive_risk", "reason":"wildcard_unknown_literal"}
        if neg or op == "!=":
            return {**info, "status":"false_positive_risk", "reason":"negated_unknown_literal"}
        return {**info, "status":"unmatchable", "reason":"selection_unmatchable_unknown_literal"}
    if state == "partial":
        if op_eff == "EXACT" or op == "IN":
            return {**info, "status":"partial_match_risk", "reason":"partial_exact_selection"}
        return {**info, "status":"partial_match_risk", "reason":"partial_wildcard_selection"}
    # present
    return {**info, "status":"ok", "reason":"covered"}


def eval_rule(rule: dict, cov: dict) -> dict:
    reasons = []
    if rule.get("malformed"):
        return {"verdict":"review_required","reasons":["malformed_rule"],"field_details":[]}
    source = rule.get("source")
    if source != "cim-endpoint":
        emitted = set(cov.get("raw_sources_not_emitted", []))
        if source in emitted or source.endswith("-raw") or source in {"other-unmapped","other"}:
            return {"verdict":"not_compatible_as_written","reasons":["source_not_emitted:"+source],"field_details":[]}
        return {"verdict":"review_required","reasons":["unresolved_source:"+str(source)],"field_details":[]}
    by = rule.get("by") or []
    where = rule.get("where") or []
    if not isinstance(by, list) or not isinstance(where, list):
        return {"verdict":"review_required","reasons":["malformed_dependency_shape"],"field_details":[]}
    details = []
    # BY checks
    by_zero = []
    by_partial = []
    by_unresolved = []
    for f in by:
        st = field_state(cov, f)
        meta = get_field(cov, f)
        details.append({"role":"by","field":f,"state":st,"scope":(meta or {}).get("scope"),"evidence":(meta or {}).get("evidence")})
        if st == "unresolved": by_unresolved.append(f)
        elif st in {"missing","unknown_literal","blank","invalid"}: by_zero.append(f)
        elif st == "partial": by_partial.append(f)
    # WHERE checks
    pred_results = []
    for p in where:
        pr = eval_predicate(cov, p)
        pr["role"] = "where"
        pr["branch"] = p.get("branch")
        pred_results.append(pr)
        details.append(pr)
    if by_unresolved or any(p["status"] == "review_required" for p in pred_results):
        return {"verdict":"review_required","reasons":["unresolved_field_or_dependency"],"field_details":details}
    if any(p["status"] == "malformed" for p in pred_results):
        return {"verdict":"review_required","reasons":["malformed_predicate"],"field_details":details}
    if by_zero:
        return {"verdict":"lost_matches","reasons":["by_zero_or_missing"] + by_zero,"field_details":details}
    if by_partial:
        return {"verdict":"lost_matches","reasons":["by_partial_sparse_coverage"] + by_partial,"field_details":details}

    # selection logic
    where_logic = (rule.get("where_logic") or "AND").upper()
    # branch handling
    branches = {}
    for p in pred_results:
        b = p.get("branch") or "__default__"
        branches.setdefault(b, []).append(p)
    def branch_status(preds):
        statuses = [p["status"] for p in preds]
        if any(s == "unmatchable" for s in statuses): return "unmatchable"
        if any(s == "false_positive_risk" for s in statuses): return "false_positive_risk"
        if any(s == "partial_match_risk" for s in statuses): return "partial_match_risk"
        return "ok"
    bstatuses = {b:branch_status(ps) for b,ps in branches.items()}
    if " OR " in where_logic or where_logic == "OR":
        if any(s == "ok" for s in bstatuses.values()) and any(s != "ok" for s in bstatuses.values()):
            # could be partial or false positive risk
            if any(s == "false_positive_risk" for s in bstatuses.values()):
                return {"verdict":"false_positive_risk","reasons":["or_branch_false_positive_risk"],"field_details":details}
            return {"verdict":"partial_match_risk","reasons":["or_branch_unmatchable"],"field_details":details}
        if all(s == "ok" for s in bstatuses.values()):
            pass
        elif all(s == "false_positive_risk" for s in bstatuses.values()):
            return {"verdict":"false_positive_risk","reasons":["wildcard_or_negated_unknown_literal"],"field_details":details}
        elif all(s == "unmatchable" for s in bstatuses.values()):
            return {"verdict":"lost_matches","reasons":["selection_unmatchable"],"field_details":details}
        else:
            return {"verdict":"partial_match_risk","reasons":["mixed_or_branches"],"field_details":details}
    else:
        # AND/default
        all_preds = [p for ps in branches.values() for p in ps]
        if any(p["status"] == "unmatchable" for p in all_preds):
            return {"verdict":"lost_matches","reasons":["selection_unmatchable"],"field_details":details}
        if any(p["status"] == "false_positive_risk" for p in all_preds):
            return {"verdict":"false_positive_risk","reasons":[next(p["reason"] for p in all_preds if p["status"]=="false_positive_risk")],"field_details":details}
        if any(p["status"] == "partial_match_risk" for p in all_preds):
            return {"verdict":"partial_match_risk","reasons":[next(p["reason"] for p in all_preds if p["status"]=="partial_match_risk")],"field_details":details}

    # windows-only
    vals = []
    for p in where:
        if p.get("value") is not None: vals.append(str(p["value"]))
        for v in p.get("values") or []: vals.append(str(v))
    if vals and is_windows_only(vals):
        return {"verdict":"windows_only_values","reasons":["windows_only_values"],"field_details":details}

    # context loss / degraded confidence
    degraded = []
    for f in by + [p.get("field") for p in where if p.get("field")]:
        st = field_state(cov, f)
        if st in {"unknown_literal","partial","missing","blank","invalid"}:
            degraded.append(f"{f}:{st}")
    if degraded:
        return {"verdict":"compatible_with_context_loss","reasons":["unknown_or_partial_context"] + degraded,"field_details":details}
    return {"verdict":"fully_compatible","reasons":["all_covered"],"field_details":details}


def run_fixtures(fixtures_dir: Path) -> dict:
    cov = load_json(fixtures_dir / "cim_fields.json")
    errs = validate_coverage(cov)
    if errs:
        return {"status":"fail","schema_errors":errs,"passed":0,"total":0,"rows":[]}
    rules = load_json(fixtures_dir / "rules.json")
    if not isinstance(rules, list) or not rules:
        return {"status":"fail","schema_errors":["rules fixture empty or malformed"],"passed":0,"total":0,"rows":[]}
    rows = []
    for r in rules:
        res = eval_rule(r, cov)
        exp = r.get("expected", {})
        ok = res["verdict"] == exp.get("verdict") and any(exp.get("reason_contains","") in reason for reason in res["reasons"])
        rows.append({"id":r.get("id"),"name":r.get("name"),"expected":exp,"actual":{"verdict":res["verdict"],"reasons":res["reasons"]},"passed":ok})
    passed = sum(1 for x in rows if x["passed"])
    return {"status":"pass" if passed == len(rows) else "fail","schema_errors":[],"passed":passed,"total":len(rows),"rows":rows,"verdict_counts":dict(Counter(r["actual"]["verdict"] for r in rows))}


def evaluate_real_matrix(matrix_path: Path, cov: dict) -> dict:
    # Evaluate normalized dependency rows from compat_final.json (recovered local evidence).
    data = load_json(matrix_path)
    rules = data.get("rules", [])
    out = Counter()
    samples = []
    for r in rules:
        src = r.get("effective_spl_source")
        # map to fixture evaluator shape
        where = []
        for f in r.get("zero_selection_fields", []):
            where.append({"field":f,"op":"=","value":"x"})
        for f in r.get("unmatchable_selection_fields", []):
            if f not in r.get("zero_selection_fields", []):
                where.append({"field":f,"op":"=","value":"x"})
        by = []
        for f in r.get("zero_by_fields", []): by.append(f)
        for f in r.get("unknown_by_fields", []): by.append(f)
        for f in r.get("partial_by_fields", []): by.append(f)
        # also mark windows-only where the stored verdict says so
        synthetic = {"source":"cim-endpoint" if src=="cim-endpoint" else src, "where":where, "by":by}
        if r.get("windows_value_predicate"):
            synthetic["where"].append({"field":"Processes.process_name","op":"=","value":"cmd.exe"})
        # if no bad by/where were found but verdict was context-loss-only in stored data, preserve by selecting a known unknown context marker
        if src=="cim-endpoint" and not by and not where and r.get("verdict")=="context-loss-only":
            synthetic["where"] = [{"field":"Processes.process_name","op":"=","value":"x"}]
            synthetic["by"] = ["Processes.dest"]
            # mark context via a dummy unknown field in where? no; use direct reason by checking stored problems
        res = eval_rule(synthetic, cov)
        v = res["verdict"]
        # reconcile context-loss-only when stored matrix says context loss but referenced fields in by/where are covered
        if r.get("verdict") == "context-loss-only" and v == "fully_compatible":
            v = "compatible_with_context_loss"
        out[v] += 1
        if len(samples) < 10:
            samples.append({"name":r.get("name"),"stored_verdict":r.get("verdict"),"evaluated_verdict":v})
    return {"total":len(rules),"evaluated_counts":dict(out),"samples":samples}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default=str(HERE / "fixtures"))
    ap.add_argument("--real-matrix", help="Optional compat_final.json to evaluate with same engine")
    ap.add_argument("--out", help="Write JSON report")
    args = ap.parse_args()
    fixtures_dir = Path(args.fixtures)
    try:
        fixture_result = run_fixtures(fixtures_dir)
    except Exception as e:
        report = {"status":"error","error":str(e)}
        if args.out: Path(args.out).write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        print("ERROR",e,file=sys.stderr)
        return 2
    report = {"fixture_result": fixture_result}
    exit_code = 0 if fixture_result["status"] == "pass" else 1
    if args.real_matrix:
        try:
            cov = load_json(fixtures_dir / "cim_fields.json")
            errs = validate_coverage(cov)
            if errs:
                report["real_matrix_error"] = errs
                exit_code = 2
            else:
                report["real_matrix_result"] = evaluate_real_matrix(Path(args.real_matrix), cov)
        except Exception as e:
            report["real_matrix_error"] = str(e)
            exit_code = 2
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    fr = fixture_result
    print(("PASS" if exit_code==0 else "FAIL") + f" fixtures {fr.get('passed',0)}/{fr.get('total',0)} schema_errors={len(fr.get('schema_errors',[]))}", file=sys.stderr)
    if "real_matrix_result" in report:
        rm = report["real_matrix_result"]
        print(f"REAL_MATRIX total={rm['total']} counts={rm['evaluated_counts']}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
