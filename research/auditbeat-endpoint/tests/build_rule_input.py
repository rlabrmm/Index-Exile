#!/usr/bin/env python3
"""Build the versioned, allowlisted rule-dependency input from private originals.

Operator use ONLY on authorized private originals:
  --saved-searches  exported ESCU saved searches JSON (private)
  --dependency-matrix resolved rule-to-field dependency JSON (private)
  --knowledge       effective macros JSON (private, optional)
Outputs sanitized allowlist JSON (no SPL, no literals, no verdicts, no prior
issue lists) and a private stable anon-ID mapping written outside the repository.
"""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path

BANNED = {"verdict", "old_verdict", "predicted_verdict", "expected", "expected_labels",
          "problems", "zero_by_fields", "unknown_by_fields", "partial_by_fields",
          "zero_selection_fields", "unmatchable_selection_fields", "issue_list",
          "prior_counts", "historical_verdict", "observed_verdict", "observed_hits"}


def expand_macros(spl: str, macros: dict, macro_args: dict, depth=0) -> str:
    if depth > 3:
        return spl
    def sub(m):
        raw = m.group(1).strip()
        base = raw.split("(")[0]
        defn = macros.get(raw, macros.get(base))
        if defn is None:
            return ""
        if "(" in raw:
            args = [a.strip().strip('"') for a in raw[raw.find("(") + 1:-1].split(",")]
            names = [a.strip() for a in (macro_args.get(raw) or macro_args.get(base) or "").split(",") if a.strip()]
            if names and len(args) == len(names):
                for n, v in zip(names, args):
                    defn = defn.replace("$" + n + "$", v)
        return expand_macros(defn, macros, macro_args, depth + 1)
    s = re.sub(r"```.*?```", "", spl, flags=re.S)
    return re.sub(r"`([^`]+)`", sub, s)


def infer_op_class(spl_lower: str, base: str) -> str:
    name = re.escape(base)
    # ordered from specific to generic; no literal values are retained
    patterns = [
        (r"\b" + name + r"\s*!=\s*\*", "wildcard_neq"),
        (r"\b" + name + r"\s*=\s*\"?\*", "wildcard_eq"),
        (r"\b" + name + r"\s*!=", "neq"),
        (r"\b" + name + r"\s+IN\s*\(", "in"),
        (r"\b" + name + r"\s*=\s*\[", "in"),
        (r"\b" + name + r"\s*=\s*", "eq"),
        (r"\bNOT\s+" + name + r"\b", "neq"),
        (r"\b" + name + r"\s+AS\s+", "rename"),
    ]
    for pat, cls in patterns:
        if re.search(pat, spl_lower, re.I):
            return cls
    return "unknown"


def split_top_level(expr: str, sep: str) -> list[str]:
    """Split on keyword sep at parenthesis depth 0, ignoring quoted strings."""
    out, buf, depth, in_q, qc, i = [], [], 0, False, "", 0
    n, m = len(expr), len(sep)
    while i < n:
        ch = expr[i]
        if in_q:
            buf.append(ch)
            if ch == qc:
                in_q = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_q, qc = True, ch
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and expr[i:i + m].lower() == sep.lower() and (i == 0 or not expr[i - 1].isalnum()) and (i + m == n or not expr[i + m].isalnum()):
            out.append("".join(buf))
            buf = []
            i += m
            continue
        buf.append(ch)
        i += 1
    out.append("".join(buf))
    return out


def extract_tstats(spl: str) -> dict | None:
    """Independently derive dataset, BY fields and WHERE predicates from original SPL."""
    m = re.search(r"\|\s*tstats\b(.*?)(?=\n\s*\||\s\|\s|$)", spl, re.S | re.I)
    if not m:
        return None
    seg = m.group(0)
    w = re.search(r"\bfrom\s+datamodel\s*=\s*Endpoint\.(Processes|Filesystem)\s+where\s+(.*?)\s+by\s+(.*)$", seg, re.S | re.I)
    if not w:
        w = re.search(r"\bfrom\s+datamodel\s*=\s*Endpoint\.(Processes|Filesystem)\s+by\s+(.*)$", seg, re.S | re.I)
        if not w:
            return None
        dataset, where_expr, by_expr = w.group(1), "", w.group(2)
    else:
        dataset, where_expr, by_expr = w.group(1), w.group(2), w.group(3)
    by_fields = []
    for tok in re.split(r"\s+", by_expr.strip()):
        tok = tok.strip(", ")
        if not tok:
            continue
        tok = tok.split(".")[-1]
        if re.match(r"^[A-Za-z_]\w*$", tok):
            by_fields.append(tok)
    branches = split_top_level(where_expr, "OR") if where_expr.strip() else [""]
    has_or = len(branches) > 1
    preds = []
    op_re = re.compile(r"(?<![\w.])" + re.escape(dataset) + r"\.([A-Za-z_]\w*)\s*(>=|<=|!=|==|=|\bNOT\s+IN\b|\bIN\b|\bLIKE\b|\bMATCHES\b)", re.I)
    for bi, br in enumerate(branches):
        # AND clauses also split for accurate negation context
        for ci, clause in enumerate(split_top_level(br, "AND")):
            for pm in op_re.finditer(clause):
                field, op = pm.group(1), pm.group(2).upper().replace(" ", "_")
                neg = False
                pre = clause[:pm.start()]
                if re.search(r"\bNOT\s+$", pre, re.I):
                    neg = True
                if op in ("!=", "NOT_IN"):
                    op, neg = "neq", True
                elif op in ("=", "=="):
                    op = "eq"
                elif op == "IN":
                    op = "in"
                else:
                    op = "cmp"
                rhs = clause[pm.end():pm.end() + 80]
                if op == "eq" and re.match(r'\s*"?\*', rhs):
                    op = "wildcard_eq"
                if op == "neq" and re.match(r'\s*"?\*', rhs):
                    op = "wildcard_neq"
                preds.append({"dataset": dataset, "field": field, "op_class": op,
                              "negated": neg, "branch": bi, "clause": ci})
    return {"dataset": dataset, "by_fields": sorted(set(by_fields)),
            "predicates": preds, "has_or": has_or, "where_field_count": len(preds)}


def source_class(spl: str, declared: str) -> str:
    s = spl.lower()
    if "datamodel" in s and ("endpoint.processes" in s or "endpoint.filesystem" in s):
        return "cim-endpoint"
    if re.search(r"sourcetype\s*=\s*[\"']?auditd[\"']?\b", s):
        return "auditd-raw"
    if "osquery" in s:
        return "osquery-raw"
    if "sysmon" in s and "linux" in s:
        return "sysmon-linux-raw"
    if "linux:syslog" in s or ("syslog" in s and "linux" in s):
        return "linux-syslog"
    ds = (declared or "").lower()
    if "osquery" in ds: return "osquery-raw"
    if "sysmon" in ds and "linux" in ds: return "sysmon-linux-raw"
    if "auditd" in ds: return "auditd-raw"
    if "endpoint" in ds or "processes" in ds: return "cim-endpoint"
    return "other-unmapped"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--saved-searches", required=True)
    ap.add_argument("--dependency-matrix", required=True)
    ap.add_argument("--knowledge")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "results" / "rule_input.v1.json"))
    ap.add_argument("--private-map", default="/tmp/opencode/ix-escu-v3/private_rule_id_map.json")
    args = ap.parse_args()
    saved = json.loads(Path(args.saved_searches).read_text(encoding="utf-8"))
    matrix = json.loads(Path(args.dependency_matrix).read_text(encoding="utf-8"))
    kn = json.loads(Path(args.knowledge).read_text(encoding="utf-8")) if args.knowledge else {}
    macros = {e["name"]: e["content"].get("definition", "") for e in kn.get("macros", [])}
    macro_args = {e["name"]: e["content"].get("args", "") for e in kn.get("macros", [])}
    by_name = {r.get("name"): r for r in saved["rows"]}
    rules = {}
    for row in matrix["rule_to_field"]:
        name = row["rule_name"]
        r = rules.setdefault(name, {
            "name": name, "rule_id": row.get("rule_id"), "status": row.get("status"),
            "category": row.get("category"), "security_domain": row.get("security_domain"),
            "declared_data_sources": row.get("source"), "deps": [],
        })
        r["deps"].append({
            "dataset": row["dataset"], "field": row["field"],
            "dependency_path": row.get("dependency_path"),
            "roles": sorted(row.get("roles", [])), "negated": bool(row.get("negated", False)),
        })
    out, private_map = [], {}
    for name, r in rules.items():
        es = by_name.get(name, {})
        raw_spl = es.get("search", "") or ""
        spl = expand_macros(raw_spl, macros, macro_args)
        low = spl.lower()
        sc = source_class(spl, r.get("declared_data_sources") or "")
        signals = {
            "windows_value_pattern": bool(re.search(r"\.exe\b|windows\\|system32|program files|cmd\.exe|powershell", low)),
            "has_or": bool(re.search(r"\bOR\b", spl)),
            "has_not": bool(re.search(r"\bNOT\b", spl) or "!=" in spl),
            "has_join_union_transaction": bool(re.search(r"\b(join|transaction|union|append)\b", low)),
            "has_stats": bool(re.search(r"\|\s*(stats|timechart|chart|eventstats|streamstats)\b", low)),
        }
        anon = "RULE-" + hashlib.sha256(name.encode()).hexdigest()[:12].upper()
        private_map[anon] = {
            "name": name, "rule_id": r.get("rule_id"),
            "search_sha256": hashlib.sha256(raw_spl.encode()).hexdigest() if raw_spl else None,
        }
        ts = extract_tstats(spl) if sc == "cim-endpoint" else None
        indep_by = set(ts["by_fields"]) if ts else set()
        indep_sel = {(p["dataset"], p["field"]): p for p in (ts["predicates"] if ts else [])}
        seen, deps = set(), []
        for d in r["deps"]:
            ds = d["dataset"]
            f = d["field"].split(".", 1)[-1]
            key = (ds, f, d["dependency_path"])
            if key in seen:
                continue
            seen.add(key)
            entry = {"dataset": ds, "field": f, "dependency_path": d["dependency_path"]}
            if ts and ds == ts["dataset"]:
                roles = []
                if f in indep_by:
                    roles.append("by")
                if (ds, f) in indep_sel:
                    roles.append("selection")
                entry["roles"] = roles or ["context"]
                p = indep_sel.get((ds, f))
                if p:
                    entry["op_class"] = p["op_class"]
                    entry["negated"] = p["negated"]
                    entry["branch"] = p["branch"]
                else:
                    entry["op_class"] = infer_op_class(low, f)
                    entry["negated"] = False
            else:
                entry["roles"] = sorted(d.get("roles", []))
                entry["op_class"] = infer_op_class(low, f) if "selection" in entry["roles"] else "unknown"
                entry["negated"] = bool(d.get("negated", False))
            deps.append(entry)
        # add any BY/selection fields independently found in SPL but absent from matrix
        for ds, f in sorted({(ts["dataset"], x) for x in indep_by} | set(indep_sel)):
            if (ds, f, "datamodel") not in seen:
                roles = (["by"] if f in indep_by else []) + (["selection"] if (ds, f) in indep_sel else [])
                entry = {"dataset": ds, "field": f, "dependency_path": "datamodel",
                         "roles": roles, "op_class": "unknown", "negated": False}
                p = indep_sel.get((ds, f))
                if p:
                    entry["op_class"], entry["negated"], entry["branch"] = p["op_class"], p["negated"], p["branch"]
                deps.append(entry)
                seen.add((ds, f, "datamodel"))
        unresolved = []
        if not raw_spl:
            unresolved.append("original_search_unavailable")
        if not deps and sc == "cim-endpoint":
            unresolved.append("no_resolved_dependencies_extracted")
        out.append({
            "anon_id": anon, "source_class": sc,
            "datasets": sorted({d["dataset"] for d in deps}),
            "definition_fingerprint": hashlib.sha256((name + "\n" + raw_spl).encode()).hexdigest() if raw_spl
                                     else "name-only:" + hashlib.sha256(name.encode()).hexdigest(),
            "expanded_search_fingerprint": hashlib.sha256(spl.encode()).hexdigest() if spl else None,
            "signals": signals, "dependencies": deps, "unresolved": unresolved,
            "independent_tstats": {"dataset": ts["dataset"], "by_fields": ts["by_fields"],
                                   "predicates": ts["predicates"], "has_or": ts["has_or"]} if ts else None,
        })
    out.sort(key=lambda x: x["anon_id"])
    payload = {
        "schema_version": 1, "input_name": "escu_linux_dependency_allowlist_v1",
        "description": "Versioned allowlisted dependency input from original authorized ESCU saved searches. No SPL, no literals, no prior verdicts or judgment fields. Private ID mapping kept outside repo.",
        "provenance": {
            "saved_searches": "private input (--saved-searches)",
            "dependency_matrix": "private input (--dependency-matrix)",
            "macro_knowledge": "private input (--knowledge)" if args.knowledge else None,
            "builder": "tests/build_rule_input.py",
        },
        "rules": out,
    }
    def scan(x, p=""):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in BANNED:
                    raise ValueError(f"banned key {p}.{k}")
                scan(v, p + "." + k)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                scan(v, f"{p}[{i}]")
    scan(payload)
    Path(args.private_map).parent.mkdir(parents=True, exist_ok=True)
    Path(args.private_map).write_text(json.dumps(private_map, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    Path(args.out).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("BUILT", len(out), "rules", sum(len(r["dependencies"]) for r in out), "deps")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
