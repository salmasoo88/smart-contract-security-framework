#!/usr/bin/env python3
"""Compare SmartBugs notebook findings with SolidiFI injected-bug path labels.

The benchmark labels are inferred from the documented buggy_contracts folder
names, not from contract_data.label (which is empty in the supplied records).
This is an exploratory category-level check, not a vulnerable/benign test.
"""

import json
import os
import zipfile
import csv
import argparse
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "outputs" / "leakage_audit" / "solidifi_benchmark_category_audit.json"
MAP = {
    "TOD": "tod",
    "Timestamp-Dependency": "tod",
    "Re-entrancy": "reentrancy",
    "Overflow-Underflow": "overflow",
    "tx.origin": "unauthorized_access",
}


def auc(scores, labels):
    pos = sum(labels)
    neg = len(labels) - pos
    if not pos or not neg:
        return None
    ordered = sorted(zip(scores, labels))
    rank_sum, i = 0.0, 0
    while i < len(ordered):
        j = i + 1
        while j < len(ordered) and ordered[j][0] == ordered[i][0]:
            j += 1
        rank = (i + 1 + j) / 2
        rank_sum += rank * sum(y for _, y in ordered[i:j])
        i = j
    return (rank_sum - pos * (pos + 1) / 2) / (pos * neg)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path, help="Authorized benchmark archive; required unless --records-csv is used")
    parser.add_argument("--records-csv", type=Path, help="Use the packaged, source-free extracted category records")
    args = parser.parse_args()
    labels = ("reentrancy", "overflow", "tod", "unauthorized_access", "dos_vulnerable", "infinite_loops")
    if args.records_csv:
        with args.records_csv.open(encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        for r in rows:
            r["global_risk_score"] = float(r["global_risk_score"])
            for label in labels:
                r[label] = float(r[label])
    else:
        if args.archive is None:
            parser.error("--archive is required unless --records-csv is provided")
        with zipfile.ZipFile(args.archive) as z:
            member = next(n for n in z.namelist() if n.endswith("raw_results_solidifi.json") and "1-fulldataset" in n)
            raw_rows = json.loads(z.read(member))
        rows = []
        for r in raw_rows:
            cd = r.get("contract_data") or {}
            path = (cd.get("metadata") or {}).get("file_path", "")
            findings = (r.get("analysis") or {}).get("static_analysis", {}).get("vulnerabilities") or {}
            extracted = {label: float((findings.get(label, {}) or {}).get("count", 0) or 0) for label in labels}
            rows.append({"contract_key": os.path.basename(path), "path_category": os.path.basename(os.path.dirname(path)),
                         "global_risk_score": float((r.get("analysis") or {}).get("risk_score", 0) or 0), **extracted})
        with (ROOT / "outputs" / "leakage_audit" / "solidifi_category_records.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["contract_key", "path_category", "global_risk_score", *labels])
            writer.writeheader()
            writer.writerows(rows)
    category_counts = Counter()
    for r in rows:
        folder = r["path_category"]
        category_counts[folder] += 1

    # For each mapped target, benchmark-directory membership defines positives;
    # all other included categories are comparator negatives for that type.
    output = {}
    for target in sorted(set(MAP.values())):
        all_for_target = []
        for r in rows:
            all_for_target.append((float(r[target]), int(MAP.get(r["path_category"]) == target)))
        scores = [x for x, _ in all_for_target]
        labels = [y for _, y in all_for_target]
        predicted = [s > 0 for s in scores]
        tp = sum(p and y for p, y in zip(predicted, labels))
        fp = sum(p and not y for p, y in zip(predicted, labels))
        fn = sum((not p) and y for p, y in zip(predicted, labels))
        tn = len(labels) - tp - fp - fn
        output[target] = {
            "intended_bug_records": sum(labels), "comparator_records": len(labels) - sum(labels),
            "static_finding_threshold": "> 0 category-specific finding count",
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
            "auc_category_count": auc(scores, labels),
            "auc_global_risk_score": auc([float(r["global_risk_score"]) for r in rows], labels),
        }

    report = {
        "dataset": "SolidiFI buggy_contracts subset in supplied json-csv.zip",
        "records": len(rows), "folder_category_counts": dict(category_counts),
        "records_with_nonempty_explicit_vulnerability_label": None if args.records_csv else sum(bool((r.get("contract_data") or {}).get("label", {}).get("vulnerabilities")) for r in raw_rows),
        "category_mapping": MAP,
        "unmapped_categories": sorted(c for c in category_counts if c not in MAP),
        "category_detection": output,
        "limitations": [
            "All records are in buggy_contracts folders; this cannot evaluate binary vulnerable-versus-benign discrimination.",
            "Directory category is treated as the independently assigned injected-bug target; multiple simultaneous bugs may make comparator negatives imperfect.",
            "The supplied explicit contract_data.label field has no vulnerability labels; folder provenance supplies the category labels.",
            "This benchmark subset does not contain deployment-period exploit events or realized financial outcomes.",
            "The category mapping for tx.origin to unauthorized_access is semantic and must be checked by the authors before manuscript use; two other folder categories are left unmapped.",
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    table_path = OUT.with_name("table_solidifi_category_detection.csv")
    with table_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["category", "intended_bug_records", "comparator_records", "static_finding_threshold", "tp", "fp", "fn", "tn", "precision", "recall", "f1", "auc_category_count", "auc_global_risk_score"])
        writer.writeheader()
        for category, values in output.items():
            writer.writerow({"category": category, **values})
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
