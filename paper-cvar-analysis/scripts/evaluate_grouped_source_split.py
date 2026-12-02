#!/usr/bin/env python3
"""Evaluate leakage-excluded calibration with exact-source groups kept together."""

import csv
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "source" / "SAGE-DEPLOY" / "src"))
from sage_deploy.calibration import _evaluate_pairs, _fit_binned_monotonic_calibrator


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def main():
    audit_dir = ROOT / "outputs" / "leakage_audit"
    scores = read_csv(audit_dir / "risk_components_and_leakage_excluded_score.csv")
    hashes = read_csv(audit_dir / "source_hashes_by_split.csv")
    stage1 = read_csv(ROOT / "data" / "stage1_unified.csv")
    if len(scores) != len(hashes) or len(stage1) != len(scores):
        raise ValueError("Score rows and source-hash rows differ")
    hash_by_key = {r["contract_key"]: r["sha256_source_text"] for r in hashes}
    original_by_key = {r["contract_key"]: float(r["risk"]) for r in stage1}
    rows = []
    for score in scores:
        digest = hash_by_key.get(score["contract_key"], "")
        if not digest:
            raise ValueError(f"Missing source hash: {score['contract_key']}")
        rows.append({"key": score["contract_key"], "group": digest,
                     "risk": float(score["risk_without_static_term"]),
                     "original_risk": original_by_key[score["contract_key"]], "label": int(score["label"])})

    groups = defaultdict(list)
    for i, row in enumerate(rows):
        groups[row["group"]].append(i)
    group_items = list(groups.items())
    random.Random(42).shuffle(group_items)
    target = {"train": .60 * len(rows), "val": .20 * len(rows), "test": .20 * len(rows)}
    counts = {k: 0 for k in target}
    group_split = {}
    for digest, members in group_items:
        split = max(target, key=lambda k: target[k] - counts[k])
        group_split[digest] = split
        counts[split] += len(members)

    splits = {k: [] for k in target}
    for row in rows:
        splits[group_split[row["group"]]].append(row)
    train_pairs = [(r["risk"], r["label"]) for r in splits["train"]]
    calibrator = _fit_binned_monotonic_calibrator(train_pairs, n_bins=25, min_bin_size=30)
    metrics = {name: _evaluate_pairs([(r["risk"], r["label"]) for r in subset], calibrator)
               for name, subset in splits.items()}
    original_calibrator = _fit_binned_monotonic_calibrator(
        [(r["original_risk"], r["label"]) for r in splits["train"]], n_bins=25, min_bin_size=30
    )
    original_metrics = {name: _evaluate_pairs([(r["original_risk"], r["label"]) for r in subset], original_calibrator)
                        for name, subset in splits.items()}

    # Confirm the exact source-group disjointness invariant.
    group_sets = {name: {r["group"] for r in subset} for name, subset in splits.items()}
    disjoint = all(not (group_sets[a] & group_sets[b]) for a, b in (("train", "val"), ("train", "test"), ("val", "test")))
    report = {
        "method": "greedy randomized group split by exact source SHA-256, seed 42; 60/20/20 target row proportions",
        "target_overlap_removed": "static vulnerability score component removed before calibration",
        "split_rows": counts,
        "split_groups": {k: len(group_sets[k]) for k in group_sets},
        "exact_source_groups_disjoint": disjoint,
        "metrics": metrics,
        "original_leaky_score_metrics_same_grouped_split": original_metrics,
        "limitation": "Exact source hashes do not identify related versions or semantic clones; the group split is a sensitivity analysis and does not replace external validation.",
    }
    (audit_dir / "grouped_source_split_metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
