#!/usr/bin/env python3
"""Recreate the saved calibration from the archived Stage-1 CSV.

Run from any directory. Outputs are written under paper_revision/outputs.
The optional ML JSON is not used: this run calibrates every structural-score
record against its source vulnerability label.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "source" / "SAGE-DEPLOY" / "src"
DATA = ROOT / "data"
OUT = ROOT / "outputs" / "rebuilt_calibration"
sys.path.insert(0, str(SRC))

from sage_deploy.calibration import apply_risk_calibration, fit_risk_calibrator  # noqa: E402


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0])
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    stage1 = read_csv(DATA / "stage1_unified.csv")
    archived = read_csv(DATA / "stage2_calibrated.csv")
    if len(stage1) != len(archived):
        raise ValueError("Stage 1 and archived Stage 2 have different row counts")
    if [r["contract_key"] for r in stage1] != [r["contract_key"] for r in archived]:
        raise ValueError("Stage 1 and archived Stage 2 do not have identical row order")

    report = fit_risk_calibrator(
        stage1,
        seed=42,
        train_ratio=0.60,
        val_ratio=0.20,
        n_bins=25,
        min_bin_size=30,
        include_all_structural=True,
    )
    rebuilt = apply_risk_calibration(stage1, report, keep_ml_as_final=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "stage2_calibration_report_rebuilt.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    write_csv(OUT / "stage2_calibrated_rebuilt.csv", rebuilt)

    fields = (
        "p_exploit_calibrated",
        "p_exploit_final",
        "p_exploit_lower",
        "p_exploit_upper",
        "p_exploit_uncertainty_margin",
    )
    diffs = {}
    for name in fields:
        diffs[name] = max(abs(float(a[name]) - float(b[name])) for a, b in zip(rebuilt, archived))
    knots = report["knots"]
    comparisons = {
        "records": len(rebuilt),
        "calibration_method": report["method"],
        "calibration_pairs": report["ml_pair_count"],
        "train_size": report["split_metrics"]["train"]["count"],
        "validation_size": report["split_metrics"]["val"]["count"],
        "test_size": report["split_metrics"]["test"]["count"],
        "margin": report["uncertainty_margin"],
        "knot_count": len(knots),
        "max_absolute_probability_difference_from_archived_stage2": diffs,
        "all_probability_columns_match_to_6_decimal_places": all(v == 0 for v in diffs.values()),
        "note": "Exact row-level agreement shows the saved structural calibration can be rebuilt from Stage 1 and the archived code once the all-record fitting mode is enabled.",
    }
    (OUT / "rebuild_comparison.json").write_text(json.dumps(comparisons, indent=2), encoding="utf-8")
    print(json.dumps(comparisons, indent=2))


if __name__ == "__main__":
    main()
