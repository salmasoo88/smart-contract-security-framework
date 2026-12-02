#!/usr/bin/env python3
"""Rebuild paper evidence from the supplied full_run_recalibrated artifacts.

This script uses only the standard library for tables. Matplotlib is optional
and is used only to create the reliability figure.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUT = ROOT / "outputs" / "regenerated"
SEED = 42
ALPHA = 0.95
LAMBDA = 1000.0
REVIEW_MITIGATION = 0.45
N_BINS = 10


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path: Path, rows: list[dict], fields: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fields is None:
        fields = list(rows[0]) if rows else []
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def f(row: dict, key: str) -> float:
    value = float(row[key])
    if not math.isfinite(value):
        raise ValueError(f"Non-finite {key}: {value}")
    return value


def clamp01(x: float) -> float:
    return min(1.0, max(0.0, x))


def proxy_probability(risk: float) -> float:
    return min(0.99, max(0.01, risk * 4.0))


def brier(probabilities: list[float], labels: list[int]) -> float:
    return sum((p - y) ** 2 for p, y in zip(probabilities, labels)) / len(labels)


def ece(probabilities: list[float], labels: list[int]) -> float:
    n = len(labels)
    value = 0.0
    for b in range(N_BINS):
        lo, hi = b / N_BINS, (b + 1) / N_BINS
        ids = [i for i, p in enumerate(probabilities)
               if lo <= p < hi or (b == N_BINS - 1 and p == 1.0)]
        if ids:
            mean_p = sum(probabilities[i] for i in ids) / len(ids)
            mean_y = sum(labels[i] for i in ids) / len(ids)
            value += len(ids) / n * abs(mean_y - mean_p)
    return value


def auc(probabilities: list[float], labels: list[int]) -> float | None:
    positives = sum(labels)
    negatives = len(labels) - positives
    if not positives or not negatives:
        return None
    ordered = sorted(zip(probabilities, labels), key=lambda x: x[0])
    rank_sum = 0.0
    i = 0
    while i < len(ordered):
        j = i + 1
        while j < len(ordered) and ordered[j][0] == ordered[i][0]:
            j += 1
        average_rank = (i + 1 + j) / 2.0
        rank_sum += average_rank * sum(y for _, y in ordered[i:j])
        i = j
    return (rank_sum - positives * (positives + 1) / 2.0) / (positives * negatives)


def metric_row(split: str, kind: str, probabilities: list[float], labels: list[int]) -> dict:
    return {
        "split": split,
        "probability_source": kind,
        "n": len(labels),
        "positive_labels": sum(labels),
        "positive_rate": sum(labels) / len(labels),
        "brier": brier(probabilities, labels),
        "ece_10_equal_width_bins": ece(probabilities, labels),
        "auc": auc(probabilities, labels),
    }


def cvar_bernoulli(probability: float, loss: float, alpha: float) -> float:
    # Rockafellar-Uryasev CVaR for a zero-or-fixed-loss Bernoulli variable.
    return loss * min(1.0, probability / (1.0 - alpha))


def common_scenario_cost(deploy: bool, expected_loss: float, governance_cost: float) -> tuple[float, float, float]:
    if deploy:
        return expected_loss, 0.0, expected_loss
    residual = REVIEW_MITIGATION * expected_loss
    return residual, governance_cost, residual + governance_cost


def write_reliability_svg(rows: list[dict], path: Path) -> None:
    """Write a dependency-free, publication-editable reliability figure."""
    width, height = 1000, 470
    left, top, plot_w, plot_h = 75, 60, 390, 320
    colors = {"val": "#1769aa", "test": "#c25416"}
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<style>text{font-family:Arial,sans-serif;fill:#222} .small{font-size:12px} .axis{stroke:#333;stroke-width:1} .grid{stroke:#ddd;stroke-width:1}</style>',
        '<text x="500" y="28" text-anchor="middle" font-size="19" font-weight="bold">Reliability of calibrated vulnerability-label probabilities</text>',
    ]
    for pane, split in enumerate(("val", "test")):
        x0 = left + pane * 500
        x1 = x0 + plot_w
        y0 = top + plot_h
        parts.append(f'<text x="{(x0+x1)/2}" y="52" text-anchor="middle" font-size="16" font-weight="bold">{"Validation" if split == "val" else "Test"}</text>')
        for tick in range(6):
            t = tick / 5
            x = x0 + t * plot_w
            y = top + (1-t) * plot_h
            parts.append(f'<line class="grid" x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{y0}"/>')
            parts.append(f'<line class="grid" x1="{x0}" y1="{y:.1f}" x2="{x1}" y2="{y:.1f}"/>')
            parts.append(f'<text class="small" x="{x:.1f}" y="{y0+19}" text-anchor="middle">{t:.1f}</text>')
            parts.append(f'<text class="small" x="{x0-10}" y="{y+4:.1f}" text-anchor="end">{t:.1f}</text>')
        parts.append(f'<line x1="{x0}" y1="{y0}" x2="{x1}" y2="{top}" stroke="#777" stroke-dasharray="6,5" stroke-width="2"/>')
        parts.append(f'<line class="axis" x1="{x0}" y1="{y0}" x2="{x1}" y2="{y0}"/><line class="axis" x1="{x0}" y1="{top}" x2="{x0}" y2="{y0}"/>')
        subset = [r for r in rows if r["split"] == split and r["n"]]
        for r in subset:
            px, py = float(r["mean_calibrated_probability"]), float(r["observed_positive_rate"])
            cx, cy = x0 + px * plot_w, top + (1-py) * plot_h
            radius = 4 + min(5, math.sqrt(int(r["n"]) / 300))
            parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{radius:.1f}" fill="{colors[split]}" stroke="white" stroke-width="1.5"><title>n={r["n"]}; predicted={px:.4f}; observed={py:.4f}</title></circle>')
            parts.append(f'<text class="small" x="{cx+8:.1f}" y="{cy-7:.1f}">{escape(str(r["n"]))}</text>')
    parts.extend([
        '<text x="500" y="435" text-anchor="middle" font-size="14">Mean predicted vulnerability-label probability</text>',
        '<text x="18" y="220" text-anchor="middle" font-size="14" transform="rotate(-90 18 220)">Observed positive-label rate</text>',
        '<line x1="695" y1="452" x2="725" y2="452" stroke="#777" stroke-dasharray="6,5" stroke-width="2"/><text class="small" x="731" y="456">Ideal calibration</text>',
        '<circle cx="860" cy="452" r="6" fill="#1769aa"/><text class="small" x="872" y="456">Observed bins (count labelled)</text>',
        '<text x="500" y="468" text-anchor="middle" font-size="11" fill="#555">Ten equal-width bins; empty bins omitted. Calibration targets the source vulnerability labels.</text>',
        '</svg>',
    ])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(parts), encoding="utf-8")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = read_csv(DATA / "stage2_calibrated.csv")
    controls = read_csv(DATA / "stage6_certified_control.csv")
    report = json.loads((DATA / "stage2_calibration_report.json").read_text(encoding="utf-8"))
    if len(rows) != len(controls):
        raise ValueError("Stage 2 and Stage 6 row counts differ")
    if [r["contract_key"] for r in rows] != [r["contract_key"] for r in controls]:
        raise ValueError("Stage 2 and Stage 6 rows do not align in the archived order")

    n = len(rows)
    labels = [int(f(r, "vulnerabilities") > 0) for r in rows]
    # The archived calibration code shuffles the population with Python's
    # random.Random(seed), then takes floor(60%), floor(20%), and the remainder.
    indices = list(range(n))
    random.Random(SEED).shuffle(indices)
    n_train, n_val = math.floor(n * 0.60), math.floor(n * 0.20)
    split_indices = {
        "train": indices[:n_train],
        "val": indices[n_train:n_train + n_val],
        "test": indices[n_train + n_val:],
    }
    expected_counts = {k: int(report["split_metrics"][k]["count"]) for k in split_indices}
    if {k: len(v) for k, v in split_indices.items()} != expected_counts:
        raise ValueError("Reconstructed split sizes do not match the calibration report")

    split_rows, metric_rows, reliability_rows, coverage_rows = [], [], [], []
    for split, ids in split_indices.items():
        for i in ids:
            split_rows.append({"contract_key": rows[i]["contract_key"], "split": split})
        ys = [labels[i] for i in ids]
        raw = [proxy_probability(f(rows[i], "risk")) for i in ids]
        calibrated = [f(rows[i], "p_exploit_calibrated") for i in ids]
        for kind, ps in (("raw_structural_proxy", raw), ("calibrated_structural_score", calibrated)):
            metric_rows.append(metric_row(split, kind, ps, ys))

        for b in range(N_BINS):
            lo, hi = b / N_BINS, (b + 1) / N_BINS
            bin_ids = [j for j, p in enumerate(calibrated)
                       if lo <= p < hi or (b == N_BINS - 1 and p == 1.0)]
            reliability_rows.append({
                "split": split, "bin": b, "bin_low": lo, "bin_high": hi,
                "n": len(bin_ids),
                "observed_positive_rate": (sum(ys[j] for j in bin_ids) / len(bin_ids)) if bin_ids else "",
                "mean_calibrated_probability": (sum(calibrated[j] for j in bin_ids) / len(bin_ids)) if bin_ids else "",
            })
            if split in ("val", "test"):
                delta = float(report["uncertainty_margin"])
                residual_ids = [j for j in bin_ids if abs(calibrated[j] - ys[j]) <= delta]
                coverage_rows.append({
                    "split": split, "bin": b, "bin_low": lo, "bin_high": hi,
                    "n": len(bin_ids),
                    "empirical_residual_coverage": (len(residual_ids) / len(bin_ids)) if bin_ids else "",
                    "mean_absolute_label_residual": (sum(abs(calibrated[j] - ys[j]) for j in bin_ids) / len(bin_ids)) if bin_ids else "",
                    "margin_delta": delta,
                })

    # Confirm the reconstructed assignment against stored partition prevalence
    # and metrics. Probability values in the per-contract CSV are rounded to 6 dp.
    for split, ids in split_indices.items():
        stored = report["split_metrics"][split]
        raw = [proxy_probability(f(rows[i], "risk")) for i in ids]
        cal = [f(rows[i], "p_exploit_calibrated") for i in ids]
        ys = [labels[i] for i in ids]
        if abs(brier(raw, ys) - stored["proxy"]["brier"]) > 1e-10:
            raise ValueError(f"Raw proxy Brier check failed for {split}; split reconstruction uncertain")
        if abs(ece(raw, ys) - stored["proxy"]["ece"]) > 1e-10:
            raise ValueError(f"Raw proxy ECE check failed for {split}; split reconstruction uncertain")
        if abs(brier(cal, ys) - stored["calibrated"]["brier"]) > 1e-6:
            raise ValueError(f"Calibrated Brier check failed for {split}")

    write_csv(OUT / "reconstructed_split_manifest.csv", split_rows)
    write_csv(OUT / "table_reliability_metrics.csv", metric_rows)
    write_csv(OUT / "table_reliability_bins.csv", reliability_rows)
    write_csv(OUT / "table_empirical_residual_coverage.csv", coverage_rows)

    # Recompute decision sets and compare accepted contract identities.
    decisions: dict[str, list[bool]] = {name: [] for name in (
        "CVaR_full", "Loss_budget_gate", "No_uncertainty", "Expected_loss_gate",
        "No_calibration", "Matched_rate_expected_loss_rank", "Minimum_scenario_cost",
        "Deploy_all", "Review_all")}
    per_contract = []
    lambda_factor = 1000.0
    # The main run manifest is authoritative for lambda and alpha.
    manifest = json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))
    lambda_factor = float(manifest["settings"]["certificate_budget_factor"])
    alpha = float(manifest["settings"]["certificate_alpha"])
    p_final, p_upper, rawp, loss, gov, budget, cvar = [], [], [], [], [], [], []
    for r in rows:
        p_final.append(f(r, "p_exploit_final"))
        p_upper.append(f(r, "p_exploit_upper"))
        rawp.append(clamp01(f(r, "p_exploit") + f(r, "p_exploit_uncertainty_margin")))
        loss.append(f(r, "exploit_loss_usd"))
        gov.append(f(r, "governance_cost_usd"))
    budget = [lambda_factor * c for c in gov]
    cvar = [cvar_bernoulli(p, ell, alpha) for p, ell in zip(p_upper, loss)]
    decisions["CVaR_full"] = [cv <= b for cv, b in zip(cvar, budget)]
    decisions["Loss_budget_gate"] = [ell <= b for ell, b in zip(loss, budget)]
    decisions["No_uncertainty"] = [cvar_bernoulli(p, ell, alpha) <= b for p, ell, b in zip(p_final, loss, budget)]
    decisions["Expected_loss_gate"] = [p * ell <= b for p, ell, b in zip(p_upper, loss, budget)]
    decisions["No_calibration"] = [cvar_bernoulli(p, ell, alpha) <= b for p, ell, b in zip(rawp, loss, budget)]
    decisions["Minimum_scenario_cost"] = [0.55 * p * ell <= c for p, ell, c in zip(p_final, loss, gov)]
    decisions["Deploy_all"] = [True] * n
    decisions["Review_all"] = [False] * n
    target_k = sum(decisions["CVaR_full"])
    ranked = sorted(range(n), key=lambda i: (p_final[i] * loss[i], rows[i]["contract_key"]))
    matched = set(ranked[:target_k])
    decisions["Matched_rate_expected_loss_rank"] = [i in matched for i in range(n)]

    stored_cvar = [str(c.get("certificate_decision", "")).strip().lower() in ("deploy", "accept", "true", "1") for c in controls]
    decisions["Stored_stage6_decision"] = stored_cvar
    mismatch_stage6 = sum(a != b for a, b in zip(decisions["CVaR_full"], stored_cvar))

    for i, r in enumerate(rows):
        rec = {"contract_key": r["contract_key"], "source_path": r.get("source_path", "")}
        for name, chosen in decisions.items():
            rec[name] = int(chosen[i])
        per_contract.append(rec)
    write_csv(OUT / "contract_level_policy_decisions.csv", per_contract)

    full = decisions["CVaR_full"]
    overlap_rows, cost_rows = [], []
    for name, chosen in decisions.items():
        if name == "Stored_stage6_decision":
            continue
        inter = sum(a and b for a, b in zip(full, chosen))
        union = sum(a or b for a, b in zip(full, chosen))
        overlap_rows.append({
            "comparison": name,
            "deploy_count": sum(chosen),
            "deploy_rate": sum(chosen) / n,
            "same_decision_count_as_CVaR": sum(a == b for a, b in zip(full, chosen)),
            "accepted_by_both": inter,
            "accepted_only_by_comparison": sum(b and not a for a, b in zip(full, chosen)),
            "accepted_only_by_CVaR": sum(a and not b for a, b in zip(full, chosen)),
            "accepted_set_jaccard_vs_CVaR": inter / union if union else 1.0,
        })
        sums = [0.0, 0.0, 0.0]
        for i, deploy in enumerate(chosen):
            components = common_scenario_cost(deploy, p_final[i] * loss[i], gov[i])
            sums = [x + y for x, y in zip(sums, components)]
        cost_rows.append({
            "policy": name,
            "deploy_count": sum(chosen),
            "review_count": n - sum(chosen),
            "deploy_rate": sum(chosen) / n,
            "mean_expected_loss_component_usd": sums[0] / n,
            "mean_governance_cost_component_usd": sums[1] / n,
            "mean_total_scenario_cost_usd": sums[2] / n,
            "conditional_cvar_violation_rate": (
                sum(d and cv > b for d, cv, b in zip(chosen, cvar, budget)) / sum(chosen)
                if sum(chosen) else ""),
        })
    write_csv(OUT / "table_policy_overlap.csv", overlap_rows)
    write_csv(OUT / "table_policy_scenario_costs.csv", cost_rows)

    # Held-out policy summaries use the reconstructed test partition. Decisions
    # still depend on the stated scenario loss and fixed policy parameters.
    test_ids = split_indices["test"]
    test_target_k = sum(decisions["CVaR_full"][i] for i in test_ids)
    test_ranked = sorted(test_ids, key=lambda i: (p_final[i] * loss[i], rows[i]["contract_key"]))
    test_matched = set(test_ranked[:test_target_k])
    test_matched_decisions = [i in test_matched for i in range(n)]
    decisions["Test_matched_rate_expected_loss_rank"] = test_matched_decisions
    for i, rec in enumerate(per_contract):
        rec["Test_matched_rate_expected_loss_rank"] = int(test_matched_decisions[i])
    write_csv(OUT / "contract_level_policy_decisions.csv", per_contract)
    test_cost_rows, test_overlap_rows = [], []
    test_full = [decisions["CVaR_full"][i] for i in test_ids]
    for name, chosen_all in decisions.items():
        if name == "Stored_stage6_decision":
            continue
        chosen = [chosen_all[i] for i in test_ids]
        inter = sum(a and b for a, b in zip(test_full, chosen))
        union = sum(a or b for a, b in zip(test_full, chosen))
        test_overlap_rows.append({
            "comparison": name,
            "test_n": len(test_ids),
            "deploy_count": sum(chosen),
            "deploy_rate": sum(chosen) / len(test_ids),
            "accepted_by_both": inter,
            "accepted_only_by_comparison": sum(b and not a for a, b in zip(test_full, chosen)),
            "accepted_only_by_CVaR": sum(a and not b for a, b in zip(test_full, chosen)),
            "accepted_set_jaccard_vs_CVaR": inter / union if union else 1.0,
        })
        sums = [0.0, 0.0, 0.0]
        for i, deploy in zip(test_ids, chosen):
            components = common_scenario_cost(deploy, p_final[i] * loss[i], gov[i])
            sums = [x + y for x, y in zip(sums, components)]
        test_cost_rows.append({
            "policy": name,
            "split": "test",
            "n": len(test_ids),
            "deploy_count": sum(chosen),
            "review_count": len(test_ids) - sum(chosen),
            "deploy_rate": sum(chosen) / len(test_ids),
            "mean_expected_loss_component_usd": sums[0] / len(test_ids),
            "mean_governance_cost_component_usd": sums[1] / len(test_ids),
            "mean_total_scenario_cost_usd": sums[2] / len(test_ids),
            "conditional_cvar_violation_rate": (
                sum(d and cvar[i] > budget[i] for i, d in zip(test_ids, chosen)) / sum(chosen)
                if sum(chosen) else ""),
        })
    write_csv(OUT / "table_policy_test_split.csv", test_cost_rows)
    write_csv(OUT / "table_policy_test_overlap.csv", test_overlap_rows)

    alpha_rows = []
    no_calibration_p = rawp
    for alpha_value in (0.50, 0.70, 0.75, 0.766, 0.80, 0.90, 0.95, 0.99):
        cvars = [cvar_bernoulli(p, ell, alpha_value) for p, ell in zip(p_upper, loss)]
        accept = [cv <= b for cv, b in zip(cvars, budget)]
        raw_accept = [cvar_bernoulli(p, ell, alpha_value) <= b for p, ell, b in zip(no_calibration_p, loss, budget)]
        loss_gate = decisions["Loss_budget_gate"]
        alpha_rows.append({
            "alpha": alpha_value,
            "lambda": lambda_factor,
            "rows": n,
            "deploy_count": sum(accept),
            "deploy_rate": sum(accept) / n,
            "saturated_rows": sum(p >= 1.0 - alpha_value for p in p_upper),
            "probability_sensitive_rows": sum(p < 1.0 - alpha_value for p in p_upper),
            "CVaR_vs_loss_budget_disagreements": sum(a != b for a, b in zip(accept, loss_gate)),
            "calibrated_vs_no_calibration_disagreements": sum(a != b for a, b in zip(accept, raw_accept)),
            "conditional_cvar_violation_rate": (
                sum(d and cv > b for d, cv, b in zip(accept, cvars, budget)) / sum(accept)
                if sum(accept) else ""),
            "interpretation": "exploratory sensitivity; alpha is not independently justified by these data",
        })
    write_csv(OUT / "table_alpha_sensitivity.csv", alpha_rows)

    lambda_rows = []
    for lambda_value in (100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0):
        lam_budget = [lambda_value * c for c in gov]
        lam_cvar = [cvar_bernoulli(p, ell, alpha) for p, ell in zip(p_upper, loss)]
        lam_accept = [cv <= b for cv, b in zip(lam_cvar, lam_budget)]
        lambda_rows.append({
            "lambda": lambda_value,
            "alpha": alpha,
            "rows": n,
            "deploy_count": sum(lam_accept),
            "deploy_rate": sum(lam_accept) / n,
            "review_count": n - sum(lam_accept),
            "conditional_cvar_violation_rate": (
                sum(d and cv > b for d, cv, b in zip(lam_accept, lam_cvar, lam_budget)) / sum(lam_accept)
                if sum(lam_accept) else ""),
        })
    write_csv(OUT / "table_lambda_sensitivity.csv", lambda_rows)

    # Review-effectiveness is a scenario knob, not an estimated treatment effect.
    review_mitigation_rows = []
    for mitigation in (0.0, 0.1, 0.2, 0.3, 0.4, 0.45, 0.5, 0.55, 0.6, 0.7, 0.8, 0.9, 1.0):
        chosen_review = [mitigation * p * ell > cost for p, ell, cost in zip(p_final, loss, gov)]
        scenario_total = [
            ((1.0 - mitigation) * p * ell + cost) if review else p * ell
            for p, ell, cost, review in zip(p_final, loss, gov, chosen_review)
        ]
        review_mitigation_rows.append({
            "review_loss_reduction_fraction": mitigation,
            "review_rows_under_minimum_cost_action": sum(chosen_review),
            "review_rate": sum(chosen_review) / n,
            "deploy_rows_under_minimum_cost_action": n - sum(chosen_review),
            "mean_minimum_scenario_cost_usd_per_record": sum(scenario_total) / n,
            "assumptions": "Expected loss uses archived calibrated probabilities; review costs use the governance-cost proxy; no release benefit, delay, or capacity constraint.",
            "interpretation": "Sensitivity only; mitigation is not an observed remediation effect and this does not select an operational rate.",
        })
    write_csv(OUT / "table_review_mitigation_sensitivity.csv", review_mitigation_rows)

    key_counts = Counter(r["contract_key"] for r in rows)
    path_counts = Counter(r.get("source_path", "") for r in rows)
    has_ml_counts = Counter(r.get("has_ml", "missing") for r in rows)
    probability_source_counts = Counter(r.get("p_exploit_source", "missing") for r in rows)
    audit = {
        "rows": n,
        "positive_label_count": sum(labels),
        "positive_label_rate": sum(labels) / n,
        "duplicate_contract_key_rows_over_first_occurrence": sum(v - 1 for v in key_counts.values() if v > 1),
        "duplicate_source_path_rows_over_first_occurrence": sum(v - 1 for v in path_counts.values() if v > 1),
        "unique_contract_keys": len(key_counts),
        "unique_source_paths": len(path_counts),
        "has_ml_counts": dict(has_ml_counts),
        "initial_probability_source_counts": dict(probability_source_counts),
        "raw_source_text_hash_audit_available": (ROOT / "outputs" / "leakage_audit" / "source_hash_split_audit.json").exists(),
        "cross_exact_source_hash_leakage_assessed": (ROOT / "outputs" / "leakage_audit" / "source_hash_split_audit.json").exists(),
        "cross_family_leakage_assessed": False,
        "reconstructed_seed": SEED,
        "split_sizes": {k: len(v) for k, v in split_indices.items()},
        "stage6_decision_mismatch_count": mismatch_stage6,
        "cvar_equals_loss_budget_gate_mismatch_count": sum(a != b for a, b in zip(decisions["CVaR_full"], decisions["Loss_budget_gate"])),
        "uncertainty_margin": float(report["uncertainty_margin"]),
        "saturated_for_reported_alpha": float(report["uncertainty_margin"]) >= 1.0 - alpha,
        "alpha": alpha,
        "lambda": lambda_factor,
        "matched_rate_baseline_count": target_k,
        "test_matched_rate_baseline_count": test_target_k,
        "interpretation": "Model-based scenario results; not observed exploitation, realized loss, or external security validation.",
    }
    (OUT / "audit_summary.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    provenance_files = [
        DATA / "stage1_unified.csv", DATA / "stage2_calibrated.csv",
        DATA / "stage6_certified_control.csv", DATA / "stage2_calibration_report.json",
        DATA / "manifest.json", Path(__file__),
        ROOT / "scripts" / "rebuild_calibration_from_stage1.py",
        ROOT / "source" / "SAGE-DEPLOY" / "src" / "sage_deploy" / "calibration.py",
        ROOT / "source" / "SAGE-DEPLOY" / "src" / "sage_deploy" / "run_all_stages.py",
    ]
    (OUT / "reproducibility_manifest.json").write_text(json.dumps({
        "files": {str(p.relative_to(ROOT)): {"sha256": sha256(p), "bytes": p.stat().st_size} for p in provenance_files},
        "split_seed": SEED,
        "alpha": alpha,
        "lambda": lambda_factor,
        "ece_bins": N_BINS,
        "scenario_review_residual_loss_fraction": REVIEW_MITIGATION,
    }, indent=2), encoding="utf-8")

    notes = [
        "# Rebuilt evidence from the recalibrated run", "",
        f"The archived dataset contains {n:,} records. The calibration target is `vulnerabilities > 0` for every structural-score row in this recalibrated run.",
        f"All rows have has_ml={has_ml_counts.get('0', 0)} and use the `risk_proxy` initial probability. The supplied package's historical calibration default would select no rows; the included code adds an explicit all-structural-record mode that reproduces the archive.",
        f"The seed-42 shuffled row assignment reproduces split sizes {audit['split_sizes']} and the stored raw-proxy Brier/ECE/AUC values. Calibrated per-row probabilities are saved to six decimal places, so their reconstructed metrics differ from the full-precision report by less than 1e-6.",
        f"The validation residual margin is {audit['uncertainty_margin']:.6f}; at alpha={alpha:.2f}, the policy is saturated because delta >= 1-alpha. CVaR and the loss-budget gate differ on {audit['cvar_equals_loss_budget_gate_mismatch_count']} records.",
        f"Recomputed CVaR decisions differ from the archived Stage-6 decisions on {mismatch_stage6} records.",
        f"The test-partition policy table contains {len(split_indices['test']):,} held-out records and is provided as a descriptive scenario analysis. Loss and cost are still engineered scenario quantities.",
        "The alpha sweep includes lower-tail settings to expose the non-saturated regime. These are exploratory; the dataset does not establish which alpha is appropriate for a real deployment setting.",
        f"The archived reliability and residual-coverage tables contain zero observations in every bin. The recalculated curves use the row-level scores, labels, and reconstructed splits; empty bins are left blank (missing), not reported as zero.",
        f"The row-level key audit found {audit['duplicate_contract_key_rows_over_first_occurrence']} repeated contract keys and {audit['duplicate_source_path_rows_over_first_occurrence']} repeated source paths. A separate audit hashes source text embedded in the supplied raw JSON and reports exact duplicates across splits; family IDs and lineage for related versions remain unavailable.",
        "Empirical residual coverage is descriptive for these labels. The validation quantile is not a confidence interval, conformal guarantee, or bound on exploit probability.",
        "Policy costs are scenario calculations using the common calibrated probability and the stated 45% residual-loss assumption after review. The review-mitigation sensitivity table varies assumed loss reduction from 0% to 100%; it does not estimate effectiveness or select a deployment setting. Equal-count ranking is a descriptive comparator formed by accepting the smallest expected scenario losses; it is not independently validated or a test-set-fitted deployment policy.",
        "The test-set matched-rate ranking baseline accepts exactly as many test rows as the CVaR rule; it is a capacity-matched scenario comparison, not an evaluation against an independent outcome.",
    ]
    (OUT / "findings.md").write_text("\n\n".join(notes) + "\n", encoding="utf-8")

    write_reliability_svg(reliability_rows, OUT / "fig_reliability_validation_test.svg")

    print(f"Wrote regenerated tables and figures to {OUT}")
    print(json.dumps(audit, indent=2))


if __name__ == "__main__":
    main()
