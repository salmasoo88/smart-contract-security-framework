import argparse
import json
import statistics
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .calibration import apply_risk_calibration, fit_risk_calibrator
from .dataset_adapter import build_unified_dataset, write_dataset_csv, write_dataset_jsonl
from .pareto import search_pareto
from .risk_certificate import run_certification
from .robustness import bootstrap_confidence_intervals, threshold_sweep
from .types import ObjectiveWeights, PolicyConstraints
from .uncertainty import monte_carlo_utility


def _json_dump(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _round6(value: float) -> float:
    return float(round(float(value), 6))


def _normalize_points(points: Sequence[Dict[str, Any]], key: str) -> Dict[int, float]:
    values = [float(p[key]) for p in points]
    if not values:
        return {}
    low = min(values)
    high = max(values)
    if abs(high - low) < 1e-12:
        return {i: 0.0 for i in range(len(points))}
    return {i: (float(points[i][key]) - low) / (high - low) for i in range(len(points))}


def _select_knee_point(points: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not points:
        return None

    norm_sec = _normalize_points(points, "security_loss")
    norm_econ = _normalize_points(points, "economic_cost")
    norm_delay = _normalize_points(points, "delay_cost")

    best_idx = 0
    best_score = float("inf")
    for i, _ in enumerate(points):
        score = norm_sec.get(i, 0.0) + norm_econ.get(i, 0.0) + norm_delay.get(i, 0.0)
        if score < best_score:
            best_score = score
            best_idx = i

    return dict(points[best_idx])


def _constraint_grid(base: PolicyConstraints) -> Dict[str, List[float]]:
    risk_caps = sorted(
        {
            _round6(max(0.05, min(0.95, base.risk_cap * factor)))
            for factor in (0.8, 0.9, 1.0, 1.1, 1.2)
        }
    )
    review_risks = sorted(
        {
            _round6(max(0.01, min(0.90, base.review_risk * factor)))
            for factor in (0.8, 0.9, 1.0, 1.1, 1.2)
        }
    )
    max_gas_values = sorted(
        {
            float(max(200_000, int(base.max_gas * factor)))
            for factor in (0.8, 1.0, 1.2)
        }
    )
    return {
        "risk_caps": risk_caps,
        "review_risks": review_risks,
        "max_gas_values": max_gas_values,
    }


def _uncertainty_from_rows(rows: Sequence[Dict[str, Any]], trials: int, seed: int) -> Dict[str, Any]:
    if not rows:
        return {"error": "No rows provided"}

    p_values = [float(r.get("p_exploit", 0.0)) for r in rows]
    loss_values = [float(r.get("exploit_loss_usd", 0.0)) for r in rows]
    gov_values = [float(r.get("governance_cost_usd", 0.0)) for r in rows]

    p_mean = statistics.fmean(p_values)
    p_std = statistics.pstdev(p_values) if len(p_values) > 1 else 0.0
    loss_mean = statistics.fmean(loss_values)
    loss_std = statistics.pstdev(loss_values) if len(loss_values) > 1 else 0.0
    gov_mean = statistics.fmean(gov_values)
    gov_std = statistics.pstdev(gov_values) if len(gov_values) > 1 else 0.0

    base = monte_carlo_utility(
        trials=trials,
        p_exploit_mean=p_mean,
        p_exploit_std=p_std,
        exploit_loss_mean=loss_mean,
        exploit_loss_std=loss_std,
        governance_cost_mean=gov_mean,
        governance_cost_std=gov_std,
        seed=seed,
    )
    low = monte_carlo_utility(
        trials=trials,
        p_exploit_mean=p_mean,
        p_exploit_std=p_std,
        exploit_loss_mean=loss_mean * 0.75,
        exploit_loss_std=loss_std,
        governance_cost_mean=gov_mean,
        governance_cost_std=gov_std,
        seed=seed + 1,
    )
    high = monte_carlo_utility(
        trials=trials,
        p_exploit_mean=p_mean,
        p_exploit_std=p_std,
        exploit_loss_mean=loss_mean * 1.25,
        exploit_loss_std=loss_std,
        governance_cost_mean=gov_mean,
        governance_cost_std=gov_std,
        seed=seed + 2,
    )

    return {
        "input_moments": {
            "p_exploit_mean": p_mean,
            "p_exploit_std": p_std,
            "exploit_loss_mean": loss_mean,
            "exploit_loss_std": loss_std,
            "governance_cost_mean": gov_mean,
            "governance_cost_std": gov_std,
        },
        "scenarios": {
            "low_impact": low,
            "base": base,
            "high_impact": high,
        },
    }


def _rows_for_optimization(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in rows:
        cloned = dict(row)
        if "p_exploit_final" in cloned:
            cloned["p_exploit"] = float(cloned["p_exploit_final"])
        out.append(cloned)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Run all SAGE-Deploy stages on SmartBugs data")

    primary_input = parser.add_mutually_exclusive_group(required=True)
    primary_input.add_argument("--summary-csv", help="Path to SmartBugs summary CSV")
    primary_input.add_argument("--smartbugs-pkl", help="Path to SmartBugs PKL")

    parser.add_argument("--ml-json", help="Path to SmartBugs JSON with ML predictions (optional)")
    parser.add_argument("--output-dir", required=True, help="Directory for stage artifacts")

    parser.add_argument("--exploit-loss-usd", type=float, default=300000.0)
    parser.add_argument("--governance-hourly-usd", type=float, default=85.0)
    parser.add_argument("--review-base-hours", type=float, default=1.5)

    parser.add_argument("--risk-cap", type=float, default=0.35)
    parser.add_argument("--review-risk", type=float, default=0.20)
    parser.add_argument("--max-gas", type=float, default=5_500_000)

    parser.add_argument("--pareto-step", type=float, default=0.1)
    parser.add_argument("--bootstrap-iterations", type=int, default=120)
    parser.add_argument("--uncertainty-trials", type=int, default=10000)

    parser.add_argument("--certificate-alpha", type=float, default=0.95)
    parser.add_argument("--certificate-budget-factor", type=float, default=1.0)

    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--calibrate-all-structural-scores",
        action="store_true",
        help="Fit the calibration map on all structural-score/label pairs, including rows without optional ML JSON matches",
    )
    parser.add_argument("--sample-limit", type=int, help="Optional debug limit on number of rows")

    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    constraints = PolicyConstraints(
        risk_cap=float(args.risk_cap),
        review_risk=float(args.review_risk),
        max_gas=float(args.max_gas),
    )

    stage1_rows = build_unified_dataset(
        summary_csv_path=Path(args.summary_csv) if args.summary_csv else None,
        smartbugs_pkl_path=Path(args.smartbugs_pkl) if args.smartbugs_pkl else None,
        ml_json_path=Path(args.ml_json) if args.ml_json else None,
        exploit_loss_usd=float(args.exploit_loss_usd),
        governance_hourly_usd=float(args.governance_hourly_usd),
        review_base_hours=float(args.review_base_hours),
    )

    if args.sample_limit and args.sample_limit > 0:
        stage1_rows = stage1_rows[: int(args.sample_limit)]

    stage1_csv = output_dir / "stage1_unified.csv"
    stage1_jsonl = output_dir / "stage1_unified.jsonl"
    write_dataset_csv(stage1_rows, stage1_csv)
    write_dataset_jsonl(stage1_rows, stage1_jsonl)

    calibrator = fit_risk_calibrator(
        stage1_rows,
        seed=int(args.seed),
        include_all_structural=bool(args.calibrate_all_structural_scores),
    )
    stage2_rows = apply_risk_calibration(stage1_rows, calibrator, keep_ml_as_final=True)
    stage2_rows_for_opt = _rows_for_optimization(stage2_rows)

    stage2_csv = output_dir / "stage2_calibrated.csv"
    stage2_jsonl = output_dir / "stage2_calibrated.jsonl"
    stage2_calibration_json = output_dir / "stage2_calibration_report.json"

    write_dataset_csv(stage2_rows, stage2_csv)
    write_dataset_jsonl(stage2_rows, stage2_jsonl)
    _json_dump(stage2_calibration_json, calibrator)

    pareto = search_pareto(stage2_rows_for_opt, constraints=constraints, step=float(args.pareto_step))
    knee = _select_knee_point(pareto.get("pareto_points", []))
    stage3_pareto_json = output_dir / "stage3_pareto.json"
    _json_dump(
        stage3_pareto_json,
        {
            "num_weight_settings": pareto.get("num_weight_settings", 0),
            "num_pareto_points": pareto.get("num_pareto_points", 0),
            "knee_point": knee,
            "pareto_points": pareto.get("pareto_points", []),
        },
    )

    if knee is None:
        chosen_weights = ObjectiveWeights(alpha=0.5, beta=0.3, gamma=0.2)
    else:
        chosen_weights = ObjectiveWeights(
            alpha=float(knee["alpha"]),
            beta=float(knee["beta"]),
            gamma=float(knee["gamma"]),
        )

    grid = _constraint_grid(constraints)
    sweep = threshold_sweep(
        stage2_rows_for_opt,
        weights=chosen_weights,
        base_constraints=constraints,
        risk_caps=grid["risk_caps"],
        review_risks=grid["review_risks"],
        max_gas_values=grid["max_gas_values"],
    )
    bootstrap = bootstrap_confidence_intervals(
        stage2_rows_for_opt,
        weights=chosen_weights,
        constraints=constraints,
        iterations=int(args.bootstrap_iterations),
        seed=int(args.seed),
    )

    stage4_robustness_json = output_dir / "stage4_robustness.json"
    _json_dump(
        stage4_robustness_json,
        {
            "chosen_weights": {
                "alpha": chosen_weights.alpha,
                "beta": chosen_weights.beta,
                "gamma": chosen_weights.gamma,
            },
            "constraint_grid": grid,
            "threshold_sweep": sweep,
            "bootstrap": bootstrap,
        },
    )

    uncertainty = _uncertainty_from_rows(
        stage2_rows_for_opt,
        trials=int(args.uncertainty_trials),
        seed=int(args.seed),
    )
    stage5_uncertainty_json = output_dir / "stage5_uncertainty.json"
    _json_dump(stage5_uncertainty_json, uncertainty)

    stage6_certified = run_certification(
        stage2_rows,
        alpha=float(args.certificate_alpha),
        budget_factor=float(args.certificate_budget_factor),
    )
    stage6_csv = output_dir / "stage6_certified_control.csv"
    stage6_json = output_dir / "stage6_certified_control.json"
    write_dataset_csv(stage6_certified["rows"], stage6_csv)
    _json_dump(stage6_json, {"summary": stage6_certified["summary"]})

    manifest = {
        "rows": len(stage2_rows_for_opt),
        "inputs": {
            "summary_csv": args.summary_csv,
            "smartbugs_pkl": args.smartbugs_pkl,
            "ml_json": args.ml_json,
        },
        "artifacts": {
            "stage1_csv": str(stage1_csv),
            "stage1_jsonl": str(stage1_jsonl),
            "stage2_csv": str(stage2_csv),
            "stage2_jsonl": str(stage2_jsonl),
            "stage2_calibration": str(stage2_calibration_json),
            "stage3_pareto": str(stage3_pareto_json),
            "stage4_robustness": str(stage4_robustness_json),
            "stage5_uncertainty": str(stage5_uncertainty_json),
            "stage6_certified_csv": str(stage6_csv),
            "stage6_certified_json": str(stage6_json),
        },
        "settings": {
            "risk_cap": constraints.risk_cap,
            "review_risk": constraints.review_risk,
            "max_gas": constraints.max_gas,
            "pareto_step": float(args.pareto_step),
            "bootstrap_iterations": int(args.bootstrap_iterations),
            "uncertainty_trials": int(args.uncertainty_trials),
            "certificate_alpha": float(args.certificate_alpha),
            "certificate_budget_factor": float(args.certificate_budget_factor),
            "seed": int(args.seed),
        },
    }
    manifest_path = output_dir / "manifest.json"
    _json_dump(manifest_path, manifest)

    print(json.dumps({"status": "ok", **manifest}, indent=2))


if __name__ == "__main__":
    main()
