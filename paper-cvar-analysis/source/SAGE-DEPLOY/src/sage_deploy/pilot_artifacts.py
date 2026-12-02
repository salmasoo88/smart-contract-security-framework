import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Sequence

from .risk_certificate import run_certification


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def load_rows_from_csv(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            parsed = dict(row)
            for key in (
                "risk",
                "gas",
                "delay",
                "p_exploit",
                "p_exploit_final",
                "p_exploit_lower",
                "p_exploit_upper",
                "exploit_loss_usd",
                "governance_cost_usd",
            ):
                if key in parsed and parsed[key] not in (None, ""):
                    parsed[key] = _safe_float(parsed[key], 0.0)
            rows.append(parsed)
    return rows


def evaluate_certificate_configuration(
    rows: Sequence[Dict[str, Any]],
    alpha: float,
    budget_factor: float,
) -> Dict[str, Any]:
    certified = run_certification(rows, alpha=alpha, budget_factor=budget_factor)
    cert_rows = certified["rows"]
    summary = dict(certified["summary"])

    deploy_rows = [r for r in cert_rows if str(r.get("certificate_decision")) == "DEPLOY"]
    deploy_n = len(deploy_rows)

    def _violation_rate(rows_subset: Sequence[Dict[str, Any]], lhs_key: str, rhs_key: str) -> float:
        if not rows_subset:
            return 0.0
        violations = sum(1 for r in rows_subset if float(r.get(lhs_key, 0.0)) > float(r.get(rhs_key, 0.0)) + 1e-9)
        return float(violations / len(rows_subset))

    summary["deploy_count"] = deploy_n
    summary["review_count"] = int(summary["rows"] - deploy_n)
    summary["certificate_violation_rate"] = _violation_rate(deploy_rows, "cvar_upper_usd", "risk_budget_usd")
    summary["expected_loss_violation_rate"] = _violation_rate(
        deploy_rows,
        "expected_loss_upper_usd",
        "risk_budget_usd",
    )
    summary["avg_budget_minus_cvar_usd"] = float(
        summary.get("avg_risk_budget_usd", 0.0) - summary.get("avg_cvar_upper_usd", 0.0)
    )
    return summary


def sweep_certificate(
    rows: Sequence[Dict[str, Any]],
    alphas: Sequence[float],
    budget_factors: Sequence[float],
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for alpha in alphas:
        for budget_factor in budget_factors:
            result = evaluate_certificate_configuration(rows, alpha=alpha, budget_factor=budget_factor)
            out.append(result)
    out.sort(key=lambda r: (float(r["alpha"]), float(r["budget_factor"])))
    return out


def _write_csv(rows: Sequence[Dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    keys = list(rows[0].keys())
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def _write_json(payload: Dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _parse_float_list(value: str) -> List[float]:
    items = [chunk.strip() for chunk in value.split(",")]
    out: List[float] = []
    for item in items:
        if not item:
            continue
        out.append(float(item))
    return out


def _make_plots(
    sweep_rows: Sequence[Dict[str, Any]],
    plot_dir: Path,
    selected_alpha_for_budget_plot: float,
    selected_budget_for_alpha_plot: float,
) -> List[str]:
    try:
        import matplotlib.pyplot as plt
    except Exception:
        return []

    plot_dir.mkdir(parents=True, exist_ok=True)
    generated: List[str] = []

    # Figure 1: deploy rate vs budget factor for each alpha.
    grouped_alpha: Dict[float, List[Dict[str, Any]]] = {}
    for row in sweep_rows:
        grouped_alpha.setdefault(float(row["alpha"]), []).append(row)

    fig1 = plt.figure(figsize=(8, 5))
    for alpha, rows in sorted(grouped_alpha.items(), key=lambda x: x[0]):
        rows_sorted = sorted(rows, key=lambda r: float(r["budget_factor"]))
        x = [float(r["budget_factor"]) for r in rows_sorted]
        y = [float(r["deploy_rate"]) for r in rows_sorted]
        plt.plot(x, y, marker="o", label=f"alpha={alpha:.2f}")

    plt.xscale("log")
    plt.xlabel("Budget Factor (log scale)")
    plt.ylabel("Deploy Rate")
    plt.title("Certified Deploy Rate vs Budget Factor")
    plt.grid(True, linestyle="--", linewidth=0.6, alpha=0.6)
    plt.legend()
    fig1_path = plot_dir / "fig_budget_vs_deploy_rate.png"
    fig1.tight_layout()
    fig1.savefig(fig1_path, dpi=180)
    plt.close(fig1)
    generated.append(str(fig1_path))

    # Figure 2: CVaR-vs-budget gap over alpha at fixed budget factor.
    alpha_rows = [r for r in sweep_rows if abs(float(r["budget_factor"]) - selected_budget_for_alpha_plot) < 1e-12]
    if alpha_rows:
        alpha_rows = sorted(alpha_rows, key=lambda r: float(r["alpha"]))
        x2 = [float(r["alpha"]) for r in alpha_rows]
        y2 = [float(r["avg_budget_minus_cvar_usd"]) for r in alpha_rows]

        fig2 = plt.figure(figsize=(8, 5))
        plt.plot(x2, y2, marker="o", color="#1f77b4")
        plt.axhline(0.0, color="red", linestyle="--", linewidth=1.0)
        plt.xlabel("Alpha")
        plt.ylabel("Average Budget - Average CVaR (USD)")
        plt.title(f"Economic Safety Margin vs Alpha (budget_factor={selected_budget_for_alpha_plot:g})")
        plt.grid(True, linestyle="--", linewidth=0.6, alpha=0.6)
        fig2_path = plot_dir / "fig_alpha_vs_budget_cvar_gap.png"
        fig2.tight_layout()
        fig2.savefig(fig2_path, dpi=180)
        plt.close(fig2)
        generated.append(str(fig2_path))

    # Figure 3: For a selected alpha, deploy rate and violation rates over budget factor.
    budget_rows = [r for r in sweep_rows if abs(float(r["alpha"]) - selected_alpha_for_budget_plot) < 1e-12]
    if budget_rows:
        budget_rows = sorted(budget_rows, key=lambda r: float(r["budget_factor"]))
        xb = [float(r["budget_factor"]) for r in budget_rows]
        deploy = [float(r["deploy_rate"]) for r in budget_rows]
        cert_viol = [float(r["certificate_violation_rate"]) for r in budget_rows]
        exp_viol = [float(r["expected_loss_violation_rate"]) for r in budget_rows]

        fig3 = plt.figure(figsize=(8, 5))
        plt.plot(xb, deploy, marker="o", label="deploy_rate")
        plt.plot(xb, cert_viol, marker="s", label="certificate_violation_rate")
        plt.plot(xb, exp_viol, marker="^", label="expected_loss_violation_rate")
        plt.xscale("log")
        plt.xlabel("Budget Factor (log scale)")
        plt.ylabel("Rate")
        plt.title(f"Certificate Diagnostics (alpha={selected_alpha_for_budget_plot:.2f})")
        plt.grid(True, linestyle="--", linewidth=0.6, alpha=0.6)
        plt.legend()
        fig3_path = plot_dir / "fig_certificate_diagnostics.png"
        fig3.tight_layout()
        fig3.savefig(fig3_path, dpi=180)
        plt.close(fig3)
        generated.append(str(fig3_path))

    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate pilot tables/figures for uncertainty-certified CVaR control")
    parser.add_argument("--stage2-csv", required=True, help="Path to stage2 calibrated CSV")
    parser.add_argument("--out-dir", required=True, help="Output directory for pilot artifacts")
    parser.add_argument("--alphas", default="0.90,0.95,0.99", help="Comma-separated alpha values")
    parser.add_argument(
        "--budget-factors",
        default="1,5,10,25,50,100,250,500,1000",
        help="Comma-separated budget factor values",
    )
    parser.add_argument("--budget-alpha", type=float, default=0.95, help="Alpha used in diagnostics figure")
    parser.add_argument("--alpha-budget", type=float, default=100.0, help="Budget factor used in alpha-gap figure")
    args = parser.parse_args()

    rows = load_rows_from_csv(Path(args.stage2_csv))
    alphas = _parse_float_list(args.alphas)
    budget_factors = _parse_float_list(args.budget_factors)

    sweep_rows = sweep_certificate(rows, alphas=alphas, budget_factors=budget_factors)

    out_dir = Path(args.out_dir)
    table_csv = out_dir / "table_certificate_sweep.csv"
    summary_json = out_dir / "pilot_summary.json"
    plots_dir = out_dir / "figures"

    _write_csv(sweep_rows, table_csv)

    best_candidates = [r for r in sweep_rows if 0.05 <= float(r["deploy_rate"]) <= 0.95]
    best_candidates = sorted(
        best_candidates,
        key=lambda r: (
            float(r["certificate_violation_rate"]),
            float(r["expected_loss_violation_rate"]),
            -float(r["deploy_rate"]),
            -float(r["avg_budget_minus_cvar_usd"]),
        ),
    )

    selected = best_candidates[0] if best_candidates else (sweep_rows[0] if sweep_rows else None)
    generated_plots = _make_plots(
        sweep_rows,
        plot_dir=plots_dir,
        selected_alpha_for_budget_plot=float(args.budget_alpha),
        selected_budget_for_alpha_plot=float(args.alpha_budget),
    )

    payload = {
        "rows_evaluated": len(rows),
        "alphas": alphas,
        "budget_factors": budget_factors,
        "table_csv": str(table_csv),
        "selected_configuration": selected,
        "generated_plots": generated_plots,
    }
    _write_json(payload, summary_json)

    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
