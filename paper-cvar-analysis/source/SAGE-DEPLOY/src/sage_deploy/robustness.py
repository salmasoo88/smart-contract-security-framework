import random
from typing import Any, Dict, List, Optional, Sequence

from .pareto import evaluate_weight_setting
from .types import ObjectiveWeights, PolicyConstraints


def _quantile(sorted_values: List[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    idx = int(round(q * (len(sorted_values) - 1)))
    idx = max(0, min(len(sorted_values) - 1, idx))
    return float(sorted_values[idx])


def threshold_sweep(
    rows: Sequence[Dict[str, Any]],
    weights: ObjectiveWeights,
    base_constraints: PolicyConstraints,
    risk_caps: Sequence[float],
    review_risks: Sequence[float],
    max_gas_values: Optional[Sequence[float]] = None,
) -> List[Dict[str, Any]]:
    outputs: List[Dict[str, Any]] = []
    gas_values = list(max_gas_values) if max_gas_values else [float(base_constraints.max_gas)]

    for risk_cap in risk_caps:
        for review_risk in review_risks:
            adjusted_review = float(min(review_risk, max(0.0, risk_cap - 1e-6)))
            for max_gas in gas_values:
                constraints = PolicyConstraints(
                    risk_cap=float(risk_cap),
                    review_risk=adjusted_review,
                    max_gas=float(max_gas),
                )
                metrics = evaluate_weight_setting(rows, weights, constraints)
                outputs.append(
                    {
                        "risk_cap": float(risk_cap),
                        "review_risk": adjusted_review,
                        "max_gas": float(max_gas),
                        **metrics,
                    }
                )

    return outputs


def bootstrap_confidence_intervals(
    rows: Sequence[Dict[str, Any]],
    weights: ObjectiveWeights,
    constraints: PolicyConstraints,
    iterations: int = 200,
    sample_size: Optional[int] = None,
    seed: int = 42,
) -> Dict[str, Any]:
    if not rows:
        return {
            "iterations": 0,
            "sample_size": 0,
            "metrics": {},
        }

    n = len(rows)
    m = int(sample_size) if sample_size is not None else n
    m = max(1, min(m, n))

    rng = random.Random(seed)
    collected: Dict[str, List[float]] = {
        "security_loss": [],
        "economic_cost": [],
        "delay_cost": [],
        "deploy_rate": [],
        "review_rate": [],
        "reject_rate": [],
    }

    for _ in range(max(1, int(iterations))):
        sampled = [rows[rng.randrange(n)] for _ in range(m)]
        metrics = evaluate_weight_setting(sampled, weights, constraints)
        for key in collected:
            collected[key].append(float(metrics[key]))

    summary_metrics: Dict[str, Any] = {}
    for key, values in collected.items():
        values.sort()
        mean = sum(values) / len(values)
        summary_metrics[key] = {
            "mean": float(mean),
            "p05": _quantile(values, 0.05),
            "p50": _quantile(values, 0.50),
            "p95": _quantile(values, 0.95),
        }

    return {
        "iterations": max(1, int(iterations)),
        "sample_size": m,
        "metrics": summary_metrics,
    }
