from typing import Any, Dict, List, Sequence

from .optimizer import choose_action
from .types import ContractFeatures, ObjectiveWeights, PolicyConstraints

_ACTION_SECURITY_FACTOR = {"DEPLOY": 1.0, "REVIEW": 0.45, "REJECT": 0.07}
_ACTION_ECONOMIC_FACTOR = {"DEPLOY": 0.35, "REVIEW": 1.0, "REJECT": 0.65}
_ACTION_DELAY_FACTOR = {"DEPLOY": 0.1, "REVIEW": 1.0, "REJECT": 0.6}


def generate_weight_grid(step: float = 0.1) -> List[ObjectiveWeights]:
    if step <= 0.0 or step > 1.0:
        raise ValueError("step must be in (0, 1]")

    max_index = int(round(1.0 / step))
    weights: List[ObjectiveWeights] = []
    seen = set()

    for i in range(max_index + 1):
        alpha = round(i * step, 6)
        for j in range(max_index + 1):
            beta = round(j * step, 6)
            gamma = round(1.0 - alpha - beta, 6)
            if gamma < -1e-9:
                continue
            if gamma < 0:
                gamma = 0.0
            key = (alpha, beta, gamma)
            if key in seen:
                continue
            seen.add(key)
            weights.append(ObjectiveWeights(alpha=alpha, beta=beta, gamma=gamma))

    return weights


def evaluate_weight_setting(
    rows: Sequence[Dict[str, Any]],
    weights: ObjectiveWeights,
    constraints: PolicyConstraints,
) -> Dict[str, Any]:
    if not rows:
        return {
            "alpha": weights.alpha,
            "beta": weights.beta,
            "gamma": weights.gamma,
            "security_loss": 0.0,
            "economic_cost": 0.0,
            "delay_cost": 0.0,
            "deploy_rate": 0.0,
            "review_rate": 0.0,
            "reject_rate": 0.0,
            "n": 0,
        }

    security_loss = 0.0
    economic_cost = 0.0
    delay_cost = 0.0
    action_counts = {"DEPLOY": 0, "REVIEW": 0, "REJECT": 0}

    for row in rows:
        features = ContractFeatures(
            risk=float(row["risk"]),
            gas=float(row["gas"]),
            delay=float(row["delay"]),
            exploit_loss=float(row.get("exploit_loss_usd", 0.0)),
            governance_cost=float(row.get("governance_cost_usd", 0.0)),
        )

        chosen = choose_action(features=features, weights=weights, constraints=constraints)
        action = str(chosen.get("action", "REJECT"))
        if action not in action_counts:
            action = "REJECT"
        action_counts[action] += 1

        p_exploit = float(row.get("p_exploit", row["risk"]))
        exploit_loss = float(row.get("exploit_loss_usd", 0.0))
        governance_cost = float(row.get("governance_cost_usd", 0.0))
        delay_value = float(row.get("delay", 0.0))
        gas_value = float(row.get("gas", 0.0))

        security_loss += p_exploit * exploit_loss * _ACTION_SECURITY_FACTOR[action]
        economic_cost += (governance_cost * _ACTION_ECONOMIC_FACTOR[action]) + (gas_value * 1e-6)
        delay_cost += delay_value * _ACTION_DELAY_FACTOR[action]

    n = float(len(rows))
    return {
        "alpha": weights.alpha,
        "beta": weights.beta,
        "gamma": weights.gamma,
        "security_loss": security_loss / n,
        "economic_cost": economic_cost / n,
        "delay_cost": delay_cost / n,
        "deploy_rate": action_counts["DEPLOY"] / n,
        "review_rate": action_counts["REVIEW"] / n,
        "reject_rate": action_counts["REJECT"] / n,
        "n": int(n),
    }


def _dominates(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    a_vals = (float(a["security_loss"]), float(a["economic_cost"]), float(a["delay_cost"]))
    b_vals = (float(b["security_loss"]), float(b["economic_cost"]), float(b["delay_cost"]))
    return all(x <= y for x, y in zip(a_vals, b_vals)) and any(x < y for x, y in zip(a_vals, b_vals))


def pareto_front(points: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    front: List[Dict[str, Any]] = []
    for i, point in enumerate(points):
        dominated = False
        for j, other in enumerate(points):
            if i == j:
                continue
            if _dominates(other, point):
                dominated = True
                break
        if not dominated:
            front.append(point)

    front.sort(key=lambda p: (float(p["security_loss"]), float(p["economic_cost"]), float(p["delay_cost"])))
    return front


def search_pareto(
    rows: Sequence[Dict[str, Any]],
    constraints: PolicyConstraints,
    step: float = 0.1,
) -> Dict[str, Any]:
    grid = generate_weight_grid(step=step)
    evaluations = [evaluate_weight_setting(rows, weights, constraints) for weights in grid]
    front = pareto_front(evaluations)
    return {
        "num_weight_settings": len(evaluations),
        "num_pareto_points": len(front),
        "all_points": evaluations,
        "pareto_points": front,
    }
