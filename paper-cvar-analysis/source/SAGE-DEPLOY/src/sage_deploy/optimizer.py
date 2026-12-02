from typing import Dict, List

from .types import Action, ContractFeatures, ObjectiveWeights, PolicyConstraints

ACTIONS: List[Action] = ["DEPLOY", "REVIEW", "REJECT"]


def _norm_gas(gas: float, max_gas: float) -> float:
    if max_gas <= 0:
        return 1.0
    return min(max(gas / max_gas, 0.0), 2.0)


def _action_risk_factor(action: Action) -> float:
    if action == "DEPLOY":
        return 1.0
    if action == "REVIEW":
        return 0.35
    return 0.05


def _action_delay_factor(action: Action) -> float:
    if action == "DEPLOY":
        return 0.10
    if action == "REVIEW":
        return 0.60
    return 0.35


def _action_gas_factor(action: Action) -> float:
    if action == "DEPLOY":
        return 1.0
    if action == "REVIEW":
        return 0.25
    return 0.10


def objective(
    action: Action,
    features: ContractFeatures,
    weights: ObjectiveWeights,
    constraints: PolicyConstraints,
) -> float:
    risk_term = weights.alpha * (_action_risk_factor(action) * features.risk)
    gas_term = weights.beta * (_action_gas_factor(action) * _norm_gas(features.gas, constraints.max_gas))
    delay_term = weights.gamma * (_action_delay_factor(action) * features.delay)
    return risk_term + gas_term + delay_term


def choose_action(
    features: ContractFeatures,
    weights: ObjectiveWeights,
    constraints: PolicyConstraints,
) -> Dict[str, object]:
    if features.risk > constraints.risk_cap:
        return {
            "action": "REJECT",
            "score": float("inf"),
            "reason": "Hard risk cap violated",
        }

    candidate_actions: List[Action] = ACTIONS
    if features.risk > constraints.review_risk:
        # Above the review threshold, direct deployment is not allowed.
        candidate_actions = ["REVIEW", "REJECT"]

    scores: Dict[Action, float] = {
        action: objective(action, features, weights, constraints)
        for action in candidate_actions
    }
    best_action = min(scores, key=scores.get)

    return {
        "action": best_action,
        "score": scores[best_action],
        "all_scores": scores,
    }
