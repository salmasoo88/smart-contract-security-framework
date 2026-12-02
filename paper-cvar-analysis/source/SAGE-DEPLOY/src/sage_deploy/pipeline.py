from typing import Dict

from .economics import economic_report
from .optimizer import choose_action
from .policy import policy_gate
from .types import ContractFeatures, ObjectiveWeights, PolicyConstraints


def evaluate_contract(
    features: ContractFeatures,
    weights: ObjectiveWeights,
    constraints: PolicyConstraints,
    p_exploit_baseline: float,
    p_exploit_mediated: float,
) -> Dict[str, object]:
    gate = policy_gate(features, constraints)

    if gate.action == "REJECT":
        optimizer_output = {
            "action": "REJECT",
            "score": float("inf"),
            "reason": "Blocked by hard policy gate",
        }
    else:
        optimizer_output = choose_action(features, weights, constraints)

    economics = economic_report(
        p_exploit_baseline=p_exploit_baseline,
        p_exploit_mediated=p_exploit_mediated,
        exploit_loss=features.exploit_loss,
        governance_cost=features.governance_cost,
    )

    return {
        "gate": {"action": gate.action, "reasons": gate.reasons},
        "optimizer": optimizer_output,
        "economics": economics,
    }
