from dataclasses import dataclass
from typing import List

from .types import Action, ContractFeatures, PolicyConstraints


@dataclass(frozen=True)
class GateResult:
    action: Action
    reasons: List[str]


def policy_gate(features: ContractFeatures, constraints: PolicyConstraints) -> GateResult:
    reasons: List[str] = []

    if features.risk > constraints.risk_cap:
        reasons.append("Risk exceeds hard cap")
        return GateResult(action="REJECT", reasons=reasons)

    if features.gas > constraints.max_gas:
        reasons.append("Gas estimate exceeds policy limit")
        return GateResult(action="REVIEW", reasons=reasons)

    if features.risk > constraints.review_risk:
        reasons.append("Risk above deploy comfort zone")
        return GateResult(action="REVIEW", reasons=reasons)

    reasons.append("Passed policy constraints")
    return GateResult(action="DEPLOY", reasons=reasons)
