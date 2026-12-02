from dataclasses import dataclass
from typing import Literal

Action = Literal["DEPLOY", "REVIEW", "REJECT"]


@dataclass(frozen=True)
class ContractFeatures:
    risk: float
    gas: float
    delay: float
    exploit_loss: float
    governance_cost: float


@dataclass(frozen=True)
class ObjectiveWeights:
    alpha: float = 1.0
    beta: float = 1.0
    gamma: float = 1.0


@dataclass(frozen=True)
class PolicyConstraints:
    risk_cap: float = 0.35
    max_gas: float = 5_500_000
    review_risk: float = 0.20
