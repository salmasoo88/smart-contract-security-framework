"""Stage 2 score and decision policy specified in dissertation Chapter 8."""

from __future__ import annotations

from dataclasses import dataclass, field
from math import exp, log
from typing import Mapping


def sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + exp(-value))
    exponent = exp(value)
    return exponent / (1.0 + exponent)


@dataclass(frozen=True)
class PolicyProfile:
    """Explicit, versioned mediation policy.

    Defaults preserve the balanced score parameters documented in Chapter 8.
    Routing gates and decision thresholds are reconstruction settings because the
    original v4 configuration file has not been recovered.
    """

    name: str
    deploy_min_security: float
    review_min_security: float
    severity_saturation: Mapping[str, float] = field(
        default_factory=lambda: {"high": 1.35, "medium": 0.95, "low": 0.65}
    )
    severity_weight: Mapping[str, float] = field(
        default_factory=lambda: {"high": 1.00, "medium": 0.62, "low": 0.34}
    )
    high_medium_adjustment: float = 0.0
    component_weights: Mapping[str, float] = field(
        default_factory=lambda: {"rule": 0.45, "ml": 0.30, "gas": 0.20, "complexity": 0.05}
    )
    fusion_geometric_weight: float = 0.60
    ml_sigma: float = 0.13
    gas_slope: float = 7.0
    gas_reference: float = 5_500_000.0
    complexity_slope: float = 6.0
    complexity_reference: float = 35.0
    geometric_floor: float = 1e-6
    max_estimated_gas: float = 5_500_000.0
    reject_compile_failure: bool = True
    review_runtime_blockers: bool = True

    def __post_init__(self) -> None:
        if not 0 <= self.review_min_security <= self.deploy_min_security <= 100:
            raise ValueError("Thresholds must satisfy 0 <= review <= deploy <= 100")
        if abs(sum(self.component_weights.values()) - 1.0) > 1e-9:
            raise ValueError("Component weights must sum to one")


BALANCED_POLICY = PolicyProfile(
    name="balanced-reconstruction-v1",
    deploy_min_security=68.0,
    review_min_security=50.0,
)


def rule_security(
    severity_counts: Mapping[str, int], policy: PolicyProfile
) -> float:
    """Compute S_rule = 100 - R_rule from dissertation Equation 8.1."""
    contribution = 0.0
    present = 0
    for severity in ("high", "medium", "low"):
        count = max(0, int(severity_counts.get(severity, 0)))
        if count:
            present += 1
        alpha = policy.severity_saturation[severity]
        weight = policy.severity_weight[severity]
        contribution += weight * (1.0 - exp(-alpha * count))
    if severity_counts.get("high", 0) and severity_counts.get("medium", 0):
        contribution += policy.high_medium_adjustment
    contribution += 0.05 * max(0, present - 1)
    return 100.0 - 100.0 * min(1.0, contribution)


def ml_security(vulnerability_probability: float, policy: PolicyProfile) -> float:
    return 100.0 * sigmoid((0.5 - vulnerability_probability) / policy.ml_sigma)


def resource_security(value: float, reference: float, slope: float) -> float:
    return 100.0 * sigmoid(slope * (1.0 - value / reference))


def combine_security(components: Mapping[str, float], policy: PolicyProfile) -> float:
    """Compute the Chapter 8 arithmetic/geometric fused security score S2."""
    values = {key: max(0.0, min(100.0, float(components[key]))) for key in policy.component_weights}
    arithmetic = sum(policy.component_weights[key] * values[key] for key in values)
    geometric = 100.0 * exp(
        sum(
            policy.component_weights[key]
            * log(max(values[key] / 100.0, policy.geometric_floor))
            for key in values
        )
    )
    return policy.fusion_geometric_weight * geometric + (1.0 - policy.fusion_geometric_weight) * arithmetic
