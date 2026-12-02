import math
import random
from typing import Dict, List


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def _positive_normal(rng: random.Random, mean: float, std: float) -> float:
    if std <= 0:
        return max(mean, 0.0)
    return max(rng.gauss(mean, std), 0.0)


def _quantile(sorted_values: List[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    idx = int(round(q * (len(sorted_values) - 1)))
    idx = max(0, min(len(sorted_values) - 1, idx))
    return float(sorted_values[idx])


def monte_carlo_utility(
    trials: int = 10_000,
    p_exploit_mean: float = 0.25,
    p_exploit_std: float = 0.08,
    exploit_loss_mean: float = 300_000.0,
    exploit_loss_std: float = 100_000.0,
    governance_cost_mean: float = 40_000.0,
    governance_cost_std: float = 12_000.0,
    seed: int = 42,
) -> Dict[str, float]:
    if trials <= 0:
        raise ValueError("trials must be positive")

    rng = random.Random(seed)
    samples: List[float] = []

    for _ in range(trials):
        p_exploit = _clamp01(rng.gauss(p_exploit_mean, p_exploit_std))
        exploit_loss = _positive_normal(rng, exploit_loss_mean, exploit_loss_std)
        governance_cost = _positive_normal(rng, governance_cost_mean, governance_cost_std)
        utility = (p_exploit * exploit_loss) - governance_cost
        samples.append(float(utility))

    samples.sort()
    mean = sum(samples) / len(samples)
    variance = sum((x - mean) ** 2 for x in samples) / len(samples)
    std = math.sqrt(variance)
    positive_rate = sum(1 for x in samples if x > 0.0) / float(len(samples))

    return {
        "trials": float(len(samples)),
        "eu_mean": float(mean),
        "eu_std": float(std),
        "eu_p05": _quantile(samples, 0.05),
        "eu_p50": _quantile(samples, 0.50),
        "eu_p95": _quantile(samples, 0.95),
        "probability_eu_positive": float(positive_rate),
    }
