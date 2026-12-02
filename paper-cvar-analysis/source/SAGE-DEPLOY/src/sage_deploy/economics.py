from typing import Dict


def expected_utility(
    p_exploit: float,
    exploit_loss: float,
    governance_cost: float,
    false_positive_cost: float = 0.0,
    false_negative_cost: float = 0.0,
) -> float:
    p = min(max(p_exploit, 0.0), 1.0)
    return (p * exploit_loss) - governance_cost - false_positive_cost - false_negative_cost


def roi(baseline_expected_loss: float, mediated_expected_loss: float) -> float:
    denom = max(abs(mediated_expected_loss), 1e-9)
    return (baseline_expected_loss - mediated_expected_loss) / denom


def break_even_governance_cost(p_exploit: float, exploit_loss: float) -> float:
    p = min(max(p_exploit, 0.0), 1.0)
    return p * exploit_loss


def economic_report(
    p_exploit_baseline: float,
    p_exploit_mediated: float,
    exploit_loss: float,
    governance_cost: float,
) -> Dict[str, float]:
    baseline_loss = p_exploit_baseline * exploit_loss
    mediated_loss = expected_utility(
        p_exploit=p_exploit_mediated,
        exploit_loss=exploit_loss,
        governance_cost=governance_cost,
    )
    return {
        "baseline_expected_loss": baseline_loss,
        "mediated_expected_utility": mediated_loss,
        "roi": roi(baseline_loss, mediated_loss),
        "break_even_governance_cost": break_even_governance_cost(
            p_exploit=p_exploit_mediated,
            exploit_loss=exploit_loss,
        ),
    }
