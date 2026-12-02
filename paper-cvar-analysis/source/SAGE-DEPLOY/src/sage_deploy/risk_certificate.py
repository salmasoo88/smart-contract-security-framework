from typing import Any, Dict, List, Sequence


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def bernoulli_expected_loss(probability: float, exploit_loss: float) -> float:
    return _clamp01(probability) * max(float(exploit_loss), 0.0)


def bernoulli_cvar(probability: float, exploit_loss: float, alpha: float = 0.95) -> float:
    p = _clamp01(probability)
    loss = max(float(exploit_loss), 0.0)
    if alpha < 0.0 or alpha >= 1.0:
        raise ValueError("alpha must be in [0, 1)")

    # Closed-form CVaR for Bernoulli loss X in {0, L}: P(X=L)=p.
    if alpha <= (1.0 - p):
        denom = max(1e-12, 1.0 - alpha)
        return (p * loss) / denom
    return loss


def certify_row(
    row: Dict[str, Any],
    alpha: float = 0.95,
    budget_factor: float = 1.0,
    fallback_probability_key: str = "p_exploit_final",
) -> Dict[str, Any]:
    cloned = dict(row)

    p_upper = cloned.get("p_exploit_upper")
    if p_upper is None:
        p_upper = cloned.get(fallback_probability_key, cloned.get("p_exploit", 0.0))

    p_upper = _clamp01(float(p_upper))
    exploit_loss = max(float(cloned.get("exploit_loss_usd", 0.0)), 0.0)

    base_budget = max(float(cloned.get("governance_cost_usd", 0.0)), 0.0)
    budget = max(base_budget * max(float(budget_factor), 0.0), 1e-9)

    expected_loss_upper = bernoulli_expected_loss(p_upper, exploit_loss)
    cvar_upper = bernoulli_cvar(p_upper, exploit_loss, alpha=alpha)

    should_deploy = cvar_upper <= budget
    decision = "DEPLOY" if should_deploy else "REVIEW"

    cloned["certificate_alpha"] = float(alpha)
    cloned["risk_budget_usd"] = float(round(budget, 6))
    cloned["expected_loss_upper_usd"] = float(round(expected_loss_upper, 6))
    cloned["cvar_upper_usd"] = float(round(cvar_upper, 6))
    cloned["certificate_decision"] = decision
    cloned["certificate_pass"] = 1 if should_deploy else 0
    cloned["certificate_reason"] = (
        "Upper-tail loss is within risk budget"
        if should_deploy
        else "Upper-tail loss exceeds risk budget"
    )

    return cloned


def run_certification(
    rows: Sequence[Dict[str, Any]],
    alpha: float = 0.95,
    budget_factor: float = 1.0,
) -> Dict[str, Any]:
    certified_rows: List[Dict[str, Any]] = [
        certify_row(row, alpha=alpha, budget_factor=budget_factor)
        for row in rows
    ]

    n = len(certified_rows)
    deploy = sum(int(r.get("certificate_decision") == "DEPLOY") for r in certified_rows)
    review = n - deploy

    def _avg(key: str) -> float:
        if n == 0:
            return 0.0
        return float(sum(float(r.get(key, 0.0)) for r in certified_rows) / n)

    summary = {
        "rows": n,
        "alpha": float(alpha),
        "budget_factor": float(budget_factor),
        "deploy_rate": float((deploy / n) if n else 0.0),
        "review_rate": float((review / n) if n else 0.0),
        "avg_expected_loss_upper_usd": _avg("expected_loss_upper_usd"),
        "avg_cvar_upper_usd": _avg("cvar_upper_usd"),
        "avg_risk_budget_usd": _avg("risk_budget_usd"),
    }

    return {
        "rows": certified_rows,
        "summary": summary,
    }
