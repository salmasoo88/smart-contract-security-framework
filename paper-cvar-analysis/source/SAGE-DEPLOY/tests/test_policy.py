import unittest

from sage_deploy.policy import policy_gate
from sage_deploy.types import ContractFeatures, PolicyConstraints


class PolicyTests(unittest.TestCase):
    def test_reject_on_hard_risk_cap(self):
        features = ContractFeatures(
            risk=0.9,
            gas=100000,
            delay=1.0,
            exploit_loss=1_000_000,
            governance_cost=1000,
        )
        result = policy_gate(features, PolicyConstraints(risk_cap=0.35))
        self.assertEqual(result.action, "REJECT")

    def test_review_on_high_risk_below_cap(self):
        features = ContractFeatures(
            risk=0.3,
            gas=100000,
            delay=1.0,
            exploit_loss=1_000_000,
            governance_cost=1000,
        )
        result = policy_gate(features, PolicyConstraints(review_risk=0.2, risk_cap=0.35))
        self.assertEqual(result.action, "REVIEW")


if __name__ == "__main__":
    unittest.main()
