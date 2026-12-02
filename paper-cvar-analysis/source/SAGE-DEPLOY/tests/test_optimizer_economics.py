import unittest

from sage_deploy.economics import break_even_governance_cost, expected_utility
from sage_deploy.optimizer import choose_action
from sage_deploy.types import ContractFeatures, ObjectiveWeights, PolicyConstraints


class OptimizerEconomicsTests(unittest.TestCase):
    def test_choose_action_returns_valid_label(self):
        features = ContractFeatures(
            risk=0.18,
            gas=1_500_000,
            delay=0.4,
            exploit_loss=2_000_000,
            governance_cost=30_000,
        )
        out = choose_action(features, ObjectiveWeights(1.0, 0.8, 0.5), PolicyConstraints())
        self.assertIn(out["action"], {"DEPLOY", "REVIEW", "REJECT"})

    def test_review_threshold_blocks_direct_deploy(self):
        features = ContractFeatures(
            risk=0.28,
            gas=1_000_000,
            delay=0.8,
            exploit_loss=1_000_000,
            governance_cost=20_000,
        )
        constraints = PolicyConstraints(risk_cap=0.50, review_risk=0.20)
        out = choose_action(features, ObjectiveWeights(1.0, 0.3, 0.3), constraints)
        self.assertIn(out["action"], {"REVIEW", "REJECT"})

    def test_expected_utility_and_break_even(self):
        eu = expected_utility(
            p_exploit=0.1,
            exploit_loss=1_000_000,
            governance_cost=50_000,
        )
        self.assertAlmostEqual(eu, 50_000)

        be = break_even_governance_cost(0.1, 1_000_000)
        self.assertAlmostEqual(be, 100_000)


if __name__ == "__main__":
    unittest.main()
