import unittest

from sage_deploy.robustness import bootstrap_confidence_intervals, threshold_sweep
from sage_deploy.types import ObjectiveWeights, PolicyConstraints


class RobustnessTests(unittest.TestCase):
    def _rows(self):
        return [
            {
                "risk": 0.10,
                "gas": 1_000_000,
                "delay": 0.6,
                "p_exploit": 0.20,
                "exploit_loss_usd": 120_000,
                "governance_cost_usd": 12_000,
            },
            {
                "risk": 0.25,
                "gas": 2_000_000,
                "delay": 1.4,
                "p_exploit": 0.45,
                "exploit_loss_usd": 250_000,
                "governance_cost_usd": 25_000,
            },
            {
                "risk": 0.05,
                "gas": 700_000,
                "delay": 0.3,
                "p_exploit": 0.10,
                "exploit_loss_usd": 80_000,
                "governance_cost_usd": 8_000,
            },
        ]

    def test_threshold_sweep(self):
        rows = self._rows()
        out = threshold_sweep(
            rows=rows,
            weights=ObjectiveWeights(alpha=0.5, beta=0.3, gamma=0.2),
            base_constraints=PolicyConstraints(),
            risk_caps=[0.3, 0.4],
            review_risks=[0.1, 0.2],
            max_gas_values=[3_000_000],
        )
        self.assertEqual(len(out), 4)
        self.assertIn("security_loss", out[0])

    def test_bootstrap(self):
        rows = self._rows()
        out = bootstrap_confidence_intervals(
            rows=rows,
            weights=ObjectiveWeights(alpha=0.5, beta=0.3, gamma=0.2),
            constraints=PolicyConstraints(),
            iterations=25,
            seed=5,
        )
        self.assertEqual(out["iterations"], 25)
        self.assertIn("security_loss", out["metrics"])


if __name__ == "__main__":
    unittest.main()
