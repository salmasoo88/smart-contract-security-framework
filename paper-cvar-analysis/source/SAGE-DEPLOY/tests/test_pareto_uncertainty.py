import unittest

from sage_deploy.pareto import generate_weight_grid, pareto_front, search_pareto
from sage_deploy.types import PolicyConstraints
from sage_deploy.uncertainty import monte_carlo_utility


class ParetoAndUncertaintyTests(unittest.TestCase):
    def test_weight_grid_and_pareto(self):
        grid = generate_weight_grid(step=0.5)
        self.assertEqual(len(grid), 6)

        points = [
            {"security_loss": 1.0, "economic_cost": 2.0, "delay_cost": 3.0},
            {"security_loss": 1.0, "economic_cost": 1.5, "delay_cost": 2.5},
            {"security_loss": 1.2, "economic_cost": 2.2, "delay_cost": 3.2},
        ]
        front = pareto_front(points)
        self.assertEqual(len(front), 1)

    def test_search_and_monte_carlo(self):
        rows = [
            {
                "risk": 0.12,
                "gas": 1_200_000,
                "delay": 0.7,
                "p_exploit": 0.20,
                "exploit_loss_usd": 200_000,
                "governance_cost_usd": 20_000,
            },
            {
                "risk": 0.25,
                "gas": 2_000_000,
                "delay": 1.2,
                "p_exploit": 0.35,
                "exploit_loss_usd": 500_000,
                "governance_cost_usd": 40_000,
            },
        ]
        out = search_pareto(rows, constraints=PolicyConstraints(risk_cap=0.5), step=0.5)
        self.assertGreater(out["num_weight_settings"], 0)
        self.assertGreater(out["num_pareto_points"], 0)

        mc = monte_carlo_utility(trials=500, seed=7)
        self.assertIn("eu_mean", mc)
        self.assertGreaterEqual(mc["probability_eu_positive"], 0.0)
        self.assertLessEqual(mc["probability_eu_positive"], 1.0)


if __name__ == "__main__":
    unittest.main()
