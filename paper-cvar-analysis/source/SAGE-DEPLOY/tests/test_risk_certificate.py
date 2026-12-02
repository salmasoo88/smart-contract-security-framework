import unittest

from sage_deploy.risk_certificate import bernoulli_cvar, certify_row, run_certification


class RiskCertificateTests(unittest.TestCase):
    def test_bernoulli_cvar_bounds(self):
        c = bernoulli_cvar(0.2, 1000.0, alpha=0.95)
        self.assertGreaterEqual(c, 0.0)
        self.assertLessEqual(c, 1000.0)

    def test_certify_row(self):
        row = {
            "p_exploit_upper": 0.2,
            "exploit_loss_usd": 10000.0,
            "governance_cost_usd": 5000.0,
        }
        out = certify_row(row, alpha=0.95, budget_factor=1.0)
        self.assertIn(out["certificate_decision"], {"DEPLOY", "REVIEW"})
        self.assertIn("cvar_upper_usd", out)
        self.assertIn("risk_budget_usd", out)

    def test_run_certification(self):
        rows = [
            {
                "p_exploit_upper": 0.05,
                "exploit_loss_usd": 10000.0,
                "governance_cost_usd": 5000.0,
            },
            {
                "p_exploit_upper": 0.8,
                "exploit_loss_usd": 10000.0,
                "governance_cost_usd": 500.0,
            },
        ]
        out = run_certification(rows, alpha=0.95, budget_factor=1.0)
        self.assertEqual(out["summary"]["rows"], 2)
        self.assertEqual(len(out["rows"]), 2)


if __name__ == "__main__":
    unittest.main()
