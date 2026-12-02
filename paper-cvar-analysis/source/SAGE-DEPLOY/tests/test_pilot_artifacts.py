import tempfile
import unittest
from pathlib import Path

from sage_deploy.pilot_artifacts import (
    evaluate_certificate_configuration,
    load_rows_from_csv,
    sweep_certificate,
)
from sage_deploy.dataset_adapter import write_dataset_csv


class PilotArtifactsTests(unittest.TestCase):
    def _rows(self):
        return [
            {
                "contract_key": "a",
                "p_exploit_upper": 0.01,
                "p_exploit_final": 0.01,
                "exploit_loss_usd": 1000.0,
                "governance_cost_usd": 500.0,
            },
            {
                "contract_key": "b",
                "p_exploit_upper": 0.50,
                "p_exploit_final": 0.50,
                "exploit_loss_usd": 2000.0,
                "governance_cost_usd": 10.0,
            },
        ]

    def test_eval_configuration(self):
        out = evaluate_certificate_configuration(self._rows(), alpha=0.95, budget_factor=100.0)
        self.assertIn("deploy_rate", out)
        self.assertIn("certificate_violation_rate", out)
        self.assertGreaterEqual(out["deploy_rate"], 0.0)
        self.assertLessEqual(out["deploy_rate"], 1.0)

    def test_sweep(self):
        out = sweep_certificate(self._rows(), alphas=[0.9, 0.95], budget_factors=[10.0, 100.0])
        self.assertEqual(len(out), 4)

    def test_load_rows_from_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "stage2.csv"
            write_dataset_csv(self._rows(), p)
            loaded = load_rows_from_csv(p)
            self.assertEqual(len(loaded), 2)
            self.assertIsInstance(loaded[0]["exploit_loss_usd"], float)


if __name__ == "__main__":
    unittest.main()
