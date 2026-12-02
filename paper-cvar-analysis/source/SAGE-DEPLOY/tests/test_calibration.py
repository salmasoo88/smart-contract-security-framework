import unittest

from sage_deploy.calibration import apply_risk_calibration, fit_risk_calibrator, predict_calibrated_probability


class CalibrationTests(unittest.TestCase):
    def _make_rows(self):
        rows = []
        # Synthetic ML-covered rows with increasing vulnerability probability.
        for i in range(120):
            risk = i / 200.0
            rows.append(
                {
                    "risk": risk,
                    "has_ml": 1,
                    "vulnerabilities": 1 if risk > 0.25 else 0,
                    "p_exploit": min(max(risk * 3.5, 0.01), 0.99),
                }
            )
        rows.append({"risk": 0.15, "has_ml": 0, "vulnerabilities": 0, "p_exploit": 0.6})
        return rows

    def test_fit_and_predict(self):
        rows = self._make_rows()
        cal = fit_risk_calibrator(rows, seed=7)
        self.assertIn("knots", cal)
        self.assertIn("uncertainty_margin", cal)
        p = predict_calibrated_probability(0.2, cal)
        self.assertGreaterEqual(p, 0.0)
        self.assertLessEqual(p, 1.0)

    def test_apply_calibration(self):
        rows = self._make_rows()
        cal = fit_risk_calibrator(rows, seed=7)
        out = apply_risk_calibration(rows, cal, keep_ml_as_final=True)
        self.assertEqual(len(out), len(rows))

        last = out[-1]
        self.assertEqual(last["has_ml"], 0)
        self.assertEqual(last["p_exploit_final_source"], "calibrated_risk")
        self.assertIn("p_exploit_calibrated", last)
        self.assertIn("p_exploit_final", last)
        self.assertIn("p_exploit_lower", last)
        self.assertIn("p_exploit_upper", last)
        self.assertLessEqual(float(last["p_exploit_lower"]), float(last["p_exploit_final"]))
        self.assertGreaterEqual(float(last["p_exploit_upper"]), float(last["p_exploit_final"]))


if __name__ == "__main__":
    unittest.main()
