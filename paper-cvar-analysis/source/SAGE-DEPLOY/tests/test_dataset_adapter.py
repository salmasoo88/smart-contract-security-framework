import csv
import json
import pickle
import tempfile
import unittest
from pathlib import Path

from sage_deploy.dataset_adapter import build_unified_dataset


class DatasetAdapterTests(unittest.TestCase):
    def test_merge_csv_and_ml_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_path = root / "summary.csv"
            json_path = root / "ml.json"

            with csv_path.open("w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(
                    f,
                    fieldnames=[
                        "contract_hash",
                        "vulnerabilities",
                        "risk_score",
                        "contract_size",
                        "function_count",
                        "modifier_count",
                        "external_calls",
                        "state_variables",
                    ],
                )
                writer.writeheader()
                writer.writerow(
                    {
                        "contract_hash": "/x/contracts/0xaaa.sol",
                        "vulnerabilities": "2",
                        "risk_score": "0.10",
                        "contract_size": "2000",
                        "function_count": "10",
                        "modifier_count": "1",
                        "external_calls": "2",
                        "state_variables": "3",
                    }
                )
                writer.writerow(
                    {
                        "contract_hash": "/x/contracts/0xbbb.sol",
                        "vulnerabilities": "1",
                        "risk_score": "0.05",
                        "contract_size": "1000",
                        "function_count": "6",
                        "modifier_count": "0",
                        "external_calls": "1",
                        "state_variables": "1",
                    }
                )

            payload = [
                {
                    "contract_data": {
                        "features": {
                            "length": 2000,
                            "num_functions": 10,
                            "num_external_calls": 2,
                            "num_state_vars": 3,
                        },
                        "metadata": {
                            "file_path": "/x/contracts/0xaaa.sol",
                        },
                    },
                    "analysis": {
                        "risk_score": 0.11,
                        "vulnerability_prediction": {
                            "EnsembleModel": {
                                "probability": "[0.90 0.20 0.10 0.30]",
                            }
                        },
                    },
                }
            ]
            json_path.write_text(json.dumps(payload), encoding="utf-8")

            rows = build_unified_dataset(summary_csv_path=csv_path, ml_json_path=json_path)
            self.assertEqual(len(rows), 2)

            by_key = {row["contract_key"]: row for row in rows}
            self.assertEqual(by_key["0xaaa.sol"]["has_ml"], 1)
            self.assertTrue(by_key["0xaaa.sol"]["p_exploit_source"].startswith("ml:"))
            self.assertEqual(by_key["0xbbb.sol"]["has_ml"], 0)
            self.assertEqual(by_key["0xbbb.sol"]["p_exploit_source"], "risk_proxy")

    def test_build_from_pkl_primary_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkl_path = root / "smartbugs.pkl"

            payload = [
                {
                    "contract_data": {
                        "features": {
                            "length": 1500,
                            "num_functions": 5,
                            "num_modifiers": 1,
                            "num_external_calls": 1,
                            "num_state_vars": 2,
                        },
                        "metadata": {
                            "file_path": "/x/contracts/0xccc.sol",
                        },
                    },
                    "analysis": {
                        "risk_score": 0.12,
                        "static_analysis": {
                            "vulnerabilities": {
                                "overflow": {"count": 2},
                                "reentrancy": {"count": 0},
                            }
                        },
                    },
                }
            ]

            with pkl_path.open("wb") as f:
                pickle.dump(payload, f)

            rows = build_unified_dataset(smartbugs_pkl_path=pkl_path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["contract_key"], "0xccc.sol")
            self.assertEqual(rows[0]["vulnerabilities"], 1)


if __name__ == "__main__":
    unittest.main()
