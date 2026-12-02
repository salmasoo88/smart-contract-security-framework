import csv
import tempfile
import unittest
from pathlib import Path

from sage_deploy.merge_datasets import SourceConfig, merge_unified_datasets


class MergeDatasetsTests(unittest.TestCase):
    def _write_summary_csv(self, path: Path, rows):
        with path.open("w", encoding="utf-8", newline="") as f:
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
            for row in rows:
                writer.writerow(row)

    def test_merge_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            smartbugs_csv = root / "smartbugs.csv"
            solidifi_csv = root / "solidifi.csv"

            self._write_summary_csv(
                smartbugs_csv,
                [
                    {
                        "contract_hash": "/a/contracts/shared.sol",
                        "vulnerabilities": "1",
                        "risk_score": "0.10",
                        "contract_size": "1000",
                        "function_count": "8",
                        "modifier_count": "0",
                        "external_calls": "1",
                        "state_variables": "1",
                    },
                    {
                        "contract_hash": "/a/contracts/sb_only.sol",
                        "vulnerabilities": "2",
                        "risk_score": "0.20",
                        "contract_size": "1300",
                        "function_count": "9",
                        "modifier_count": "1",
                        "external_calls": "1",
                        "state_variables": "2",
                    },
                ],
            )
            self._write_summary_csv(
                solidifi_csv,
                [
                    {
                        "contract_hash": "/b/contracts/shared.sol",
                        "vulnerabilities": "3",
                        "risk_score": "0.15",
                        "contract_size": "1200",
                        "function_count": "7",
                        "modifier_count": "0",
                        "external_calls": "2",
                        "state_variables": "1",
                    },
                    {
                        "contract_hash": "/b/contracts/sf_only.sol",
                        "vulnerabilities": "1",
                        "risk_score": "0.05",
                        "contract_size": "900",
                        "function_count": "5",
                        "modifier_count": "0",
                        "external_calls": "0",
                        "state_variables": "1",
                    },
                ],
            )

            rows, summary = merge_unified_datasets(
                source_configs=[
                    SourceConfig(name="smartbugs", summary_csv_path=smartbugs_csv),
                    SourceConfig(name="solidifi", summary_csv_path=solidifi_csv),
                ],
                dedup_mode="source_path",
            )

            # Source-path dedup is namespaced by dataset, so all four are kept.
            self.assertEqual(len(rows), 4)
            self.assertEqual(summary["rows"], 4)
            self.assertIn("smartbugs", summary["by_dataset"])
            self.assertIn("solidifi", summary["by_dataset"])
            self.assertIn("dataset", rows[0])
            self.assertIn("record_id", rows[0])


if __name__ == "__main__":
    unittest.main()
