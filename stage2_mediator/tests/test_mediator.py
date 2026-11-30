import unittest

from s3_guard_stage2.compiler import CompilationStatus
from s3_guard_stage2.evaluator import decide
from s3_guard_stage2.mediator import adapt_stage1_record, to_evidence_record


class MediatorInputTests(unittest.TestCase):
    def test_preserves_explicit_aggregate_inputs(self):
        item = {"contract_data": {"contract": "contract A {}", "metadata": {"file_path": "A.sol"}}, "analysis": {"vulnerability_prediction": {"aggregated_probability": 0.2}, "static_analysis": {"vulnerabilities": {"x": {"severity": "high", "count": 2}}}, "structural_analysis": {"complexity": 3}, "gas_analysis": {"estimated_gas": 100}, "risk_score": 0.4}}
        value = adapt_stage1_record(item)
        record = to_evidence_record(value)
        self.assertEqual(record.contract_id, "A.sol")
        self.assertEqual(record.severity_counts["high"], 2)
        self.assertTrue(record.ml_evidence_available)

    def test_missing_aggregate_prediction_is_review_not_invented_score(self):
        value = adapt_stage1_record({"contract_data": {"contract": "contract A {}"}, "analysis": {"vulnerability_prediction": {"EnsembleModel": {"probability": "[.9,.1]"}}}})
        record = to_evidence_record(value)
        record.compiled = True
        record.compilation_status = CompilationStatus.SUCCESS.value
        record.dynamic_ok = True
        record.estimated_gas = 1
        self.assertEqual(decide(record)["full_primary_reason"], "ml_prediction_missing")
