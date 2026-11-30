import unittest

from s3_guard_stage2.compiler import CompilationStatus
from s3_guard_stage2.evaluator import EvidenceRecord, decide, summarise
from s3_guard_stage2.policy import BALANCED_POLICY, combine_security, rule_security


class PolicyTests(unittest.TestCase):
    def test_documented_component_weights_preserve_a_hundred_point_score(self) -> None:
        score = combine_security(
            {"rule": 100.0, "ml": 100.0, "gas": 100.0, "complexity": 100.0},
            BALANCED_POLICY,
        )
        self.assertEqual(score, 100.0)


    def test_rule_security_declines_with_high_severity_findings(self) -> None:
        clean = rule_security({}, BALANCED_POLICY)
        concerning = rule_security({"high": 1}, BALANCED_POLICY)
        self.assertEqual(clean, 100.0)
        self.assertLess(concerning, clean)


    def test_incomplete_runtime_is_a_review_gate(self) -> None:
        result = decide(
            EvidenceRecord(
                contract_id="example",
                source="contract Example {}",
                vulnerability_probability=0.0,
                severity_counts={},
                complexity=1.0,
                estimated_gas=1.0,
                compiled=True,
                compilation_status=CompilationStatus.SUCCESS.value,
                rpc_connected=True,
                dynamic_ok=False,
            )
        )
        self.assertEqual(result["full_decision"], "REVIEW")
        self.assertEqual(result["full_primary_reason"], "runtime_incomplete")


    def test_false_block_metric_is_explicitly_limited_to_reference_safe_rows(self) -> None:
        summary = summarise(
            [
                {"full_decision": "DEPLOY", "gt_any_vuln": False, "processing_ms": 1.0},
                {"full_decision": "REJECT", "gt_any_vuln": False, "processing_ms": 2.0},
                {"full_decision": "REJECT", "gt_any_vuln": True, "processing_ms": 3.0},
            ]
        )
        self.assertEqual(summary["policy_false_block_rate"], 0.5)
