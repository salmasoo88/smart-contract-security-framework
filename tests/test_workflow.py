import unittest
from pathlib import Path

from s3_guard_stage2.compiler import CompilerEnvironment
from s3_guard_stage2.runtime import DeploymentStatus, ProbeStatus
from s3_guard_stage2.workflow import WorkflowConfig, process_stage1_record


class WorkflowTests(unittest.TestCase):
    def test_synthetic_stage1_record_runs_through_compilation_evm_probe_and_policy(self):
        solcx = Path("C:/Users/Shima/Desktop/dissertation/s3_guard_stage2_reconstruction/.solcx")
        if not (solcx / "solc-v0.5.11" / "solc.exe").is_file():
            self.skipTest("project-local compiler unavailable")
        item = {
            "contract_data": {"contract": "pragma solidity ^0.5.11; contract Sample { function value() external pure returns(uint) { return 42; } }", "metadata": {"file_path": "Synthetic/Sample.sol"}},
            "analysis": {
                "vulnerability_prediction": {"aggregated_probability": 0.0},
                "static_analysis": {"vulnerabilities": {"synthetic": {"severity": "low", "count": 1}}},
                "structural_analysis": {"complexity": 1},
                "gas_analysis": {"estimated_gas": 100},
                "risk_score": 0.4,
            },
        }
        trace = process_stage1_record(item, config=WorkflowConfig(compiler_environment=CompilerEnvironment(str(solcx), "0.5.11")))
        self.assertTrue(trace.record.compiled)
        self.assertEqual(trace.deployment.status, DeploymentStatus.SUCCESS)
        self.assertEqual(len(trace.probes), 1)
        self.assertEqual(trace.probes[0].status, ProbeStatus.SUCCESS)
        self.assertTrue(trace.record.dynamic_ok)
        self.assertIn(trace.decision["full_decision"], {"DEPLOY", "REVIEW", "REJECT"})
