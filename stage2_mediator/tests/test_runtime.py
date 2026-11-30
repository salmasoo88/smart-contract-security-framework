import hashlib
import unittest

from s3_guard_stage2.compiler import CompilationResult, CompilationStatus
from s3_guard_stage2.evaluator import EvidenceRecord, apply_compilation, apply_deployment, decide
from s3_guard_stage2.runtime import DeploymentStatus, LocalEvmConfig, create_local_web3, deploy_compilation


SUCCESS_BYTECODE = "60006000f3"  # Creation code which returns empty runtime bytecode.
FAILURE_BYTECODE = "60006000fd"  # Creation code which reverts.


def compilation(bytecode=SUCCESS_BYTECODE):
    return CompilationResult(
        status=CompilationStatus.SUCCESS,
        source_name="Synthetic.sol",
        source_sha256="a" * 64,
        contract_name="Synthetic",
        compiler_version="0.8.20",
        compiler_settings={"optimizer_enabled": False},
        abi=[],
        bytecode=bytecode,
    )


class OfflineWeb3:
    def is_connected(self):
        return False


class RuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web3 = create_local_web3()

    def test_deploys_to_an_isolated_local_evm_and_records_gas(self):
        result = deploy_compilation(compilation(), contract_id="synthetic-1", source_sha256="a" * 64, web3=self.web3)
        self.assertEqual(result.status, DeploymentStatus.SUCCESS)
        self.assertTrue(result.transaction_hash)
        self.assertTrue(result.contract_address)
        self.assertGreater(result.gas_used or 0, 0)

    def test_records_a_reverted_deployment_without_calling_it_a_vulnerability(self):
        result = deploy_compilation(compilation(FAILURE_BYTECODE), contract_id="synthetic-2", source_sha256="a" * 64, web3=self.web3)
        self.assertEqual(result.status, DeploymentStatus.DEPLOYMENT_FAILED)

    def test_reports_unavailable_rpc_explicitly(self):
        result = deploy_compilation(compilation(), contract_id="synthetic-3", source_sha256="a" * 64, web3=OfflineWeb3())
        self.assertEqual(result.status, DeploymentStatus.RPC_UNAVAILABLE)

    def test_deployment_provenance_flows_into_evaluation(self):
        source = "contract Synthetic {}"
        record = EvidenceRecord("synthetic-4", source, 0.0, {}, 1.0, estimated_gas=1.0)
        compiled = compilation()
        compiled.source_sha256 = hashlib.sha256(source.encode()).hexdigest()
        apply_compilation(record, compiled)
        result = deploy_compilation(compiled, contract_id=record.contract_id, source_sha256=compiled.source_sha256, web3=self.web3)
        apply_deployment(record, result)
        row = decide(record)
        self.assertEqual(row["source_sha256"], compiled.source_sha256)
        self.assertEqual(row["deployment_status"], "success")
        self.assertEqual(row["deployment_gas_used"], result.gas_used)
        self.assertEqual(row["full_primary_reason"], "runtime_incomplete")

