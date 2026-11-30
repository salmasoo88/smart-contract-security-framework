import hashlib
import unittest

from eth_utils import keccak
from web3.exceptions import TimeExhausted

from s3_guard_stage2.compiler import CompilationResult, CompilationStatus
from s3_guard_stage2.runtime import (
    DeploymentStatus,
    ProbeConfig,
    ProbeSpec,
    ProbeStatus,
    create_local_web3,
    default_probe_specs,
    deploy_compilation,
    execute_abi_probes,
)
from s3_guard_stage2.runtime import _status_for_exception


def creation_code(runtime: str) -> str:
    size = len(bytes.fromhex(runtime))
    return f"60{size:02x}600c60003960{size:02x}6000f3" + runtime


def dispatcher(selector: str, body: str) -> str:
    # Load calldata from byte zero, then compare its first four bytes with the
    # ABI selector.  This intentionally tiny dispatcher is only a synthetic
    # test fixture; production contracts come from compiler artifacts.
    prefix = "60003560e01c63" + selector + "14"
    # Prefix + PUSH1 destination + JUMPI + fallback revert is 20 bytes.
    return prefix + "60145760006000fd5b" + body


def artifact(name: str, abi, bytecode: str) -> CompilationResult:
    return CompilationResult(
        status=CompilationStatus.SUCCESS, source_name="Synthetic.sol", source_sha256="f" * 64,
        contract_name=name, compiler_version="synthetic", compiler_settings={}, abi=abi, bytecode=bytecode,
    )


class OfflineWeb3:
    def is_connected(self):
        return False


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web3 = create_local_web3()

    def deploy(self, name, abi, runtime):
        source_hash = hashlib.sha256(name.encode()).hexdigest()
        compiled = artifact(name, abi, creation_code(runtime))
        deployed = deploy_compilation(compiled, contract_id=name, source_sha256=source_hash, web3=self.web3)
        self.assertEqual(deployed.status, DeploymentStatus.SUCCESS)
        return deployed, abi

    def test_read_only_call_and_gas_estimate(self):
        abi = [{"type": "function", "name": "value", "inputs": [], "outputs": [{"type": "uint256"}], "stateMutability": "view"}]
        selector = keccak(text="value()")[:4].hex()
        deployed, abi = self.deploy("read", abi, dispatcher(selector, "602a60005260206000f3"))
        result = execute_abi_probes(deployed, abi, [ProbeSpec("read-value", "value")], web3=self.web3)[0]
        self.assertEqual(result.status, ProbeStatus.SUCCESS)
        self.assertEqual(result.return_value, "42")
        self.assertIsNotNone(result.estimated_gas)
        self.assertIsNone(result.actual_gas_used)

    def test_state_changing_call_requires_explicit_test_conditions_and_records_gas(self):
        abi = [{"type": "function", "name": "mutate", "inputs": [], "outputs": [], "stateMutability": "nonpayable"}]
        selector = keccak(text="mutate()")[:4].hex()
        deployed, abi = self.deploy("write", abi, dispatcher(selector, "600160005500"))
        skipped = execute_abi_probes(deployed, abi, [ProbeSpec("write", "mutate")], web3=self.web3)[0]
        self.assertEqual(skipped.status, ProbeStatus.SKIPPED)
        result = execute_abi_probes(
            deployed, abi, [ProbeSpec("write", "mutate", execute_transaction=True)], web3=self.web3,
            config=ProbeConfig(allow_state_changing=True, transaction_gas_limit=100_000),
        )[0]
        self.assertEqual(result.status, ProbeStatus.SUCCESS)
        self.assertIsNotNone(result.estimated_gas)
        self.assertGreater(result.actual_gas_used or 0, 0)
        self.assertTrue(result.transaction_hash)

    def test_invalid_arguments_and_revert_are_distinguishable(self):
        abi = [{"type": "function", "name": "fail", "inputs": [], "outputs": [], "stateMutability": "view"}]
        selector = keccak(text="fail()")[:4].hex()
        deployed, abi = self.deploy("fail", abi, dispatcher(selector, "60006000fd"))
        invalid = execute_abi_probes(deployed, abi, [ProbeSpec("bad", "fail", (1,))], web3=self.web3)[0]
        reverted = execute_abi_probes(deployed, abi, [ProbeSpec("revert", "fail")], web3=self.web3)[0]
        self.assertEqual(invalid.status, ProbeStatus.INVALID_ARGUMENTS)
        self.assertEqual(reverted.status, ProbeStatus.REVERTED)

    def test_unavailable_rpc_is_explicit(self):
        deployment = type("Deployment", (), {
            "status": DeploymentStatus.SUCCESS, "contract_id": "offline", "source_sha256": "f" * 64,
            "contract_name": "Offline", "contract_address": "0x0000000000000000000000000000000000000001",
        })()
        result = execute_abi_probes(deployment, [], [ProbeSpec("offline", "nothing")], web3=OfflineWeb3())[0]
        self.assertEqual(result.status, ProbeStatus.RPC_UNAVAILABLE)

    def test_timeout_exception_is_not_reported_as_a_vulnerability(self):
        self.assertEqual(_status_for_exception(TimeExhausted("synthetic timeout")), ProbeStatus.TIMEOUT)

    def test_default_protocol_is_no_argument_read_only_and_signature_ordered(self):
        abi = [
            {"type": "function", "name": "zeta", "inputs": [], "outputs": [], "stateMutability": "pure"},
            {"type": "function", "name": "alpha", "inputs": [], "outputs": [], "stateMutability": "view"},
            {"type": "function", "name": "change", "inputs": [], "outputs": [], "stateMutability": "nonpayable"},
            {"type": "function", "name": "needsArg", "inputs": [{"type": "uint256"}], "outputs": [], "stateMutability": "view"},
        ]
        self.assertEqual([spec.probe_id for spec in default_probe_specs(abi)], ["abi:alpha()", "abi:zeta()"])
