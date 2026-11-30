import unittest
from pathlib import Path

from s3_guard_stage2.compiler import CompilerEnvironment, CompilationStatus, compile_sources
from s3_guard_stage2.evaluator import EvidenceRecord, apply_compilation, decide


class FakeSolcx:
    def __init__(self, versions, output=None, error=None):
        self.versions = versions
        self.output = output or {}
        self.error = error
        self.calls = []

    def get_installed_solc_versions(self):
        return self.versions

    def compile_standard(self, input_data, *, solc_version, **kwargs):
        self.calls.append((input_data, solc_version, kwargs))
        if self.error:
            raise self.error
        return self.output


def compilation_output(source_name="Simple.sol", contract_name="Simple"):
    return {
        "contracts": {
            source_name: {
                contract_name: {
                    "abi": [{"type": "constructor", "inputs": []}],
                    "evm": {"bytecode": {"object": "6000"}},
                }
            }
        }
    }


class CompilerTests(unittest.TestCase):
    def test_compiles_a_valid_contract_with_a_compatible_installed_compiler(self):
        fake = FakeSolcx(["0.8.20"], compilation_output())
        result = compile_sources(
            {"Simple.sol": "pragma solidity ^0.8.0; contract Simple {}"},
            "Simple.sol",
            solcx_module=fake,
        )
        self.assertEqual(result.status, CompilationStatus.SUCCESS)
        self.assertEqual(result.compiler_version, "0.8.20")
        self.assertTrue(result.abi_available)
        self.assertTrue(result.bytecode_available)
        self.assertEqual(fake.calls[0][1], "0.8.20")

    def test_preserves_compiler_diagnostics_for_a_compilation_error(self):
        output = {"errors": [{"severity": "error", "formattedMessage": "ParserError: expected ';'"}]}
        result = compile_sources(
            {"Broken.sol": "pragma solidity ^0.8.0; contract Broken {"},
            "Broken.sol",
            solcx_module=FakeSolcx(["0.8.20"], output),
        )
        self.assertEqual(result.status, CompilationStatus.FAILED)
        self.assertIn("ParserError", result.errors[0])

    def test_reports_conflicting_pragmas_as_version_incompatible(self):
        result = compile_sources(
            {
                "Root.sol": "pragma solidity ^0.8.0; import './Legacy.sol'; contract Root {}",
                "Legacy.sol": "pragma solidity ^0.7.0; contract Legacy {}",
            },
            "Root.sol",
            solcx_module=FakeSolcx(["0.7.6", "0.8.20"]),
        )
        self.assertEqual(result.status, CompilationStatus.VERSION_INCOMPATIBLE)

    def test_compiles_a_multiple_source_contract_when_imports_are_supplied(self):
        fake = FakeSolcx(["0.8.20"], compilation_output("Root.sol", "Root"))
        result = compile_sources(
            {
                "Root.sol": "pragma solidity ^0.8.0; import './Library.sol'; contract Root {}",
                "Library.sol": "pragma solidity ^0.8.0; library Library {}",
            },
            "Root.sol",
            solcx_module=fake,
        )
        self.assertEqual(result.status, CompilationStatus.SUCCESS)
        self.assertEqual(set(fake.calls[0][0]["sources"]), {"Root.sol", "Library.sol"})

    def test_reports_unavailable_compiler_without_treating_it_as_compile_failure(self):
        result = compile_sources(
            {"Simple.sol": "pragma solidity ^0.8.0; contract Simple {}"},
            "Simple.sol",
            solcx_module=FakeSolcx([]),
        )
        self.assertEqual(result.status, CompilationStatus.COMPILER_UNAVAILABLE)
        record = EvidenceRecord(
            contract_id="simple",
            source="contract Simple {}",
            vulnerability_probability=0.0,
            severity_counts={},
            complexity=1.0,
        )
        decision = decide(apply_compilation(record, result))
        self.assertEqual(decision["full_decision"], "REVIEW")
        self.assertEqual(decision["full_primary_reason"], "compiler_unavailable")

    def test_reports_unreadable_compiler_inventory_as_infrastructure_unavailable(self):
        class UnreadableSolcx:
            def get_installed_solc_versions(self):
                raise PermissionError("synthetic protected compiler directory")

        result = compile_sources(
            {"Simple.sol": "pragma solidity ^0.8.0; contract Simple {}"},
            "Simple.sol",
            solcx_module=UnreadableSolcx(),
        )
        self.assertEqual(result.status, CompilationStatus.COMPILER_UNAVAILABLE)
        self.assertIn("PermissionError", result.errors[0])

    def test_requires_the_configured_project_local_compiler_version(self):
        result = compile_sources(
            {"Simple.sol": "pragma solidity ^0.8.0; contract Simple {}"},
            "Simple.sol",
            environment=CompilerEnvironment(preferred_version="0.5.11"),
            solcx_module=FakeSolcx(["0.8.20"]),
        )
        self.assertEqual(result.status, CompilationStatus.VERSION_INCOMPATIBLE)

    def test_compiles_synthetic_contract_with_project_local_solc_when_present(self):
        install_path = Path("C:/Users/Shima/Desktop/dissertation/s3_guard_stage2_reconstruction/.solcx")
        if not (install_path / "solc-v0.5.11" / "solc.exe").is_file():
            self.skipTest("Project-local solc 0.5.11 is not installed")
        result = compile_sources(
            {"Synthetic.sol": "pragma solidity ^0.5.11; contract Synthetic { function value() external pure returns (uint) { return 42; } }"},
            "Synthetic.sol",
            environment=CompilerEnvironment(install_path=str(install_path), preferred_version="0.5.11"),
        )
        self.assertEqual(result.status, CompilationStatus.SUCCESS)
        self.assertEqual(result.compiler_version, "0.5.11")
        self.assertTrue(result.compiler_binary_sha256)
