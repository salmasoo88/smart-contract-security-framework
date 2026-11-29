import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from eth_utils import keccak

from s3_guard_stage2.compiler import CompilationResult, CompilationStatus
from s3_guard_stage2.evaluator import (
    EvidenceRecord,
    apply_compilation,
    apply_deployment,
    apply_probe_results,
    decide,
    write_rows,
)
from s3_guard_stage2.runtime import ProbeSpec, create_local_web3, deploy_compilation, execute_abi_probes


def creation_code(runtime: str) -> str:
    size = len(bytes.fromhex(runtime))
    return f"60{size:02x}600c60003960{size:02x}6000f3" + runtime


class IntegrationTests(unittest.TestCase):
    def test_synthetic_pipeline_preserves_traceability_and_writes_consistent_outputs(self):
        source = "contract Synthetic { function value() external pure returns (uint) { return 42; } }"
        source_hash = hashlib.sha256(source.encode()).hexdigest()
        selector = keccak(text="value()")[:4].hex()
        runtime = "60003560e01c63" + selector + "1460145760006000fd5b602a60005260206000f3"
        abi = [{"type": "function", "name": "value", "inputs": [], "outputs": [{"type": "uint256"}], "stateMutability": "pure"}]
        compiled = CompilationResult(
            CompilationStatus.SUCCESS, "Synthetic.sol", source_hash, contract_name="Synthetic",
            compiler_version="synthetic-fixture", compiler_settings={}, abi=abi, bytecode=creation_code(runtime),
        )
        record = EvidenceRecord("synthetic-e2e", source, 0.0, {}, 1.0, estimated_gas=1.0)
        apply_compilation(record, compiled)
        chain = create_local_web3()
        deployment = deploy_compilation(compiled, contract_id=record.contract_id, source_sha256=source_hash, web3=chain)
        apply_deployment(record, deployment)
        probes = execute_abi_probes(deployment, abi, [ProbeSpec("value", "value")], web3=chain)
        apply_probe_results(record, probes)
        row = decide(record)
        self.assertEqual(row["contract_id"], "synthetic-e2e")
        self.assertEqual(row["source_sha256"], source_hash)
        self.assertEqual(row["probe_results"].count("success"), 1)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            write_rows([row], output, manifest_context={"input": "synthetic-fixture", "input_sha256": source_hash})
            with (output / "stage2_detail_reconstruction.csv").open(encoding="utf-8", newline="") as handle:
                csv_row = next(csv.DictReader(handle))
            runtime_json = json.loads((output / "stage2_runtime_detail_reconstruction.json").read_text(encoding="utf-8"))
            summary = json.loads((output / "stage2_summary_reconstruction.json").read_text(encoding="utf-8"))
            self.assertEqual(csv_row["contract_id"], runtime_json["rows"][0]["contract_id"])
            self.assertEqual(csv_row["source_sha256"], runtime_json["rows"][0]["source_sha256"])
            self.assertEqual(summary["provenance"], "reconstruction")
