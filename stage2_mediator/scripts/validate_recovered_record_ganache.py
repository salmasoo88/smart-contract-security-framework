"""Controlled Ganache validation of one previously selected recovered record.

The script reads exactly one immutable record from the recovered archive and
does not run the 350-record benchmark. Output is new reconstruction evidence.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import zipfile

from s3_guard_stage2.compiler import CompilerEnvironment
from s3_guard_stage2.ganache_manager import GanacheConfig, inspect_ganache
from s3_guard_stage2.runtime import LocalEvmConfig, create_local_web3
from s3_guard_stage2.workflow import WorkflowConfig, process_stage1_record


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = Path("C:/Users/Shima/Downloads/json-csv.zip")
ENTRY = "json-csv/2-With-ML-Result/solidifi-350/raw_results.json"
EXPECTED_SOURCE_HASH = "63b1dc2a213b0b4d2d4489f320650533e05d890bafe0eea63f847386c8f6294d"
EXPECTED_CONTRACT_ID = "/content/smart_contract_analysis/datasets/SolidiFI/buggy_contracts/Unhandled-Exceptions/buggy_19.sol"
OUTPUT = ROOT / "controlled_validation_real_record_ganache"


def serialise(value):
    if isinstance(value, dict):
        return {str(key): serialise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [serialise(item) for item in value]
    return str(value) if not isinstance(value, (str, int, float, bool, type(None))) else value


def main() -> None:
    if not ARCHIVE.is_file():
        raise FileNotFoundError(f"Recovered archive is unavailable: {ARCHIVE}")
    with zipfile.ZipFile(ARCHIVE) as archive:
        raw = archive.read(ENTRY)
    if hashlib.sha256(raw).hexdigest() != "2f5074f5d85bb3aa36667e40f1c3835e39b3260bd48c95336c88c17b241db410":
        raise ValueError("Recovered archive entry hash does not match preserved provenance.")
    records = json.loads(raw)
    item = records[0]
    source = item["contract_data"]["contract"]
    source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if source_hash != EXPECTED_SOURCE_HASH:
        raise ValueError("Recovered source hash does not match the selected-record provenance.")
    if item["contract_data"]["metadata"]["file_path"] != EXPECTED_CONTRACT_ID:
        raise ValueError("Recovered contract path does not match the selected-record provenance.")
    status = inspect_ganache(GanacheConfig())
    if not status.reachable:
        raise RuntimeError(f"Required local Ganache is unavailable: {status.error}")
    evm = LocalEvmConfig(rpc_url=status.rpc_url)
    trace = process_stage1_record(
        item,
        config=WorkflowConfig(compiler_environment=CompilerEnvironment(str(ROOT / ".solcx"), "0.5.11"), evm=evm),
        web3=create_local_web3(evm), contract_name="owned",
    )
    receipts = {}
    if trace.deployment and trace.deployment.transaction_hash:
        chain = create_local_web3(evm)
        # The source is intentionally not re-run on a second chain.  The exact
        # receipt is obtained from the deployed transaction using the same RPC.
        from web3 import Web3, HTTPProvider
        live = Web3(HTTPProvider(status.rpc_url))
        receipts["deployment"] = serialise(dict(live.eth.get_transaction_receipt(trace.deployment.transaction_hash)))
    OUTPUT.mkdir(exist_ok=True)
    result = {
        "provenance": "new_reconstruction_ganache_validation_of_one_recovered_record",
        "historical_equivalence": "not established",
        "benchmark_scope": "one preserved record only; no 350-record run",
        "record_index": 0,
        "contract_id": EXPECTED_CONTRACT_ID,
        "source_sha256": source_hash,
        "selected_contract_name": "owned",
        "ganache": serialise(asdict(status)),
        "stage1_input_warnings": trace.record.input_warnings,
        "stage1_risk_score": trace.record.stage1_risk_score,
        "compilation": serialise(asdict(trace.compilation)),
        "deployment": serialise(asdict(trace.deployment)) if trace.deployment else None,
        "probes": serialise([asdict(probe) for probe in trace.probes]),
        "receipts": receipts,
        "mediator_decision": trace.decision,
    }
    (OUTPUT / "recovered_record_ganache_validation.json").write_text(json.dumps(serialise(result), indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
