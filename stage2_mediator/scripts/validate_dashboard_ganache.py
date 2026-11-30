"""One controlled local-Ganache validation for the reconstructed dashboard.

It uses synthetic contracts only and writes new reconstruction evidence to the
requested dashboard_ganache_validation directory.  It never reads or runs the
recovered SolidiFI benchmark.
"""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from s3_guard_stage2.comparison import compare_runs
from s3_guard_stage2.compiler import CompilerEnvironment
from s3_guard_stage2.dashboard_service import DashboardRunConfig, run_dashboard_contract, run_selected_state_changing_probe
from s3_guard_stage2.ganache_manager import GanacheConfig, GanacheProcess, inspect_ganache
from s3_guard_stage2.mitigation import propose_mitigation
from s3_guard_stage2.runtime import LocalEvmConfig, create_local_web3


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "dashboard_ganache_validation"
SOLCX = ROOT / ".solcx"

RUNTIME_SOURCE = """pragma solidity ^0.5.11;
contract RuntimeSample {
    uint private stored;
    event ValueChanged(uint value);
    function value() external view returns (uint) { return stored; }
    function setValue(uint next) external { stored = next; emit ValueChanged(next); }
}"""

WEAK_SOURCE = """pragma solidity ^0.5.11;
contract UncheckedExternalCall {
    event PaymentAttempted(bool reportedSuccess);
    function label() external pure returns (uint) { return 1; }
    function pay(address payable recipient) external payable {
        recipient.call.value(msg.value)("");
        emit PaymentAttempted(true);
    }
}"""

EVIDENCE = {
    "ml_probability": 0.0,
    "complexity": 1,
    "estimated_gas": 100,
    "static_findings": {"controlled-synthetic": {"severity": "low", "count": 1}},
}


def serialise(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): serialise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [serialise(item) for item in value]
    return str(value) if not isinstance(value, (str, int, float, bool, type(None))) else value


def write(name: str, value: Any) -> None:
    OUTPUT.mkdir(exist_ok=True)
    (OUTPUT / name).write_text(json.dumps(serialise(value), indent=2), encoding="utf-8")


def receipt(web3: Any, transaction_hash: str | None) -> dict[str, Any] | None:
    if not transaction_hash:
        return None
    return serialise(dict(web3.eth.get_transaction_receipt(transaction_hash)))


def run_on_fresh_ganache(source: str, contract_id: str, contract_name: str, port: int, chain_id: int) -> tuple[dict[str, Any], Any, GanacheProcess, dict[str, Any]]:
    manager = GanacheProcess(GanacheConfig(port=port, chain_id=chain_id))
    status = manager.start()
    if not status.reachable:
        raise RuntimeError(f"Ganache did not start at {status.rpc_url}: {status.error}")
    evm = LocalEvmConfig(rpc_url=status.rpc_url)
    chain = create_local_web3(evm)
    result = run_dashboard_contract(
        source,
        DashboardRunConfig(contract_id, contract_id + ".sol", contract_name, CompilerEnvironment(str(SOLCX), "0.5.11"), evm=evm, environment_name="ganache-local"),
        evidence=EVIDENCE,
        web3=chain,
    )
    return result, chain, manager, serialise(asdict(status))


def main() -> None:
    started: list[GanacheProcess] = []
    timestamp = datetime.now(timezone.utc).isoformat()
    try:
        runtime, runtime_chain, manager, status = run_on_fresh_ganache(RUNTIME_SOURCE, "ganache-runtime-synthetic", "RuntimeSample", 8545, 1337)
        started.append(manager)
        write("ganache_connection.json", {"timestamp": timestamp, "local_only": True, "runtime_chain": status, "inspection": serialise(asdict(inspect_ganache(GanacheConfig(port=8545))))})
        state_probe = run_selected_state_changing_probe(runtime, web3=runtime_chain, function_name="setValue", arguments=[7], gas_limit=200_000)
        state_receipts = [receipt(runtime_chain, item.get("transaction_hash")) for item in state_probe]
        write("deployment_test.json", {"source_sha256": hashlib.sha256(RUNTIME_SOURCE.encode()).hexdigest(), "compilation": runtime["compilation"], "deployment": runtime["deployment"], "deployment_receipt": runtime["receipts"].get("deployment")})
        write("runtime_probe_results.json", {"default_read_only_probes": runtime["probes"], "explicit_state_changing_probe": state_probe, "state_changing_receipts": state_receipts})
        write("mediator_integration.json", {"input_evidence": EVIDENCE, "input_warnings": runtime["input_warnings"], "decision_trace": runtime["decision"], "runtime_evidence_passed_to_mediator": True, "note": "This is a new reconstructed run, not historical Chapter 8 evidence."})

        original, original_chain, original_manager, original_status = run_on_fresh_ganache(WEAK_SOURCE, "ganache-weak-original", "UncheckedExternalCall", 8546, 1338)
        started.append(original_manager)
        recipient = original_chain.eth.accounts[1]
        original_tx = run_selected_state_changing_probe(original, web3=original_chain, function_name="pay", arguments=[recipient], gas_limit=200_000)
        proposal = propose_mitigation(WEAK_SOURCE, "unchecked external call")
        if not proposal.patched_source:
            raise RuntimeError("The controlled unchecked-call contract did not produce a patch.")
        patched, patched_chain, patched_manager, patched_status = run_on_fresh_ganache(proposal.patched_source, "ganache-weak-mitigated", "UncheckedExternalCall", 8547, 1339)
        started.append(patched_manager)
        patched_tx = run_selected_state_changing_probe(patched, web3=patched_chain, function_name="pay", arguments=[patched_chain.eth.accounts[1]], gas_limit=200_000)
        original_view = dict(original["decision"]); original_view.update({"probe_results": original["probes"] + original_tx, "events": [receipt(original_chain, item.get("transaction_hash")) for item in original_tx]})
        patched_view = dict(patched["decision"]); patched_view.update({"probe_results": patched["probes"] + patched_tx, "events": [receipt(patched_chain, item.get("transaction_hash")) for item in patched_tx]})
        write("mitigation_comparison.json", {
            "weakness": "Unchecked low-level external call: the original ignores the boolean success result.",
            "relevance": "A failed external interaction can be silently accepted by the original contract.",
            "proposal": proposal.to_dict(), "original_chain": original_status, "patched_chain": patched_status,
            "original": {"result": original, "transaction_probe": original_tx},
            "patched": {"result": patched, "transaction_probe": patched_tx},
            "comparison": compare_runs(original_view, patched_view),
            "limitation": "Comparable successful local transactions and compilation do not prove that the mitigation fixes every security property or preserves business semantics.",
        })
        (OUTPUT / "validation_report.md").write_text(
            "# Local Ganache dashboard validation\n\n"
            "This is a controlled reconstruction validation using synthetic Solidity contracts only. "
            "It did not run the recovered 350-record benchmark and is not historical Chapter 8 evidence.\n\n"
            "- Local Ganache chains: 1337, 1338, 1339 on loopback only.\n"
            "- Runtime test: compiled, deployed, read ABI state, and sent an explicit approved local transaction.\n"
            "- Mitigation test: compared a synthetic unchecked low-level call with a separately patched source on fresh chains.\n"
            "- A successful compile/deployment/transaction is not proof of security or semantic preservation.\n",
            encoding="utf-8",
        )
    finally:
        for manager in reversed(started):
            manager.stop()


if __name__ == "__main__":
    main()
