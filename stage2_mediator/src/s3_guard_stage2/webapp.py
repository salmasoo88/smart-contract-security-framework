"""Streamlit entry point for the local-only S3-Guard reconstruction dashboard."""
from __future__ import annotations

from pathlib import Path
import os
import tempfile
from typing import Any

from s3_guard_stage2.comparison import compare_runs
from s3_guard_stage2.compiler import CompilerEnvironment
from s3_guard_stage2.dashboard_service import DashboardRunConfig, export_dashboard_run, run_dashboard_contract, run_selected_state_changing_probe
from s3_guard_stage2.ganache_manager import GanacheConfig, GanacheProcess, inspect_ganache
from s3_guard_stage2.mitigation import propose_mitigation
from s3_guard_stage2.runtime import LocalEvmConfig, create_local_web3


def _project_solcx() -> str | None:
    value = os.getenv("S3_GUARD_SOLCX_PATH")
    if value:
        return value
    candidate = Path.cwd() / ".solcx"
    return str(candidate) if candidate.is_dir() else None


def _working_copy(source: str, filename: str) -> Path:
    directory = Path.cwd() / "dashboard_working_copies"
    directory.mkdir(exist_ok=True)
    target = directory / filename
    index = 1
    while target.exists():
        target = directory / f"{Path(filename).stem}_{index}{Path(filename).suffix or '.sol'}"; index += 1
    target.write_text(source, encoding="utf-8")
    return target


def main() -> None:
    try:
        import streamlit as st
    except ImportError as error:
        raise RuntimeError("Streamlit is required. Install the project dashboard extras first.") from error
    st.set_page_config(page_title="S3-Guard Stage-2 Mediator", layout="wide")
    st.title("S3-Guard Stage-2 Mediator")
    st.caption("Local reconstruction dashboard — decision support, not a proof of safety or historical replication.")
    st.warning("Only loopback Ganache/PyEVM is permitted. State-changing probes require an explicit checkbox.")

    with st.sidebar:
        st.header("Local blockchain")
        port = int(st.number_input("Ganache port", 1024, 65535, 8545))
        ganache_config = GanacheConfig(port=port)
        status = inspect_ganache(ganache_config)
        st.write({"executable": status.executable, "reachable": status.reachable, "chain_id": status.chain_id, "error": status.error})
        if st.button("Start project-managed Ganache"):
            manager = GanacheProcess(ganache_config); started = manager.start(); st.session_state["ganache_manager"] = manager; st.write(started)
        if st.button("Stop project-managed Ganache"):
            manager = st.session_state.get("ganache_manager")
            if manager: manager.stop(); st.success("Stopped dashboard-managed Ganache.")
        use_ganache = st.checkbox("Use reachable Ganache", value=status.reachable and False)
        st.caption("PyEVM fallback is explicit and creates a fresh in-memory local chain for this run.")

    st.header("Contract Workspace")
    uploaded = st.file_uploader("Upload a Solidity file", type=["sol"])
    default_source = uploaded.getvalue().decode("utf-8") if uploaded else "pragma solidity ^0.5.11; contract Sample { function value() external pure returns(uint) { return 42; } }"
    source = st.text_area("Solidity source", default_source, height=300)
    filename = st.text_input("Working-copy filename", uploaded.name if uploaded else "Contract.sol")
    contract_name = st.text_input("Contract name (required for multiple contracts)") or None
    compiler_version = st.text_input("Local compiler version", "0.5.11")
    contract_id = st.text_input("Stable contract ID", filename)
    if st.button("Save separate working copy"):
        st.success(f"Saved { _working_copy(source, filename) }")

    st.header("Optional Stage-1 evidence (never inferred)")
    ml_text = st.text_input("Aggregated ML vulnerability probability (optional)")
    complexity_text = st.text_input("Complexity (optional)")
    gas_text = st.text_input("Stage-1 estimated gas (optional)")
    static_text = st.text_area("Static findings JSON with explicit severity/count (optional)", "{}")
    def number_or_none(value: str) -> float | None:
        try: return float(value) if value.strip() else None
        except ValueError: return None
    import json
    try: static_findings: Any = json.loads(static_text)
    except json.JSONDecodeError: static_findings = {}
    evidence = {"ml_probability": number_or_none(ml_text), "complexity": number_or_none(complexity_text), "estimated_gas": number_or_none(gas_text), "static_findings": static_findings}

    if st.button("Compile, deploy and run bounded default probes"):
        if use_ganache:
            runtime_config = LocalEvmConfig(rpc_url=ganache_config.rpc_url); chain = create_local_web3(runtime_config); environment = "ganache"
        else:
            runtime_config = LocalEvmConfig(); chain = create_local_web3(runtime_config); environment = "py-evm-explicit-fallback"
        compiler_env = CompilerEnvironment(_project_solcx(), compiler_version)
        result = run_dashboard_contract(source, DashboardRunConfig(contract_id, filename, contract_name, compiler_env, evm=runtime_config, environment_name=environment), evidence=evidence, web3=chain)
        st.session_state["original_result"] = result
        st.session_state["active_chain"] = chain
        st.subheader("Compilation / deployment / decision")
        st.json({"compilation": result["compilation"], "deployment": result["deployment"], "decision": result["decision"], "probes": result["probes"]})
        paths = export_dashboard_run(result, Path.cwd() / "dashboard_runs")
        st.success(f"Exported new reconstruction evidence: {paths['json']}")

    st.header("Explicit state-changing probe")
    st.caption("This sends a local transaction only after explicit selection and cannot infer function arguments.")
    function_name = st.text_input("Function name")
    arguments_text = st.text_input("Arguments as JSON array", "[]")
    gas_limit = int(st.number_input("Transaction gas limit", 21000, 8_000_000, 200000))
    if st.checkbox("I approve one state-changing local transaction") and st.button("Run selected state-changing probe"):
        if not st.session_state.get("original_result") or not st.session_state.get("active_chain"):
            st.error("Compile and deploy first; the probe needs the active isolated local chain.")
        else:
            try:
                arguments = json.loads(arguments_text)
                if not isinstance(arguments, list): raise ValueError("Arguments must be a JSON array.")
                probes = run_selected_state_changing_probe(st.session_state["original_result"], web3=st.session_state["active_chain"], function_name=function_name, arguments=arguments, gas_limit=gas_limit)
                st.session_state["state_changing_probes"] = probes
                enriched = dict(st.session_state["original_result"])
                enriched["selected_state_changing_probes"] = probes
                receipts = dict(enriched.get("receipts", {}))
                for probe in probes:
                    if probe.get("transaction_hash"):
                        receipt = st.session_state["active_chain"].eth.get_transaction_receipt(probe["transaction_hash"])
                        # Receipt logs are retained as raw local-chain evidence;
                        # the dashboard does not invent event decoding without ABI support.
                        receipts["probe:" + probe["probe_id"]] = {str(k): str(v) for k, v in dict(receipt).items()}
                enriched["receipts"] = receipts
                st.session_state["original_result"] = enriched
                paths = export_dashboard_run(enriched, Path.cwd() / "dashboard_runs")
                st.json(probes)
                st.success(f"Exported probe receipts and gas evidence: {paths['json']}")
            except Exception as error:
                st.error(f"State-changing local probe was not executed: {type(error).__name__}: {error}")

    st.header("Mitigation Workspace")
    finding = st.selectbox("Supplied, evidence-supported finding", ["unchecked external call", "unsafe access control", "reentrancy", "integer arithmetic"])
    if st.button("Propose separate patch"):
        proposal = propose_mitigation(source, finding); st.session_state["proposal"] = proposal; st.json(proposal.to_dict())
    proposal = st.session_state.get("proposal")
    if proposal and proposal.patched_source and st.checkbox("I approve this separate patch for a controlled local comparison"):
        st.code(proposal.patched_source, language="solidity")
        if st.button("Compile/deploy approved patch on a fresh PyEVM chain"):
            compiler_env = CompilerEnvironment(_project_solcx(), compiler_version)
            patched = run_dashboard_contract(proposal.patched_source, DashboardRunConfig(contract_id + "-mitigated", filename, contract_name, compiler_env, environment_name="py-evm-fresh-mitigation"), evidence=evidence)
            st.session_state["mitigated_result"] = patched
            _working_copy(proposal.patched_source, f"{Path(filename).stem}_mitigated.sol")
            export_dashboard_run(patched, Path.cwd() / "dashboard_runs")
            st.json(patched["decision"])
    if st.session_state.get("original_result") and st.session_state.get("mitigated_result"):
        st.header("Original-versus-mitigated controlled comparison")
        original = dict(st.session_state["original_result"]["decision"]); mitigated = dict(st.session_state["mitigated_result"]["decision"])
        original["probe_results"] = st.session_state["original_result"].get("probes", []); mitigated["probe_results"] = st.session_state["mitigated_result"].get("probes", [])
        original["events"] = st.session_state["original_result"].get("receipts", {}); mitigated["events"] = st.session_state["mitigated_result"].get("receipts", {})
        st.table(compare_runs(original, mitigated))
        st.caption("A successful compile/deployment or lower gas is not proof of improved security.")


if __name__ == "__main__":
    main()
