"""Testable application service behind the local Streamlit dashboard."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import csv
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from .compiler import CompilationResult, CompilationStatus, CompilerEnvironment, CompilerSettings, compile_sources
from .evaluator import apply_compilation, apply_deployment, apply_probe_results, decide
from .mediator import adapt_stage1_record, to_evidence_record
from .policy import BALANCED_POLICY, PolicyProfile
from .runtime import DeploymentResult, DeploymentStatus, LocalEvmConfig, ProbeConfig, ProbeSpec, create_local_web3, default_probe_specs, deploy_compilation, execute_abi_probes


@dataclass(frozen=True)
class DashboardRunConfig:
    contract_id: str
    source_name: str
    contract_name: str | None = None
    compiler_environment: CompilerEnvironment = CompilerEnvironment()
    compiler_settings: CompilerSettings = CompilerSettings()
    evm: LocalEvmConfig = LocalEvmConfig()
    environment_name: str = "py-evm-explicit-fallback"
    policy: PolicyProfile = BALANCED_POLICY


def _stage1_item(source: str, config: DashboardRunConfig, evidence: Mapping[str, Any] | None) -> dict[str, Any]:
    evidence = evidence or {}
    prediction: dict[str, Any] = {}
    if evidence.get("ml_probability") is not None:
        prediction["aggregated_probability"] = evidence["ml_probability"]
    findings = evidence.get("static_findings", {})
    analysis: dict[str, Any] = {"vulnerability_prediction": prediction, "static_analysis": {"vulnerabilities": findings}}
    if evidence.get("complexity") is not None:
        analysis["structural_analysis"] = {"complexity": evidence["complexity"]}
    if evidence.get("estimated_gas") is not None:
        analysis["gas_analysis"] = {"estimated_gas": evidence["estimated_gas"]}
    return {"contract_data": {"contract": source, "metadata": {"file_path": config.source_name}}, "analysis": analysis}


def run_dashboard_contract(
    source: str,
    config: DashboardRunConfig,
    *,
    evidence: Mapping[str, Any] | None = None,
    web3: Any | None = None,
    probe_specs: Sequence[ProbeSpec] | None = None,
    probe_config: ProbeConfig = ProbeConfig(),
) -> dict[str, Any]:
    """Compile, deploy and bounded-probe one dashboard working copy.

    No classifier probability, static severity or complexity is derived here.  A
    missing input stays missing and is routed by the existing Mediator policy.
    """
    adapted = adapt_stage1_record(_stage1_item(source, config, evidence))
    record = to_evidence_record(adapted)
    record.contract_id = config.contract_id
    compilation = compile_sources(
        {config.source_name: source}, config.source_name, contract_name=config.contract_name,
        settings=config.compiler_settings, environment=config.compiler_environment,
    )
    apply_compilation(record, compilation)
    deployment = None
    probes: list[Any] = []
    receipts: dict[str, Any] = {}
    if record.compiled:
        chain = web3 or create_local_web3(config.evm)
        deployment = deploy_compilation(compilation, contract_id=record.contract_id, source_sha256=adapted.source_sha256, web3=chain, config=config.evm)
        apply_deployment(record, deployment)
        if deployment.transaction_hash:
            try:
                receipt = chain.eth.get_transaction_receipt(deployment.transaction_hash)
                receipts["deployment"] = {str(k): str(v) for k, v in dict(receipt).items()}
            except Exception as error:
                receipts["deployment_error"] = f"{type(error).__name__}: {error}"
        if deployment.contract_address:
            selected = list(probe_specs) if probe_specs is not None else default_probe_specs(compilation.abi)
            probes = execute_abi_probes(deployment, compilation.abi, selected, web3=chain, config=probe_config)
            apply_probe_results(record, probes)
            record.dynamic_ok = all(item.status.value in {"success", "reverted", "skipped", "invalid_arguments"} for item in probes)
    decision = decide(record, config.policy)
    return {
        "provenance": "reconstruction_dashboard_new_execution",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": config.environment_name,
        "evm": asdict(config.evm),
        "source": source,
        "source_sha256": adapted.source_sha256,
        "compilation": asdict(compilation),
        "deployment": asdict(deployment) if deployment else None,
        "probes": [asdict(item) for item in probes],
        "receipts": receipts,
        "decision": decision,
        "input_warnings": list(adapted.warnings),
    }


def export_dashboard_run(result: Mapping[str, Any], output_dir: Path) -> dict[str, Path]:
    """Export a new dashboard run only; it never touches recovered artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = str(result.get("timestamp", "run")).replace(":", "-").replace("+", "_")
    json_path = output_dir / f"dashboard_run_{stamp}.json"
    csv_path = output_dir / f"dashboard_run_{stamp}.csv"
    report_path = output_dir / f"dashboard_run_{stamp}.md"
    json_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    row = dict(result.get("decision", {}))
    row.update({"environment": result.get("environment", ""), "timestamp": result.get("timestamp", "")})
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(row))
        writer.writeheader(); writer.writerow(row)
    report_path.write_text(
        "# S3-Guard reconstructed dashboard execution\n\n"
        "This is new reconstruction evidence, not a historical Chapter 8 result.\n\n"
        f"- Contract ID: `{row.get('contract_id', '')}`\n"
        f"- Source SHA-256: `{row.get('source_sha256', '')}`\n"
        f"- Environment: `{result.get('environment', '')}`\n"
        f"- Decision: `{row.get('full_decision', '')}` ({row.get('full_primary_reason', '')})\n",
        encoding="utf-8",
    )
    return {"json": json_path, "csv": csv_path, "markdown": report_path}


def run_selected_state_changing_probe(
    result: Mapping[str, Any], *, web3: Any, function_name: str, arguments: Sequence[Any], gas_limit: int,
) -> list[dict[str, Any]]:
    """Execute exactly one user-selected state-changing local transaction.

    The caller must preserve the same local-chain object created for the original
    dashboard deployment.  This function refuses to construct a function name
    or arguments itself.
    """
    compilation_data = dict(result.get("compilation") or {})
    deployment_data = dict(result.get("deployment") or {})
    if not compilation_data or not deployment_data:
        raise ValueError("Compile and deploy a contract before requesting a state-changing probe.")
    compilation_data["status"] = CompilationStatus(compilation_data["status"])
    deployment_data["status"] = DeploymentStatus(deployment_data["status"])
    compilation = CompilationResult(**compilation_data)
    deployment = DeploymentResult(**deployment_data)
    probes = execute_abi_probes(
        deployment, compilation.abi, [ProbeSpec("user-selected:" + function_name, function_name, tuple(arguments), True)],
        web3=web3, config=ProbeConfig(allow_state_changing=True, transaction_gas_limit=gas_limit),
    )
    return [asdict(probe) for probe in probes]
