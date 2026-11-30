"""Traceable evaluation shell for the reconstructed Stage 2 mediator.

The module intentionally writes a manifest that separates recovered evidence from
newly generated outputs. Runtime execution is opt-in through a supplied adapter.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import statistics
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .compiler import CompilationResult, CompilationStatus, CompilerSettings, compile_sources
from .policy import BALANCED_POLICY, PolicyProfile, combine_security, ml_security, resource_security, rule_security
from .runtime import DeploymentResult, DeploymentStatus, ProbeResult, ProbeStatus


@dataclass
class EvidenceRecord:
    contract_id: str
    source: str
    vulnerability_probability: float
    severity_counts: dict[str, int]
    complexity: float
    ml_evidence_available: bool = True
    source_path: str | None = None
    estimated_gas: float | None = None
    compiled: bool = False
    compilation_status: str = CompilationStatus.NOT_ATTEMPTED.value
    compiler_version: str | None = None
    compiler_settings: dict[str, Any] | None = None
    compiler_errors: list[str] | None = None
    compiler_warnings: list[str] | None = None
    contract_name: str | None = None
    abi_available: bool = False
    bytecode_available: bool = False
    deployment_status: str = DeploymentStatus.NOT_ATTEMPTED.value
    deployment_transaction_hash: str | None = None
    deployment_contract_address: str | None = None
    deployment_gas_used: int | None = None
    deployment_elapsed_ms: float | None = None
    deployment_error: str | None = None
    abi_probe_interface: list[dict[str, Any]] | None = None
    probe_results: list[dict[str, Any]] | None = None
    rpc_connected: bool = False
    dynamic_ok: bool = False
    gt_any_vuln: bool | None = None
    processing_ms: float | None = None
    error: str | None = None
    stage1_risk_score: float | None = None
    input_warnings: list[str] | None = None


def source_digest(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _boolean(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def _number(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def extract_records(dataset: Any) -> list[EvidenceRecord]:
    """Adapt recovered SolidiFI-style JSON while preserving an explicit ID."""
    if isinstance(dataset, dict):
        for key in ("results", "contracts", "data", "items"):
            if isinstance(dataset.get(key), list):
                dataset = dataset[key]
                break
    if not isinstance(dataset, list):
        raise ValueError("Dataset must contain a list of contract records")

    records: list[EvidenceRecord] = []
    for index, item in enumerate(dataset):
        if not isinstance(item, Mapping):
            continue
        contract_data = item.get("contract_data", item)
        metadata = contract_data.get("metadata", {}) if isinstance(contract_data, Mapping) else {}
        source = str(contract_data.get("contract", item.get("source", "")))
        source_path = metadata.get("file_path") or item.get("source_path")
        analysis = item.get("analysis", {}) if isinstance(item.get("analysis"), Mapping) else {}
        static = analysis.get("static_analysis", {}) if isinstance(analysis.get("static_analysis"), Mapping) else {}
        structural = analysis.get("structural_analysis", {}) if isinstance(analysis.get("structural_analysis"), Mapping) else {}
        prediction = analysis.get("vulnerability_prediction", {}) if isinstance(analysis.get("vulnerability_prediction"), Mapping) else {}
        probability = prediction.get("probability", item.get("vulnerability_probability", 0.5))
        counts = {"high": 0, "medium": 0, "low": 0}
        for finding in static.values():
            if isinstance(finding, Mapping):
                severity = str(finding.get("severity", "low")).lower()
                count = _number(finding.get("count", 0))
                if severity in counts:
                    counts[severity] += int(count)
        contract_id = str(source_path or item.get("contract_hash") or source_digest(source) or index)
        records.append(
            EvidenceRecord(
                contract_id=contract_id,
                source=source,
                source_path=str(source_path) if source_path else None,
                vulnerability_probability=_number(probability, 0.5),
                severity_counts=counts,
                complexity=_number(structural.get("complexity", item.get("complexity", 0))),
                estimated_gas=None,
                gt_any_vuln=_boolean(contract_data.get("is_vulnerable", item.get("is_vulnerable", False))),
            )
        )
    return records


def apply_compilation(record: EvidenceRecord, result: CompilationResult) -> EvidenceRecord:
    """Return a record carrying compiler provenance without changing its source."""
    record.compilation_status = result.status.value
    record.compiler_version = result.compiler_version
    record.compiler_settings = result.compiler_settings
    record.compiler_errors = result.errors
    record.compiler_warnings = result.warnings
    record.contract_name = result.contract_name
    record.abi_available = result.abi_available
    record.bytecode_available = result.bytecode_available
    record.compiled = result.status is CompilationStatus.SUCCESS
    record.error = "\n".join(result.errors) or None
    return record


def compile_record(
    record: EvidenceRecord,
    *,
    sources: Mapping[str, str] | None = None,
    root_source: str | None = None,
    contract_name: str | None = None,
    settings: CompilerSettings = CompilerSettings(),
) -> EvidenceRecord:
    """Compile a record's source using the conservative compiler selection layer."""
    source_name = root_source or record.source_path or "Contract.sol"
    source_map = dict(sources or {source_name: record.source})
    return apply_compilation(
        record,
        compile_sources(source_map, source_name, contract_name=contract_name, settings=settings),
    )


def apply_deployment(record: EvidenceRecord, result: DeploymentResult) -> EvidenceRecord:
    """Attach local-EVM evidence without changing compiler provenance or source."""
    if result.contract_id != record.contract_id or result.source_sha256 != source_digest(record.source):
        raise ValueError("Deployment provenance does not match the evidence record.")
    record.deployment_status = result.status.value
    record.deployment_transaction_hash = result.transaction_hash
    record.deployment_contract_address = result.contract_address
    record.deployment_gas_used = result.gas_used
    record.deployment_elapsed_ms = result.elapsed_ms
    record.deployment_error = result.error
    record.abi_probe_interface = result.probe_interface
    record.rpc_connected = result.status is not DeploymentStatus.RPC_UNAVAILABLE
    if result.error:
        record.error = result.error
    return record


def apply_probe_results(record: EvidenceRecord, results: Iterable[ProbeResult]) -> EvidenceRecord:
    """Attach partial runtime evidence; it does not claim a complete probe suite."""
    serialised = []
    for result in results:
        if result.contract_id != record.contract_id or result.source_sha256 != source_digest(record.source):
            raise ValueError("Probe provenance does not match the evidence record.")
        serialised.append(asdict(result))
    record.probe_results = serialised
    if any(item["status"] == ProbeStatus.RPC_UNAVAILABLE for item in serialised):
        record.rpc_connected = False
    # Stage 2D records partial probe evidence only. It must not assert that the
    # historical fixed probe sequence has completed.
    return record


def decide(record: EvidenceRecord, policy: PolicyProfile = BALANCED_POLICY) -> dict[str, Any]:
    """Apply documented score equations and explicit reconstruction gates."""
    started = time.perf_counter()
    components = {
        "rule": rule_security(record.severity_counts, policy),
        "ml": ml_security(record.vulnerability_probability, policy),
        "gas": resource_security(record.estimated_gas, policy.gas_reference, policy.gas_slope)
        if record.estimated_gas is not None else 0.0,
        "complexity": resource_security(record.complexity, policy.complexity_reference, policy.complexity_slope),
    }
    security = combine_security(components, policy)
    reason = ""
    if record.compilation_status == CompilationStatus.COMPILER_UNAVAILABLE.value:
        decision, reason = "REVIEW", "compiler_unavailable"
    elif record.compilation_status == CompilationStatus.VERSION_INCOMPATIBLE.value:
        decision, reason = "REVIEW", "compiler_version_incompatible"
    elif record.compilation_status == CompilationStatus.NOT_ATTEMPTED.value:
        decision, reason = "REVIEW", "compilation_not_attempted"
    elif not record.ml_evidence_available:
        decision, reason = "REVIEW", "ml_prediction_missing"
    elif not record.compiled and policy.reject_compile_failure:
        decision, reason = "REJECT", "compile_fail"
    elif record.deployment_status == DeploymentStatus.RPC_UNAVAILABLE.value:
        decision, reason = "REVIEW", "evm_rpc_unavailable"
    elif record.deployment_status == DeploymentStatus.TIMEOUT.value:
        decision, reason = "REVIEW", "deployment_timeout"
    elif record.deployment_status in {
        DeploymentStatus.DEPLOYMENT_FAILED.value,
        DeploymentStatus.MISSING_ARTIFACT.value,
        DeploymentStatus.INVALID_ARTIFACT.value,
    }:
        decision, reason = "REVIEW", "deployment_failed"
    elif any(item.get("status") == ProbeStatus.RPC_UNAVAILABLE for item in (record.probe_results or [])):
        decision, reason = "REVIEW", "probe_rpc_unavailable"
    elif any(item.get("status") == ProbeStatus.TIMEOUT for item in (record.probe_results or [])):
        decision, reason = "REVIEW", "probe_timeout"
    elif policy.review_runtime_blockers and not record.dynamic_ok:
        decision, reason = "REVIEW", "runtime_incomplete"
    elif record.estimated_gas is None:
        decision, reason = "REVIEW", "gas_estimation_missing"
    elif record.estimated_gas > policy.max_estimated_gas:
        decision, reason = "REVIEW", "gas_limit_exceeded"
    elif security >= policy.deploy_min_security:
        decision, reason = "DEPLOY", "policy_threshold_met"
    elif security >= policy.review_min_security:
        decision, reason = "REVIEW", "security_score_review_band"
    else:
        decision, reason = "REJECT", "security_score_low"
    processing_ms = record.processing_ms if record.processing_ms is not None else (time.perf_counter() - started) * 1000
    return {
        "contract_id": record.contract_id,
        "source_path": record.source_path or "",
        "source_sha256": source_digest(record.source),
        "compiled": record.compiled,
        "compilation_status": record.compilation_status,
        "compiler_version": record.compiler_version or "",
        "compiler_settings": json.dumps(record.compiler_settings or {}, sort_keys=True),
        "compiler_errors": "\n".join(record.compiler_errors or []),
        "compiler_warnings": "\n".join(record.compiler_warnings or []),
        "contract_name": record.contract_name or "",
        "abi_available": record.abi_available,
        "bytecode_available": record.bytecode_available,
        "deployment_status": record.deployment_status,
        "deployment_transaction_hash": record.deployment_transaction_hash or "",
        "deployment_contract_address": record.deployment_contract_address or "",
        "deployment_gas_used": record.deployment_gas_used if record.deployment_gas_used is not None else "",
        "deployment_elapsed_ms": record.deployment_elapsed_ms if record.deployment_elapsed_ms is not None else "",
        "deployment_error": record.deployment_error or "",
        "abi_probe_interface": json.dumps(record.abi_probe_interface or [], sort_keys=True),
        "probe_results": json.dumps(record.probe_results or [], sort_keys=True),
        "rpc_connected": record.rpc_connected,
        "dynamic_ok": record.dynamic_ok,
        "estimated_gas": record.estimated_gas if record.estimated_gas is not None else "",
        "complexity": record.complexity,
        "vulnerability_probability": record.vulnerability_probability,
        "ml_evidence_available": record.ml_evidence_available,
        "stage1_risk_score": record.stage1_risk_score if record.stage1_risk_score is not None else "",
        "input_warnings": json.dumps(record.input_warnings or []),
        "rule_security": round(components["rule"], 6),
        "ml_security": round(components["ml"], 6),
        "gas_security": round(components["gas"], 6),
        "complexity_security": round(components["complexity"], 6),
        "full_security_score": round(security, 6),
        "stage2_deployment_score": round(100.0 - security, 6),
        "full_decision": decision,
        "full_primary_reason": reason,
        "gt_any_vuln": record.gt_any_vuln if record.gt_any_vuln is not None else "",
        "processing_ms": round(processing_ms, 6),
        "error": record.error or "",
    }


def summarise(rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    rows = list(rows)
    counts = {decision: sum(row["full_decision"] == decision for row in rows) for decision in ("DEPLOY", "REVIEW", "REJECT")}
    timings = [float(row["processing_ms"]) for row in rows]
    safe = [row for row in rows if row.get("gt_any_vuln") is False]
    false_block = sum(row["full_decision"] != "DEPLOY" for row in safe) / len(safe) if safe else None
    return {
        "n": len(rows),
        "counts": counts,
        "rates": {key.lower() + "_rate": value / len(rows) if rows else 0.0 for key, value in counts.items()},
        "policy_false_block_rate": false_block,
        "latency_ms": {
            "mean": statistics.fmean(timings) if timings else 0.0,
            "median": statistics.median(timings) if timings else 0.0,
            "p90": sorted(timings)[round((len(timings) - 1) * 0.9)] if timings else 0.0,
            "max": max(timings) if timings else 0.0,
        },
    }


def write_rows(
    rows: list[dict[str, Any]],
    output_dir: Path,
    *,
    manifest_context: Mapping[str, Any],
    policy: PolicyProfile = BALANCED_POLICY,
) -> None:
    """Write already-evaluated reconstruction rows with explicit provenance."""
    output_dir.mkdir(parents=True, exist_ok=True)
    if rows:
        with (output_dir / "stage2_detail_reconstruction.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    (output_dir / "stage2_runtime_detail_reconstruction.json").write_text(
        json.dumps(
            {
                "provenance": "reconstruction",
                "warning": "This output is not a recovered historical experiment.",
                "rows": rows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    summary = summarise(rows)
    manifest = {
        "provenance": "reconstruction",
        "warning": "This output is not a recovered historical experiment.",
        **manifest_context,
        "policy": asdict(policy),
        "summary": summary,
    }
    (output_dir / "stage2_summary_reconstruction.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def write_evaluation(
    dataset_path: Path,
    output_dir: Path,
    policy: PolicyProfile = BALANCED_POLICY,
    *,
    compile_source: bool = False,
) -> None:
    """Evaluate manifest records; runtime stages remain caller-controlled and opt-in."""
    records = extract_records(json.loads(dataset_path.read_text(encoding="utf-8")))
    if compile_source:
        for record in records:
            compile_record(record)
    write_rows(
        [decide(record, policy) for record in records],
        output_dir,
        policy=policy,
        manifest_context={
            "input": str(dataset_path),
            "input_sha256": hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Stage 2 reconstruction")
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--compile", action="store_true", help="Compile each record's standalone source before scoring")
    args = parser.parse_args()
    write_evaluation(args.dataset, args.output_dir, compile_source=args.compile)


if __name__ == "__main__":
    main()
