"""Stage-1 record adapter for the evidence-based Mediator reconstruction.

This module does not load pickles, infer missing predictions, or treat embedded
labels as ground truth.  It adapts only fields explicitly present in a preserved
record and carries uncertainty forward as a REVIEW-eligible condition.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from .evaluator import EvidenceRecord, source_digest


@dataclass(frozen=True)
class MediatorInput:
    contract_id: str
    source: str
    source_sha256: str
    source_path: str | None
    ml_probability: float | None
    severity_counts: dict[str, int]
    complexity: float | None
    estimated_gas: float | None
    stage1_risk_score: float | None
    warnings: tuple[str, ...] = ()
    raw_prediction: Mapping[str, Any] | None = None
    raw_static_findings: Mapping[str, Any] | None = None


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def adapt_stage1_record(item: Mapping[str, Any]) -> MediatorInput:
    """Adapt one recovered record without inventing aggregate ML or severity data."""
    contract_data = item.get("contract_data", item)
    if not isinstance(contract_data, Mapping):
        raise ValueError("contract_data must be an object")
    source = contract_data.get("contract", item.get("source"))
    if not isinstance(source, str) or not source:
        raise ValueError("A non-empty Solidity source string is required")
    metadata = contract_data.get("metadata", {})
    metadata = metadata if isinstance(metadata, Mapping) else {}
    path = metadata.get("file_path") or item.get("source_path")
    analysis = item.get("analysis", {})
    analysis = analysis if isinstance(analysis, Mapping) else {}
    prediction = analysis.get("vulnerability_prediction", {})
    prediction = prediction if isinstance(prediction, Mapping) else {}
    static = analysis.get("static_analysis", {})
    static = static if isinstance(static, Mapping) else {}
    findings = static.get("vulnerabilities", static)
    findings = findings if isinstance(findings, Mapping) else {}
    warnings: list[str] = []
    probability = _number(prediction.get("aggregated_probability", prediction.get("probability")))
    if probability is None:
        warnings.append("ml_aggregate_probability_missing")
    severity_counts = {"high": 0, "medium": 0, "low": 0}
    severity_present = False
    for finding in findings.values():
        if isinstance(finding, Mapping):
            severity = str(finding.get("severity", "")).lower()
            count = _number(finding.get("count"))
            if severity in severity_counts and count is not None:
                severity_counts[severity] += max(0, int(count))
                severity_present = True
    if findings and not severity_present:
        warnings.append("static_severity_missing")
    structural = analysis.get("structural_analysis", {})
    structural = structural if isinstance(structural, Mapping) else {}
    complexity = _number(structural.get("complexity", item.get("complexity")))
    if complexity is None:
        warnings.append("complexity_missing")
    gas = analysis.get("gas_analysis", {})
    gas = gas if isinstance(gas, Mapping) else {}
    estimated_gas = _number(gas.get("estimated_gas", item.get("estimated_gas")))
    return MediatorInput(
        contract_id=str(path or source_digest(source)), source=source, source_sha256=source_digest(source),
        source_path=str(path) if path else None, ml_probability=probability,
        severity_counts=severity_counts, complexity=complexity, estimated_gas=estimated_gas,
        stage1_risk_score=_number(analysis.get("risk_score")), warnings=tuple(warnings),
        raw_prediction=prediction, raw_static_findings=findings,
    )


def to_evidence_record(value: MediatorInput) -> EvidenceRecord:
    """Bridge adapted Stage-1 evidence into the existing evaluator."""
    return EvidenceRecord(
        contract_id=value.contract_id, source=value.source,
        source_path=value.source_path, vulnerability_probability=value.ml_probability or 0.5,
        ml_evidence_available=value.ml_probability is not None,
        severity_counts=value.severity_counts, complexity=value.complexity or 0.0,
        estimated_gas=value.estimated_gas, stage1_risk_score=value.stage1_risk_score,
        input_warnings=list(value.warnings),
    )
