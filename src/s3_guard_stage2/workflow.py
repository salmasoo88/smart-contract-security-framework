"""End-to-end, reconstruction-only Stage 2 Mediator workflow."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .compiler import CompilerEnvironment, CompilerSettings, compile_sources
from .evaluator import EvidenceRecord, apply_compilation, apply_deployment, apply_probe_results, decide
from .mediator import adapt_stage1_record, to_evidence_record
from .policy import BALANCED_POLICY, PolicyProfile
from .runtime import (
    DeploymentStatus,
    LocalEvmConfig,
    ProbeConfig,
    ProbeResult,
    ProbeSpec,
    create_local_web3,
    default_probe_specs,
    deploy_compilation,
    execute_abi_probes,
)


@dataclass(frozen=True)
class WorkflowConfig:
    """Configuration for a new reconstruction run, never a historical replay."""

    compiler_environment: CompilerEnvironment = CompilerEnvironment()
    compiler_settings: CompilerSettings = CompilerSettings()
    evm: LocalEvmConfig = LocalEvmConfig()
    probes: ProbeConfig = ProbeConfig()
    policy: PolicyProfile = BALANCED_POLICY


@dataclass
class MediatorTrace:
    record: EvidenceRecord
    compilation: Any
    deployment: Any | None
    probes: list[ProbeResult] = field(default_factory=list)
    decision: dict[str, Any] = field(default_factory=dict)


def process_stage1_record(
    item: Mapping[str, Any],
    *,
    config: WorkflowConfig = WorkflowConfig(),
    web3: Any | None = None,
    probe_specs: Sequence[ProbeSpec] | None = None,
    contract_name: str | None = None,
) -> MediatorTrace:
    """Run one supplied record through the reconstructed Mediator.

    The default provider is a fresh isolated PyEVM chain.  This function does
    not read benchmark files, mutate input records, or make public-network calls.
    """
    adapted = adapt_stage1_record(item)
    record = to_evidence_record(adapted)
    root = adapted.source_path or "Contract.sol"
    compilation = compile_sources(
        {root: adapted.source}, root, settings=config.compiler_settings,
        environment=config.compiler_environment, contract_name=contract_name,
    )
    apply_compilation(record, compilation)
    trace = MediatorTrace(record=record, compilation=compilation, deployment=None)
    if not record.compiled:
        trace.decision = decide(record, config.policy)
        return trace
    chain = web3 or create_local_web3(config.evm)
    deployment = deploy_compilation(
        compilation, contract_id=record.contract_id, source_sha256=adapted.source_sha256,
        web3=chain, config=config.evm,
    )
    apply_deployment(record, deployment)
    trace.deployment = deployment
    if deployment.status is DeploymentStatus.SUCCESS:
        selected = list(probe_specs) if probe_specs is not None else default_probe_specs(compilation.abi)
        results = execute_abi_probes(deployment, compilation.abi, selected, web3=chain, config=config.probes)
        apply_probe_results(record, results)
        trace.probes = results
        # In this reconstruction protocol, the default fixed set is the complete
        # deterministic set of ABI-derived no-argument read-only probes.  It is
        # not represented as the unrecovered historical v4 sequence.
        record.dynamic_ok = all(result.status.value in {"success", "reverted", "skipped", "invalid_arguments"} for result in results)
    trace.decision = decide(record, config.policy)
    return trace
