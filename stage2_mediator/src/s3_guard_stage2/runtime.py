"""Isolated local-EVM deployment support for the Stage 2 reconstruction.

This module deliberately contains no vulnerability judgement and makes no ABI
calls.  It records whether a compiled artifact can be deployed into an
ephemeral local chain; Stage 2D can later use ``probe_interface`` to choose
explicit, auditable calls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from time import perf_counter
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from .compiler import CompilationResult, CompilationStatus


class DeploymentStatus(StrEnum):
    NOT_ATTEMPTED = "not_attempted"
    SUCCESS = "success"
    DEPLOYMENT_FAILED = "deployment_failed"
    RPC_UNAVAILABLE = "rpc_unavailable"
    TIMEOUT = "timeout"
    MISSING_ARTIFACT = "missing_artifact"
    INVALID_ARTIFACT = "invalid_artifact"


class ProbeStatus(StrEnum):
    SUCCESS = "success"
    SKIPPED = "skipped"
    INVALID_ARGUMENTS = "invalid_arguments"
    REVERTED = "reverted"
    TIMEOUT = "timeout"
    RPC_UNAVAILABLE = "rpc_unavailable"
    FAILED = "failed"


@dataclass(frozen=True)
class LocalEvmConfig:
    """Connection settings for an explicitly local development EVM only."""

    rpc_url: str | None = None
    receipt_timeout_seconds: float = 30.0
    gas_limit: int = 8_000_000

    def validate(self) -> None:
        if self.rpc_url is None:
            return
        parsed = urlparse(self.rpc_url)
        if parsed.scheme not in {"http", "https"} or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Only loopback local-EVM RPC URLs are permitted.")


@dataclass
class DeploymentResult:
    status: DeploymentStatus
    contract_id: str
    source_sha256: str
    compilation_status: str
    compiler_version: str | None = None
    contract_name: str | None = None
    transaction_hash: str | None = None
    contract_address: str | None = None
    gas_used: int | None = None
    elapsed_ms: float | None = None
    error: str | None = None
    abi_available: bool = False
    bytecode_available: bool = False
    probe_interface: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class ProbeSpec:
    """A caller-supplied probe; no ABI function or arguments are inferred."""

    probe_id: str
    function_name: str
    arguments: tuple[Any, ...] = ()
    execute_transaction: bool = False


@dataclass(frozen=True)
class ProbeConfig:
    """Explicit safety controls for local ABI probes."""

    timeout_seconds: float = 30.0
    transaction_gas_limit: int | None = None
    allow_state_changing: bool = False


@dataclass
class ProbeResult:
    status: ProbeStatus
    contract_id: str
    source_sha256: str
    contract_name: str | None
    contract_address: str
    probe_id: str
    function_name: str
    function_selector: str | None = None
    input_arguments: list[Any] = field(default_factory=list)
    state_mutability: str | None = None
    estimated_gas: int | None = None
    gas_estimation_error: str | None = None
    actual_gas_used: int | None = None
    transaction_hash: str | None = None
    return_value: str | None = None
    elapsed_ms: float | None = None
    error: str | None = None
    skip_reason: str | None = None


def create_local_web3(config: LocalEvmConfig = LocalEvmConfig()) -> Any:
    """Create an isolated PyEVM chain, or connect only to loopback RPC.

    The default creates a new in-memory chain for the caller, so no transaction
    can reach a public blockchain.
    """
    config.validate()
    try:
        from web3 import EthereumTesterProvider, HTTPProvider, Web3
    except ImportError as error:
        raise RuntimeError("web3.py is not installed in the active environment.") from error
    if config.rpc_url:
        return Web3(HTTPProvider(config.rpc_url))
    try:
        from eth_tester import EthereumTester, PyEVMBackend
    except ImportError as error:
        raise RuntimeError("eth-tester and py-evm are required for the isolated local EVM.") from error
    return Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend())))


def abi_probe_interface(abi: list[Any] | None) -> list[dict[str, Any]]:
    """Describe callable ABI functions without executing or inventing calls."""
    entries: list[dict[str, Any]] = []
    for item in abi or []:
        if not isinstance(item, Mapping) or item.get("type") != "function":
            continue
        inputs = list(item.get("inputs", []))
        outputs = list(item.get("outputs", []))
        signature = f"{item.get('name', '')}({','.join(str(arg.get('type', '')) for arg in inputs if isinstance(arg, Mapping))})"
        entries.append(
            {
                "name": str(item.get("name", "")),
                "signature": signature,
                "selector": "0x" + _selector(signature),
                "inputs": inputs,
                "outputs": outputs,
                "state_mutability": str(item.get("stateMutability", "")),
                "read_only": item.get("stateMutability") in {"view", "pure"},
                "callable_without_arguments": not inputs,
            }
        )
    return entries


def default_probe_specs(abi: list[Any] | None) -> list[ProbeSpec]:
    """Return deterministic reconstruction-default probes without inventing inputs.

    Only unique, no-argument ``view`` or ``pure`` ABI functions are eligible.
    Stateful functions and functions requiring values remain excluded unless an
    approved experiment supplies explicit ``ProbeSpec`` entries.
    """
    candidates = [
        item for item in abi_probe_interface(abi)
        if item["read_only"] and item["callable_without_arguments"]
    ]
    names = {item["name"] for item in candidates}
    return [
        ProbeSpec(probe_id=f"abi:{item['signature']}", function_name=item["name"])
        for item in sorted(candidates, key=lambda item: item["signature"])
        if sum(candidate["name"] == item["name"] for candidate in candidates) == 1 and item["name"] in names
    ]


def _selector(signature: str) -> str:
    try:
        from eth_utils import keccak
    except ImportError as error:
        raise RuntimeError("eth-utils is required to derive ABI function selectors.") from error
    return keccak(text=signature)[:4].hex()


def _probe_base(deployment: DeploymentResult, spec: ProbeSpec) -> dict[str, Any]:
    return {
        "contract_id": deployment.contract_id,
        "source_sha256": deployment.source_sha256,
        "contract_name": deployment.contract_name,
        "contract_address": deployment.contract_address or "",
        "probe_id": spec.probe_id,
        "function_name": spec.function_name,
        # Arguments are evidence, not a request to serialise arbitrary Python
        # objects into the evaluator output.  repr is deterministic enough for
        # a trace and prevents bytes/ABI helper objects breaking JSON output.
        "input_arguments": [repr(argument) for argument in spec.arguments],
    }


def _status_for_exception(error: Exception) -> ProbeStatus:
    name = type(error).__name__.lower()
    message = str(error).lower()
    if "timeexhaust" in name or "timeout" in name or "timeout" in message:
        return ProbeStatus.TIMEOUT
    if "transactionfailed" in name or "revert" in message or "execution reverted" in message:
        return ProbeStatus.REVERTED
    if "connection" in name or "provider" in name or "rpc" in message:
        return ProbeStatus.RPC_UNAVAILABLE
    return ProbeStatus.FAILED


def execute_abi_probes(
    deployment: DeploymentResult,
    abi: list[Any] | None,
    specs: Sequence[ProbeSpec],
    *,
    web3: Any,
    config: ProbeConfig = ProbeConfig(),
) -> list[ProbeResult]:
    """Run explicit ABI-backed probes against a successfully local-deployed contract.

    A read-only function is called only when its supplied argument count matches
    the ABI. State-changing functions require both a transaction probe spec and
    an explicit configuration opt-in.
    """
    results: list[ProbeResult] = []
    if deployment.status is not DeploymentStatus.SUCCESS or not deployment.contract_address:
        return [
            ProbeResult(ProbeStatus.SKIPPED, **_probe_base(deployment, spec), skip_reason="deployment_not_successful")
            for spec in specs
        ]
    try:
        connected = web3.is_connected()
    except Exception:
        connected = False
    if not connected:
        return [
            ProbeResult(ProbeStatus.RPC_UNAVAILABLE, **_probe_base(deployment, spec), error="Local EVM RPC is unavailable.")
            for spec in specs
        ]
    interface = abi_probe_interface(abi)
    by_name: dict[str, list[dict[str, Any]]] = {}
    for function in interface:
        by_name.setdefault(function["name"], []).append(function)
    for spec in specs:
        base = _probe_base(deployment, spec)
        matches = by_name.get(spec.function_name, [])
        if len(matches) != 1:
            reason = "function_not_in_abi" if not matches else "ambiguous_overloaded_function"
            results.append(ProbeResult(ProbeStatus.SKIPPED, **base, skip_reason=reason))
            continue
        function = matches[0]
        base.update(function_selector=function["selector"], state_mutability=function["state_mutability"])
        if len(spec.arguments) != len(function["inputs"]):
            results.append(ProbeResult(ProbeStatus.INVALID_ARGUMENTS, **base, error="Supplied argument count does not match ABI."))
            continue
        read_only = bool(function["read_only"])
        if not read_only and not spec.execute_transaction:
            results.append(ProbeResult(ProbeStatus.SKIPPED, **base, skip_reason="state_changing_requires_transaction_probe"))
            continue
        if not read_only and (not config.allow_state_changing or config.transaction_gas_limit is None):
            results.append(ProbeResult(ProbeStatus.SKIPPED, **base, skip_reason="state_changing_not_explicitly_enabled"))
            continue
        started = perf_counter()
        try:
            accounts = list(web3.eth.accounts)
            if not accounts:
                results.append(ProbeResult(ProbeStatus.RPC_UNAVAILABLE, **base, error="Local EVM has no unlocked account."))
                continue
            contract = web3.eth.contract(address=deployment.contract_address, abi=abi)
            call = contract.get_function_by_signature(function["signature"])(*spec.arguments)
            estimate: int | None = None
            estimation_error: str | None = None
            try:
                estimate = int(call.estimate_gas({"from": accounts[0]}))
            except Exception as error:
                estimation_error = f"{type(error).__name__}: {error}"
            if read_only:
                value = call.call({"from": accounts[0]})
                results.append(
                    ProbeResult(
                        ProbeStatus.SUCCESS, **base, estimated_gas=estimate, gas_estimation_error=estimation_error,
                        return_value=repr(value), elapsed_ms=(perf_counter() - started) * 1000,
                    )
                )
                continue
            transaction_hash = call.transact({"from": accounts[0], "gas": config.transaction_gas_limit})
            receipt = web3.eth.wait_for_transaction_receipt(transaction_hash, timeout=config.timeout_seconds)
            if int(receipt.get("status", 0)) != 1:
                results.append(
                    ProbeResult(
                        ProbeStatus.REVERTED, **base, estimated_gas=estimate, gas_estimation_error=estimation_error,
                        actual_gas_used=int(receipt.get("gasUsed", 0)), transaction_hash=transaction_hash.hex(),
                        elapsed_ms=(perf_counter() - started) * 1000, error="Local EVM receipt reported failure.",
                    )
                )
                continue
            results.append(
                ProbeResult(
                    ProbeStatus.SUCCESS, **base, estimated_gas=estimate, gas_estimation_error=estimation_error,
                    actual_gas_used=int(receipt.get("gasUsed", 0)), transaction_hash=transaction_hash.hex(),
                    elapsed_ms=(perf_counter() - started) * 1000,
                )
            )
        except Exception as error:
            results.append(
                ProbeResult(
                    _status_for_exception(error), **base, elapsed_ms=(perf_counter() - started) * 1000,
                    error=f"{type(error).__name__}: {error}",
                )
            )
    return results


def deploy_compilation(
    compilation: CompilationResult,
    *,
    contract_id: str,
    source_sha256: str,
    web3: Any,
    config: LocalEvmConfig = LocalEvmConfig(),
) -> DeploymentResult:
    """Deploy one successful compilation artifact and retain its provenance."""
    base = dict(
        contract_id=contract_id,
        source_sha256=source_sha256,
        compilation_status=compilation.status.value,
        compiler_version=compilation.compiler_version,
        contract_name=compilation.contract_name,
        abi_available=compilation.abi_available,
        bytecode_available=compilation.bytecode_available,
        probe_interface=abi_probe_interface(compilation.abi),
    )
    if compilation.status is not CompilationStatus.SUCCESS:
        return DeploymentResult(DeploymentStatus.NOT_ATTEMPTED, **base, error="Compilation was not successful.")
    if not compilation.abi_available or not compilation.bytecode_available:
        return DeploymentResult(DeploymentStatus.MISSING_ARTIFACT, **base, error="Compiled ABI or bytecode is unavailable.")
    if not isinstance(compilation.bytecode, str) or not compilation.bytecode.strip("0x"):
        return DeploymentResult(DeploymentStatus.INVALID_ARTIFACT, **base, error="Compiled bytecode is empty or invalid.")
    config.validate()
    started = perf_counter()
    try:
        if not web3.is_connected():
            return DeploymentResult(DeploymentStatus.RPC_UNAVAILABLE, **base, error="Local EVM RPC is unavailable.")
        accounts = list(web3.eth.accounts)
        if not accounts:
            return DeploymentResult(DeploymentStatus.RPC_UNAVAILABLE, **base, error="Local EVM has no unlocked account.")
        contract = web3.eth.contract(abi=compilation.abi, bytecode=compilation.bytecode)
        transaction_hash = contract.constructor().transact({"from": accounts[0], "gas": config.gas_limit})
        receipt = web3.eth.wait_for_transaction_receipt(transaction_hash, timeout=config.receipt_timeout_seconds)
        elapsed_ms = (perf_counter() - started) * 1000
        transaction_hash_text = transaction_hash.hex()
        gas_used = int(receipt.get("gasUsed", 0))
        if int(receipt.get("status", 0)) != 1:
            return DeploymentResult(
                DeploymentStatus.DEPLOYMENT_FAILED,
                **base,
                transaction_hash=transaction_hash_text,
                gas_used=gas_used,
                elapsed_ms=elapsed_ms,
                error="Local EVM transaction receipt reported failure.",
            )
        return DeploymentResult(
            DeploymentStatus.SUCCESS,
            **base,
            transaction_hash=transaction_hash_text,
            contract_address=receipt.get("contractAddress"),
            gas_used=gas_used,
            elapsed_ms=elapsed_ms,
        )
    except Exception as error:  # Provider exceptions vary between Web3 backends.
        elapsed_ms = (perf_counter() - started) * 1000
        name = type(error).__name__.lower()
        status = DeploymentStatus.TIMEOUT if "time" in name and "exhaust" in name else DeploymentStatus.DEPLOYMENT_FAILED
        return DeploymentResult(status, **base, elapsed_ms=elapsed_ms, error=f"{type(error).__name__}: {error}")
