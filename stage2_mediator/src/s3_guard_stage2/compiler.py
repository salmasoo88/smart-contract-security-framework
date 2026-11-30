"""Solidity compilation for the Stage 2 reconstruction.

The compiler is intentionally conservative. It only selects an installed solc
version that satisfies every recognised pragma constraint in the supplied source
set. It never rewrites Solidity source or substitutes an incompatible compiler.
"""

from __future__ import annotations

import re
import sys
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Mapping, Protocol


class CompilationStatus(StrEnum):
    NOT_ATTEMPTED = "not_attempted"
    SUCCESS = "success"
    FAILED = "failed"
    COMPILER_UNAVAILABLE = "compiler_unavailable"
    VERSION_INCOMPATIBLE = "version_incompatible"


@dataclass(frozen=True, order=True)
class SolidityVersion:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, value: str) -> "SolidityVersion":
        match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", value.strip())
        if not match:
            raise ValueError(f"Unsupported Solidity version: {value}")
        return cls(*(int(part) for part in match.groups()))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


class SolcxProtocol(Protocol):
    def get_installed_solc_versions(self) -> list[Any]: ...

    def compile_standard(self, input_data: dict[str, Any], *, solc_version: str) -> dict[str, Any]: ...


@dataclass(frozen=True)
class CompilerSettings:
    optimizer_enabled: bool = False
    optimizer_runs: int = 200
    evm_version: str | None = None

    def as_standard_json(self) -> dict[str, Any]:
        settings: dict[str, Any] = {
            "optimizer": {"enabled": self.optimizer_enabled, "runs": self.optimizer_runs},
            "outputSelection": {
                "*": {"*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"]}
            },
        }
        if self.evm_version:
            settings["evmVersion"] = self.evm_version
        return settings


@dataclass(frozen=True)
class CompilerEnvironment:
    """Optional project-local solc inventory; never falls back to a global path."""

    install_path: str | None = None
    preferred_version: str | None = None

    def executable_for(self, version: str) -> Path | None:
        if self.install_path is None:
            return None
        suffix = "solc.exe" if sys.platform.startswith("win") else "solc"
        return Path(self.install_path) / f"solc-v{version}" / suffix


@dataclass
class CompilationResult:
    status: CompilationStatus
    source_name: str
    source_sha256: str
    contract_name: str | None = None
    compiler_version: str | None = None
    compiler_binary_sha256: str | None = None
    compiler_settings: dict[str, Any] = field(default_factory=dict)
    abi: list[Any] | None = None
    bytecode: str | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    raw_output: dict[str, Any] | None = None

    @property
    def abi_available(self) -> bool:
        return self.abi is not None

    @property
    def bytecode_available(self) -> bool:
        return bool(self.bytecode)


PRAGMA = re.compile(r"\bpragma\s+solidity\s+([^;]+);", re.IGNORECASE)
VERSION_TERM = re.compile(r"(\^|~|>=|<=|>|<|=)?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def pragma_constraints(sources: Mapping[str, str]) -> list[str]:
    """Return every Solidity pragma expression without modifying source text."""
    return [match.group(1).strip() for source in sources.values() for match in PRAGMA.finditer(source)]


def _partial_version(match: re.Match[str]) -> SolidityVersion:
    return SolidityVersion(int(match.group(2)), int(match.group(3) or 0), int(match.group(4) or 0))


def _matches_term(version: SolidityVersion, operator: str, target: SolidityVersion, parts: int) -> bool:
    if operator == "^":
        if target.major > 0:
            return version >= target and version.major == target.major
        if target.minor > 0:
            return version >= target and version.major == 0 and version.minor == target.minor
        return version >= target and version.major == 0 and version.minor == 0 and version.patch == target.patch
    if operator == "~":
        return version >= target and version.major == target.major and version.minor == target.minor
    if operator == ">=":
        return version >= target
    if operator == "<=":
        return version <= target
    if operator == ">":
        return version > target
    if operator == "<":
        return version < target
    if parts == 1:
        return version.major == target.major
    if parts == 2:
        return version.major == target.major and version.minor == target.minor
    return version == target


def satisfies_pragma(version: SolidityVersion, expression: str) -> bool:
    """Evaluate common Solidity pragma forms against one installed version.

    Unsupported expressions deliberately return False so compilation cannot silently
    proceed under a potentially incompatible compiler.
    """
    expression = expression.strip()
    if expression in {"", "*"}:
        return True
    alternatives = [alternative.strip() for alternative in expression.split("||")]
    for alternative in alternatives:
        terms = list(VERSION_TERM.finditer(alternative))
        consumed = VERSION_TERM.sub("", alternative).strip().replace(" ", "")
        if not terms or consumed:
            continue
        if all(
            _matches_term(
                version,
                term.group(1) or "=",
                _partial_version(term),
                1 + bool(term.group(3)) + bool(term.group(4)),
            )
            for term in terms
        ):
            return True
    return False


def _normalise_installed(value: Any) -> SolidityVersion:
    return SolidityVersion.parse(str(value))


def select_compiler_version(installed: list[Any], constraints: list[str]) -> tuple[CompilationStatus, str | None, list[str]]:
    """Choose the newest installed version satisfying every source pragma."""
    try:
        versions = sorted((_normalise_installed(value) for value in installed), reverse=True)
    except ValueError as error:
        return CompilationStatus.COMPILER_UNAVAILABLE, None, [str(error)]
    if not versions:
        return CompilationStatus.COMPILER_UNAVAILABLE, None, ["No installed solc versions are available."]
    compatible = [version for version in versions if all(satisfies_pragma(version, item) for item in constraints)]
    if compatible:
        return CompilationStatus.SUCCESS, str(compatible[0]), []
    if constraints:
        return CompilationStatus.VERSION_INCOMPATIBLE, None, [
            "No installed solc version satisfies all source pragma constraints: " + "; ".join(constraints)
        ]
    return CompilationStatus.SUCCESS, str(versions[0]), []


def _diagnostics(output: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    for item in output.get("errors", []):
        message = str(item.get("formattedMessage") or item.get("message") or item)
        if str(item.get("severity", "error")).lower() == "warning":
            warnings.append(message)
        else:
            errors.append(message)
    return errors, warnings


def compile_sources(
    sources: Mapping[str, str],
    root_source: str,
    *,
    contract_name: str | None = None,
    settings: CompilerSettings = CompilerSettings(),
    environment: CompilerEnvironment = CompilerEnvironment(),
    solcx_module: SolcxProtocol | None = None,
) -> CompilationResult:
    """Compile an in-memory Solidity source map using an installed compatible solc."""
    if root_source not in sources:
        raise ValueError(f"Root source {root_source!r} is absent from the source map")
    import hashlib

    source_hash = hashlib.sha256(sources[root_source].encode("utf-8")).hexdigest()
    if solcx_module is None:
        try:
            import solcx as solcx_module  # type: ignore[no-redef]
        except ImportError:
            return CompilationResult(
                status=CompilationStatus.COMPILER_UNAVAILABLE,
                source_name=root_source,
                source_sha256=source_hash,
                compiler_settings=asdict(settings),
                errors=["py-solc-x is not installed."],
            )
    constraints = pragma_constraints(sources)
    try:
        if environment.install_path is None:
            installed_versions = list(solcx_module.get_installed_solc_versions())
        else:
            installed_versions = list(solcx_module.get_installed_solc_versions(solcx_binary_path=environment.install_path))
    except Exception as error:
        return CompilationResult(
            status=CompilationStatus.COMPILER_UNAVAILABLE,
            source_name=root_source,
            source_sha256=source_hash,
            compiler_settings=asdict(settings),
            errors=[f"Unable to inspect installed solc versions: {type(error).__name__}: {error}"],
        )
    status, version, selection_errors = select_compiler_version(installed_versions, constraints)
    if status is not CompilationStatus.SUCCESS:
        return CompilationResult(
            status=status,
            source_name=root_source,
            source_sha256=source_hash,
            compiler_settings=asdict(settings),
            errors=selection_errors,
        )
    if environment.preferred_version and version != environment.preferred_version:
        return CompilationResult(
            status=CompilationStatus.VERSION_INCOMPATIBLE,
            source_name=root_source,
            source_sha256=source_hash,
            compiler_settings=asdict(settings),
            errors=[f"Configured compiler {environment.preferred_version} is not compatible with all source pragmas."],
        )
    binary_path = environment.executable_for(version)
    if binary_path is not None and not binary_path.is_file():
        return CompilationResult(
            status=CompilationStatus.COMPILER_UNAVAILABLE,
            source_name=root_source,
            source_sha256=source_hash,
            compiler_version=version,
            compiler_settings=asdict(settings),
            errors=[f"Configured project-local solc executable is unavailable: {binary_path}"],
        )
    standard_input = {
        "language": "Solidity",
        "sources": {name: {"content": source} for name, source in sources.items()},
        "settings": settings.as_standard_json(),
    }
    try:
        kwargs: dict[str, Any] = {"solc_version": version}
        if binary_path is not None:
            kwargs["solc_binary"] = str(binary_path)
        output = solcx_module.compile_standard(standard_input, **kwargs)
    except Exception as error:
        return CompilationResult(
            status=CompilationStatus.FAILED,
            source_name=root_source,
            source_sha256=source_hash,
            compiler_version=version,
            compiler_settings=asdict(settings),
            errors=[str(error)],
        )
    errors, warnings = _diagnostics(output)
    if errors:
        return CompilationResult(
            status=CompilationStatus.FAILED,
            source_name=root_source,
            source_sha256=source_hash,
            compiler_version=version,
            compiler_settings=asdict(settings),
            errors=errors,
            warnings=warnings,
            raw_output=output,
        )
    candidates = output.get("contracts", {}).get(root_source, {})
    if contract_name is None:
        if len(candidates) != 1:
            return CompilationResult(
                status=CompilationStatus.FAILED,
                source_name=root_source,
                source_sha256=source_hash,
                compiler_version=version,
                compiler_settings=asdict(settings),
                errors=["Root source has zero or multiple contracts. Provide contract_name explicitly."],
                warnings=warnings,
                raw_output=output,
            )
        contract_name = next(iter(candidates))
    artifact = candidates.get(contract_name)
    if artifact is None:
        return CompilationResult(
            status=CompilationStatus.FAILED,
            source_name=root_source,
            source_sha256=source_hash,
            compiler_version=version,
            compiler_settings=asdict(settings),
            errors=[f"Contract {contract_name!r} was not emitted for {root_source!r}."],
            warnings=warnings,
            raw_output=output,
        )
    import hashlib

    return CompilationResult(
        status=CompilationStatus.SUCCESS,
        source_name=root_source,
        source_sha256=source_hash,
        contract_name=contract_name,
        compiler_version=version,
        compiler_binary_sha256=hashlib.sha256(binary_path.read_bytes()).hexdigest() if binary_path is not None else None,
        compiler_settings=asdict(settings),
        abi=artifact.get("abi"),
        bytecode=artifact.get("evm", {}).get("bytecode", {}).get("object"),
        warnings=warnings,
        raw_output=output,
    )
