"""Conservative, user-approved mitigation suggestions for dashboard experiments.

Suggestions are not vulnerability findings and a patched source is never written
over the original source.  Only narrow, syntactically identifiable patterns are
patched automatically; all other findings remain explanation-only.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import re
from typing import Any


@dataclass(frozen=True)
class MitigationProposal:
    finding: str
    supported: bool
    explanation: str
    proposed_change: str
    original_sha256: str
    patched_source: str | None = None
    limitation: str | None = None

    @property
    def patched_sha256(self) -> str | None:
        return hashlib.sha256(self.patched_source.encode("utf-8")).hexdigest() if self.patched_source else None

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["patched_sha256"] = self.patched_sha256
        return value


def propose_mitigation(source: str, finding: str) -> MitigationProposal:
    """Make a limited proposal only for a supplied, evidence-supported finding."""
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    kind = finding.strip().lower().replace("_", " ").replace("-", " ")
    if kind in {"unchecked external call", "unchecked send", "unsafe external interaction"}:
        # Narrow old-Solidity idiom.  The capture prevents a broad source rewrite.
        pattern = re.compile(r'(?P<target>[A-Za-z_][A-Za-z0-9_\.\[\]]*)\.call\.value\((?P<amount>[^()]+)\)\(\s*""\s*\)\s*;')
        match = pattern.search(source)
        if match:
            replacement = (
                f"(bool sent, ) = {match.group('target')}.call.value({match.group('amount')})(\"\"); "
                'require(sent, "external call failed");'
            )
            return MitigationProposal(
                finding, True, "The supplied finding identifies an unchecked low-level value call.",
                "Capture the call result and require success.", digest,
                source[:match.start()] + replacement + source[match.end():],
                "Compilation and a successful local call do not prove this change is secure or behaviour-preserving.",
            )
    if kind in {"unsafe access control", "tx origin"} and "tx.origin" in source:
        return MitigationProposal(
            finding, True, "The supplied finding identifies tx.origin-based authorization.",
            "Use msg.sender for direct-caller authorization and review the authorization design.", digest,
            source.replace("tx.origin", "msg.sender"),
            "This mechanical replacement may change intended authorization semantics and requires human review.",
        )
    explanations = {
        "reentrancy": "Reentrancy mitigation requires function-specific state and interaction analysis.",
        "integer arithmetic": "Older Solidity arithmetic requires a contract-specific SafeMath or upgrade decision.",
        "overflow": "Older Solidity arithmetic requires a contract-specific SafeMath or upgrade decision.",
    }
    return MitigationProposal(
        finding, False, explanations.get(kind, "No reliable automatic mitigation template is available for this supplied finding."),
        "No patch generated.", digest, limitation="Insufficient source and evidence context for a reliable automatic patch.",
    )
