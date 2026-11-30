"""Traceable original-versus-mitigated dashboard result comparison."""
from __future__ import annotations

from typing import Any, Mapping


def compare_runs(original: Mapping[str, Any], mitigated: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return a display/export table without interpreting a difference as security proof."""
    fields = [
        ("Compilation", "compilation_status"), ("Deployment", "deployment_status"),
        ("Runtime probes", "probe_results"), ("Gas consumption", "deployment_gas_used"),
        ("Reverts/errors", "error"), ("Events", "events"),
        ("Stage-2 score", "stage2_deployment_score"), ("Mediator decision", "full_decision"),
    ]
    return [{"measurement": label, "original": original.get(key, ""), "mitigated": mitigated.get(key, "")} for label, key in fields]
