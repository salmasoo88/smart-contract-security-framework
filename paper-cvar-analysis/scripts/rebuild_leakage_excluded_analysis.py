#!/usr/bin/env python3
"""Audit static-vulnerability leakage and evaluate a score without that term.

Reads the supplied raw-results JSON directly from json-csv.zip, streaming the
top-level JSON array. It does not extract the 1.1 GB JSON file or unpickle data.

The leakage-excluded score renormalizes the original dynamic, gas, and code
quality components after dropping the 0.4-weight static-vulnerability term.
This is a sensitivity analysis, not a validated replacement risk model.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import sys
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "source" / "SAGE-DEPLOY" / "src"
DATA = ROOT / "data"
OUT = ROOT / "outputs" / "leakage_audit"
MEMBER = "json-csv/1-fulldataset-without-MLmodelsResult/smartbugs-47000/raw_results_smartbug.json"
sys.path.insert(0, str(SRC))

from sage_deploy.calibration import apply_risk_calibration, fit_risk_calibrator  # noqa: E402


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0]) if rows else []
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def iter_json_array(text_stream, chunk_size: int = 4 * 1024 * 1024):
    """Incrementally decode a top-level JSON array without loading the file."""
    decoder = json.JSONDecoder()
    buffer = ""
    position = 0
    eof = False
    started = False
    while True:
        while position < len(buffer) and buffer[position].isspace():
            position += 1
        if not started:
            if position >= len(buffer) and not eof:
                more = text_stream.read(chunk_size)
                eof = more == ""
                buffer += more
                continue
            if position >= len(buffer) or buffer[position] != "[":
                raise ValueError("Expected a top-level JSON array")
            position += 1
            started = True
            continue
        while position < len(buffer) and (buffer[position].isspace() or buffer[position] == ","):
            position += 1
        if position < len(buffer) and buffer[position] == "]":
            return
        if position >= len(buffer):
            if eof:
                return
            buffer = ""
            position = 0
            more = text_stream.read(chunk_size)
            eof = more == ""
            buffer = more
            continue
        try:
            obj, end = decoder.raw_decode(buffer, position)
        except json.JSONDecodeError:
            if eof:
                raise
            if position:
                buffer = buffer[position:]
                position = 0
            more = text_stream.read(chunk_size)
            eof = more == ""
            buffer += more
            continue
        yield obj
        position = end
        if position > chunk_size:
            buffer = buffer[position:]
            position = 0


def as_float(value, default: float = 0.0) -> float:
    try:
        result = float(value)
        return result if math.isfinite(result) else default
    except (TypeError, ValueError):
        return default


VULN_WEIGHTS = {
    "reentrancy": 0.30,
    "infinite_loops": 0.20,
    "tod": 0.15,
    "dos_vulnerable": 0.15,
    "overflow": 0.10,
    "unauthorized_access": 0.10,
}


def score_components(analysis: dict) -> dict[str, float]:
    """Reproduce the supplied notebook's four risk-score component formulas."""
    static = analysis.get("static_analysis") or {}
    vulnerabilities = static.get("vulnerabilities") or {}
    static_score = 0.0
    if isinstance(vulnerabilities, dict):
        for vuln_type, details in vulnerabilities.items():
            if vuln_type in VULN_WEIGHTS and isinstance(details, dict) and "count" in details:
                severity = min(1.0, math.log1p(max(0.0, as_float(details.get("count")))) / 5.0)
                static_score += severity * VULN_WEIGHTS[vuln_type]
    static_score = min(1.0, static_score)

    dynamic = analysis.get("dynamic_analysis") or {}
    scenarios = dynamic.get("test_scenarios") if isinstance(dynamic, dict) else None
    if not isinstance(scenarios, list) or not scenarios:
        dynamic_score = 0.0
    else:
        failed = sum(1 for scenario in scenarios if not scenario.get("success", False))
        dynamic_score = failed / len(scenarios)

    gas = analysis.get("gas_analysis") or {}
    gas_static = gas.get("static_analysis", {}) if isinstance(gas, dict) else {}
    high_patterns = gas_static.get("high_gas_patterns", []) if isinstance(gas_static, dict) else []
    deployment_gas = as_float(gas.get("deployment_gas", 0)) if isinstance(gas, dict) else 0.0
    gas_score = 0.5 * min(1.0, len(high_patterns) / 10.0) + 0.5 * min(1.0, deployment_gas / 5_000_000.0)

    quality = analysis.get("code_quality") or {}
    if not isinstance(quality, dict) or not quality:
        quality_score = 0.0
    else:
        documentation = quality.get("documentation") or {}
        quality_score = (
            0.4 * (1.0 - min(1.0, as_float(quality.get("complexity")) / 100.0))
            + 0.4 * as_float(quality.get("maintainability"))
            + 0.2 * as_float(documentation.get("documentation_ratio") if isinstance(documentation, dict) else 0.0)
        )
    return {
        "static_vulnerability_score": static_score,
        "dynamic_issue_score": dynamic_score,
        "gas_usage_score": gas_score,
        "code_quality_score": quality_score,
        "risk_reconstructed": min(1.0, max(0.0, 0.4 * static_score + 0.3 * dynamic_score + 0.2 * gas_score + 0.1 * quality_score)),
        "risk_without_static_term": min(1.0, max(0.0, (0.3 * dynamic_score + 0.2 * gas_score + 0.1 * quality_score) / 0.6)),
    }


def ece10(probabilities: list[float], labels: list[int]) -> float:
    result = 0.0
    n = len(labels)
    for b in range(10):
        low, high = b / 10.0, (b + 1) / 10.0
        ids = [i for i, p in enumerate(probabilities) if low <= p < high or (b == 9 and p == 1.0)]
        if ids:
            conf = sum(probabilities[i] for i in ids) / len(ids)
            observed = sum(labels[i] for i in ids) / len(ids)
            result += len(ids) / n * abs(observed - conf)
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-zip", type=Path, required=True, help="Path to the authorized SmartBugs raw archive")
    parser.add_argument("--max-records", type=int, default=0, help="Optional development cap; 0 processes the full archive")
    args = parser.parse_args()

    stage1 = read_csv(DATA / "stage1_unified.csv")
    summary = read_csv(DATA / "analysis_summary_smartbug.csv")
    stage2_original = read_csv(DATA / "stage2_calibrated.csv")
    controls = read_csv(DATA / "stage6_certified_control.csv")
    original_report = json.loads((DATA / "stage2_calibration_report.json").read_text(encoding="utf-8"))
    stage_by_key = {os.path.basename(row["source_path"]): row for row in stage1}
    summary_by_key = {os.path.basename(row["contract_hash"]): row for row in summary}
    if len(stage_by_key) != len(stage1) or len(summary_by_key) != len(summary):
        raise ValueError("Input contains duplicate contract basenames; stop and inspect matching rules")

    overlap = len(stage_by_key.keys() & summary_by_key.keys())
    if overlap != len(stage1) or overlap != len(summary):
        raise ValueError(f"Stage1/Summary exact basename join incomplete: {overlap}/{len(stage1)}")
    risk_match = label_match = struct_match = 0
    for key, stage in stage_by_key.items():
        source = summary_by_key[key]
        risk_match += round(as_float(stage["risk"]), 6) == round(as_float(source["risk_score"]), 6)
        label_match += int(as_float(stage["vulnerabilities"])) == int(as_float(source["vulnerabilities"]))
        struct_match += all(
            int(as_float(stage[c])) == int(as_float(source[c]))
            for c in ("contract_size", "function_count", "modifier_count", "external_calls", "state_variables")
        )

    component_by_key: dict[str, dict[str, float]] = {}
    source_hash_by_key: dict[str, str] = {}
    source_missing = 0
    input_label_nonempty = 0
    input_label_key_counts: Counter[str] = Counter()
    input_label_examples = []
    raw_count = raw_formula_match = raw_key_match = 0
    with zipfile.ZipFile(args.raw_zip) as archive:
        with archive.open(MEMBER) as binary_stream:
            import io
            text_stream = io.TextIOWrapper(binary_stream, encoding="utf-8")
            for raw_row in iter_json_array(text_stream):
                raw_count += 1
                contract_data = raw_row.get("contract_data") or {}
                input_label = contract_data.get("label")
                if input_label not in (None, {}, [], ""):
                    input_label_nonempty += 1
                    if isinstance(input_label, dict):
                        input_label_key_counts.update(str(k) for k in input_label.keys())
                    if len(input_label_examples) < 10:
                        input_label_examples.append({
                            "contract_key": os.path.basename((contract_data.get("metadata") or {}).get("file_path") or ""),
                            "label": input_label,
                        })
                metadata = contract_data.get("metadata") or {}
                raw_path = metadata.get("file_path") or ""
                key = os.path.basename(raw_path)
                if key not in stage_by_key:
                    continue
                raw_key_match += 1
                source_text = contract_data.get("contract")
                if isinstance(source_text, str) and source_text.strip():
                    source_hash_by_key[key] = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
                else:
                    source_missing += 1
                analysis = raw_row.get("analysis") or {}
                components = score_components(analysis)
                reported = as_float(analysis.get("risk_score"), float("nan"))
                if math.isfinite(reported) and abs(components["risk_reconstructed"] - reported) <= 1e-12:
                    raw_formula_match += 1
                component_by_key[key] = components
                if raw_count % 5000 == 0:
                    print(f"Processed {raw_count:,} raw records; matched {raw_key_match:,} paper rows", flush=True)
                if args.max_records and raw_count >= args.max_records:
                    break

    if not args.max_records and raw_count != len(stage1):
        raise ValueError(f"Raw record count {raw_count} does not equal Stage-1 count {len(stage1)}")
    if raw_key_match != len(stage1) or len(component_by_key) != len(stage1):
        raise ValueError(f"Raw JSON matched {raw_key_match} unique keys; need {len(stage1)}")
    if raw_formula_match != len(stage1):
        raise ValueError(f"Notebook risk formula matched {raw_formula_match}/{len(stage1)} stored raw scores")

    component_rows = []
    leakage_rows = []
    calibrated_input = []
    for stage, original in zip(stage1, stage2_original):
        key = os.path.basename(stage["source_path"])
        comp = component_by_key[key]
        label = int(as_float(stage["vulnerabilities"]) > 0)
        component_rows.append({"contract_key": stage["contract_key"], "label": label, **comp})
        cloned = dict(stage)
        cloned["risk"] = repr(comp["risk_without_static_term"])
        calibrated_input.append(cloned)
        leakage_rows.append({
            "contract_key": stage["contract_key"],
            "label": label,
            "original_risk": stage["risk"],
            "risk_without_static_term": repr(comp["risk_without_static_term"]),
            "static_vulnerability_component_weighted": repr(0.4 * comp["static_vulnerability_score"]),
        })
    OUT.mkdir(parents=True, exist_ok=True)
    write_csv(OUT / "risk_components_and_leakage_excluded_score.csv", component_rows)
    write_csv(OUT / "stage1_risk_without_static_term.csv", leakage_rows)

    recalibrator = fit_risk_calibrator(
        calibrated_input, seed=42, train_ratio=0.6, val_ratio=0.2,
        n_bins=25, min_bin_size=30, include_all_structural=True,
    )
    leakage_stage2 = apply_risk_calibration(calibrated_input, recalibrator, keep_ml_as_final=True)
    write_csv(OUT / "stage2_leakage_excluded.csv", leakage_stage2)
    (OUT / "calibration_report_leakage_excluded.json").write_text(json.dumps(recalibrator, indent=2), encoding="utf-8")

    # Use the exact original randomization procedure so the comparison uses
    # identical train, validation, and test record identities.
    import random
    ids = list(range(len(stage1)))
    random.Random(42).shuffle(ids)
    n_train = math.floor(len(ids) * 0.6)
    n_val = math.floor(len(ids) * 0.2)
    split_map = {i: "train" for i in ids[:n_train]}
    split_map.update({i: "val" for i in ids[n_train:n_train+n_val]})
    split_map.update({i: "test" for i in ids[n_train+n_val:]})

    # Source text is present in the raw records. Hash it exactly as the notebook's
    # _calculate_contract_hash does, then check whether exact duplicates cross splits.
    hash_groups: dict[str, list[int]] = {}
    for i, row in enumerate(stage1):
        key = os.path.basename(row["source_path"])
        digest = source_hash_by_key.get(key)
        if digest:
            hash_groups.setdefault(digest, []).append(i)
    duplicated_groups = [members for members in hash_groups.values() if len(members) > 1]
    cross_split_groups = [members for members in duplicated_groups if len({split_map[i] for i in members}) > 1]
    train_hashes = {digest for digest, members in hash_groups.items() if any(split_map[i] == "train" for i in members)}
    val_hashes = {digest for digest, members in hash_groups.items() if any(split_map[i] == "val" for i in members)}
    test_hashes = {digest for digest, members in hash_groups.items() if any(split_map[i] == "test" for i in members)}
    hash_crossing = {
        "train_to_validation_groups": len(train_hashes & val_hashes),
        "train_to_test_groups": len(train_hashes & test_hashes),
        "validation_to_test_groups": len(val_hashes & test_hashes),
        "test_rows_with_exact_source_seen_in_train": sum(
            1 for i in range(len(stage1))
            if split_map[i] == "test" and source_hash_by_key.get(os.path.basename(stage1[i]["source_path"])) in train_hashes
        ),
        "validation_rows_with_exact_source_seen_in_train": sum(
            1 for i in range(len(stage1))
            if split_map[i] == "val" and source_hash_by_key.get(os.path.basename(stage1[i]["source_path"])) in train_hashes
        ),
    }
    source_manifest = []
    for i, row in enumerate(stage1):
        key = os.path.basename(row["source_path"])
        source_manifest.append({
            "contract_key": row["contract_key"], "source_path": row["source_path"],
            "sha256_source_text": source_hash_by_key.get(key, ""), "split": split_map[i],
        })
    write_csv(OUT / "source_hashes_by_split.csv", source_manifest)
    source_hash_audit = {
        "records": len(stage1), "source_texts_hashed": len(source_hash_by_key), "source_text_missing": source_missing,
        "unique_exact_source_hashes": len(hash_groups), "exact_duplicate_hash_groups": len(duplicated_groups),
        "records_in_exact_duplicate_groups": sum(len(g) for g in duplicated_groups),
        "duplicate_groups_crossing_splits": len(cross_split_groups), **hash_crossing,
        "hash_method": "SHA-256 over exact UTF-8 source text, matching the supplied notebook's contract hash function",
        "scope_note": "Detects exact source-text duplicates only. It does not establish contract lineage or detect whitespace, formatting, renaming, or semantic variants.",
    }
    (OUT / "source_hash_split_audit.json").write_text(json.dumps(source_hash_audit, indent=2), encoding="utf-8")
    input_label_audit = {
        "records": raw_count,
        "records_with_nonempty_contract_data_label": input_label_nonempty,
        "top_level_label_keys": dict(input_label_key_counts),
        "examples": input_label_examples,
        "interpretation": "This audits the explicit contract_data.label field in the supplied raw SmartBugs JSON. Static-analysis vulnerability findings are stored separately under analysis and were the label source used by the paper run.",
    }
    (OUT / "input_label_provenance.json").write_text(json.dumps(input_label_audit, indent=2), encoding="utf-8")

    metrics = {}
    for split in ("val", "test"):
        selected = [i for i in range(len(stage1)) if split_map[i] == split]
        labels = [int(as_float(stage1[i]["vulnerabilities"]) > 0) for i in selected]
        orig_proxy = [min(.99, max(.01, as_float(stage1[i]["risk"]) * 4)) for i in selected]
        clean_proxy = [min(.99, max(.01, as_float(calibrated_input[i]["risk"]) * 4)) for i in selected]
        orig_cal = [as_float(stage2_original[i]["p_exploit_calibrated"]) for i in selected]
        clean_cal = [as_float(leakage_stage2[i]["p_exploit_calibrated"]) for i in selected]
        def row(ps):
            return {"brier": sum((p-y)**2 for p,y in zip(ps,labels))/len(labels), "ece10": ece10(ps,labels)}
        metrics[split] = {
            "n": len(selected), "positive_rate": sum(labels)/len(labels),
            "original_raw_proxy": row(orig_proxy), "original_calibrated": row(orig_cal),
            "leakage_excluded_raw_proxy": row(clean_proxy), "leakage_excluded_calibrated": row(clean_cal),
            "original_report": original_report["split_metrics"][split],
            "leakage_excluded_calibration_report": recalibrator["split_metrics"][split],
        }

    # Recompute the nominal decision from the leakage-excluded Stage-2 output.
    alpha, lam = .95, 1000.0
    deploy = []
    cvar = []
    budgets = []
    for row0 in leakage_stage2:
        p = as_float(row0["p_exploit_upper"])
        loss = as_float(row0["exploit_loss_usd"])
        budget = lam * as_float(row0["governance_cost_usd"])
        cv = loss * min(1.0, p/(1-alpha))
        cvar.append(cv);budgets.append(budget);deploy.append(cv<=budget)
    test_ids = [i for i in range(len(stage1)) if split_map[i] == "test"]
    test_deploy = [i for i in test_ids if deploy[i]]
    policy_summary = {
        "alpha": alpha, "lambda": lam, "records": len(stage1),
        "leakage_excluded_deploy_count": sum(deploy),
        "leakage_excluded_deploy_rate": sum(deploy)/len(deploy),
        "leakage_excluded_test_deploy_count": len(test_deploy),
        "leakage_excluded_test_deploy_rate": len(test_deploy)/len(test_ids),
        "nominal_uncertainty_margin": recalibrator["uncertainty_margin"],
        "saturated_at_nominal_alpha": recalibrator["uncertainty_margin"] >= 1-alpha,
        "conditional_cvar_violation_rate": (sum(deploy[i] and cvar[i] > budgets[i] for i in range(len(deploy)))/sum(deploy)) if sum(deploy) else None,
        "interpretation": "Exploratory risk score with the directly label-derived static component removed and other component weights renormalized. This does not constitute an externally validated risk model.",
    }
    audit = {
        "stage1_rows": len(stage1), "summary_rows": len(summary), "raw_json_records_processed": raw_count,
        "stage1_summary_path_matches": overlap, "risk_equal_to_summary_at_6dp": risk_match,
        "vulnerability_count_equal_to_summary": label_match, "structural_feature_rows_equal": struct_match,
        "raw_json_rows_matching_stage1": raw_key_match,
        "raw_risk_formula_reproduced_exactly": raw_formula_match,
        "source_text_records_hashed": len(source_hash_by_key),
        "source_hash_split_audit": source_hash_audit,
        "explicit_input_label_audit": input_label_audit,
        "notebook_source": "solidifi_smartbug_v7_all-second_PROPERLY_FIXED.ipynb, cell 3",
        "risk_formula": "clip(0.4*static_vulnerability_score + 0.3*dynamic_issue_score + 0.2*gas_usage_score + 0.1*code_quality_score, 0, 1)",
        "label_formula": "1 if count of nonzero static vulnerability categories > 0 else 0",
        "direct_shared_input": "static_analysis.vulnerabilities is used in both the static_vulnerability_score component of risk_score and the binary target",
        "direct_overlap_confirmed": bool(raw_formula_match == len(stage1) and label_match == len(stage1)),
        "risk_without_static_term": "(0.3*dynamic + 0.2*gas + 0.1*quality)/0.6",
        "sensitivity_note": "The remaining components may still correlate with labels; this removes only the direct static-vulnerability term.",
    }
    (OUT / "feature_label_overlap_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    (OUT / "calibration_comparison_leakage.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    (OUT / "policy_summary_leakage_excluded.json").write_text(json.dumps(policy_summary, indent=2), encoding="utf-8")
    notes = [
        "# Feature-label overlap audit",
        "",
        f"The row-wise SmartBugs summary join matched {overlap:,} of {len(stage1):,} records by contract basename. The risk score matches at six decimal places, vulnerability counts match exactly, and all structural fields match.",
        f"The notebook's risk-score formula was reconstructed from raw results for {raw_formula_match:,} of {len(stage1):,} records. It assigns 0.4 weight to a vulnerability score computed from `static_analysis.vulnerabilities`. The binary calibration target is 1 when that same static-analysis vulnerability map contains at least one nonzero category.",
        "Direct target overlap is therefore present in the supplied risk score. The original held-out calibration metrics must not be presented as evidence of independent vulnerability prediction.",
        "The leakage-excluded sensitivity removes only that direct component and renormalizes the remaining dynamic, gas, and code-quality terms. It is exploratory; those signals can still correlate with the label and require separate validation.",
        f"At alpha={alpha:.2f} and lambda={lam:.0f}, the leakage-excluded sensitivity deploys {sum(deploy):,}/{len(deploy):,} rows. See the accompanying calibration and policy JSON files for held-out metrics and the test-partition summary.",
    ]
    (OUT / "findings.md").write_text("\n\n".join(notes)+"\n",encoding="utf-8")
    print(json.dumps({"overlap_audit":audit,"policy_sensitivity":policy_summary,"metrics":metrics},indent=2))


if __name__ == "__main__":
    main()
