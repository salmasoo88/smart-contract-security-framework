import csv
import json
import pickle
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

MODEL_PRIORITY = [
    "EnsembleModel",
    "MultiOutputClassifier",
    "LogXGBModel",
    "RFCNN",
    "RNNFC",
]

_PROB_PATTERN = re.compile(r"[-+]?(?:\d*\.\d+|\d+)(?:[eE][-+]?\d+)?")


def _safe_float(value: Any, default: Optional[float] = 0.0) -> Optional[float]:
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _normalize_contract_key(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    return Path(text).name.lower()


def _extract_source_path(contract_data: Dict[str, Any]) -> str:
    metadata = contract_data.get("metadata") if isinstance(contract_data.get("metadata"), dict) else {}
    label_data = contract_data.get("label") if isinstance(contract_data.get("label"), dict) else {}
    return str(metadata.get("file_path") or label_data.get("file_path") or "")


def _parse_probability_vector(raw_vector: Any) -> List[float]:
    if isinstance(raw_vector, list):
        raw_items: Iterable[Any] = raw_vector
    elif isinstance(raw_vector, str):
        raw_items = _PROB_PATTERN.findall(raw_vector)
    else:
        return []

    parsed: List[float] = []
    for item in raw_items:
        value = _safe_float(item, default=None)
        if value is None:
            continue
        if value < 0:
            continue
        if value > 1:
            if value <= 100:
                value = value / 100.0
            else:
                continue
        parsed.append(round(value, 6))
    return parsed


def _extract_ml_probability(prediction_data: Any) -> Tuple[Optional[float], Optional[str]]:
    if not isinstance(prediction_data, dict):
        return None, None

    seen_models = set()
    ordered_models = MODEL_PRIORITY + [str(name) for name in prediction_data.keys()]

    for model_name in ordered_models:
        if model_name in seen_models:
            continue
        seen_models.add(model_name)
        model_data = prediction_data.get(model_name)
        if not isinstance(model_data, dict):
            continue

        vector = _parse_probability_vector(model_data.get("probability"))
        if not vector:
            continue

        # Conservative "any-vulnerability" proxy.
        return float(max(vector)), str(model_name)

    return None, None


def _estimate_gas_proxy(
    contract_size: int,
    function_count: int,
    external_calls: int,
    state_variables: int,
) -> float:
    estimate = (
        30_000
        + (contract_size * 25)
        + (function_count * 12_000)
        + (external_calls * 25_000)
        + (state_variables * 8_000)
    )
    return float(max(estimate, 50_000))


def _estimate_delay_proxy(function_count: int, external_calls: int) -> float:
    return float(round(0.25 + (function_count * 0.06) + (external_calls * 0.12), 4))


def _estimate_governance_cost(delay_proxy: float, hourly_rate: float, base_hours: float) -> float:
    review_hours = max(base_hours + delay_proxy, 0.25)
    return float(round(review_hours * hourly_rate, 2))


def _extract_items(raw_data: Any) -> List[Dict[str, Any]]:
    if isinstance(raw_data, list):
        return [item for item in raw_data if isinstance(item, dict)]
    if isinstance(raw_data, dict):
        for key in ("results", "data", "items", "contracts"):
            value = raw_data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        if "contract_data" in raw_data and "analysis" in raw_data:
            return [raw_data]
    return []


def _extract_vulnerability_bucket_count(analysis: Dict[str, Any]) -> int:
    static_analysis = analysis.get("static_analysis") if isinstance(analysis.get("static_analysis"), dict) else {}
    vulnerabilities = (
        static_analysis.get("vulnerabilities")
        if isinstance(static_analysis.get("vulnerabilities"), dict)
        else {}
    )
    count = 0
    for value in vulnerabilities.values():
        if isinstance(value, dict):
            if _safe_int(value.get("count"), 0) > 0:
                count += 1
        elif value:
            count += 1
    return count


def _record_from_contract_item(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    contract_data = item.get("contract_data") if isinstance(item.get("contract_data"), dict) else {}
    analysis = item.get("analysis") if isinstance(item.get("analysis"), dict) else {}
    features = contract_data.get("features") if isinstance(contract_data.get("features"), dict) else {}

    source_path = _extract_source_path(contract_data)
    contract_key = _normalize_contract_key(source_path)
    if not contract_key:
        return None

    return {
        "contract_key": contract_key,
        "source_path": source_path,
        "vulnerabilities": _extract_vulnerability_bucket_count(analysis),
        "risk_score": float(_safe_float(analysis.get("risk_score"), 0.0) or 0.0),
        "contract_size": _safe_int(features.get("length"), 0),
        "function_count": _safe_int(features.get("num_functions"), 0),
        "modifier_count": _safe_int(features.get("num_modifiers"), 0),
        "external_calls": _safe_int(features.get("num_external_calls"), 0),
        "state_variables": _safe_int(features.get("num_state_vars"), 0),
    }


def load_smartbugs_summary_csv(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            contract_path = row.get("contract_hash", "")
            record = {
                "contract_key": _normalize_contract_key(contract_path),
                "source_path": contract_path,
                "vulnerabilities": _safe_int(row.get("vulnerabilities"), 0),
                "risk_score": _safe_float(row.get("risk_score"), 0.0) or 0.0,
                "contract_size": _safe_int(row.get("contract_size"), 0),
                "function_count": _safe_int(row.get("function_count"), 0),
                "modifier_count": _safe_int(row.get("modifier_count"), 0),
                "external_calls": _safe_int(row.get("external_calls"), 0),
                "state_variables": _safe_int(row.get("state_variables"), 0),
            }
            if record["contract_key"]:
                rows.append(record)
    return rows


def load_smartbugs_summary_pkl(path: Path) -> List[Dict[str, Any]]:
    with path.open("rb") as f:
        raw_data = pickle.load(f)

    items = _extract_items(raw_data)
    rows: List[Dict[str, Any]] = []
    for item in items:
        record = _record_from_contract_item(item)
        if record is not None:
            rows.append(record)
    return rows


def load_smartbugs_ml_json(path: Path) -> Dict[str, Dict[str, Any]]:
    raw_data = json.loads(path.read_text(encoding="utf-8"))
    items = _extract_items(raw_data)

    lookup: Dict[str, Dict[str, Any]] = {}
    for item in items:
        contract_data = item.get("contract_data") if isinstance(item.get("contract_data"), dict) else {}
        analysis = item.get("analysis") if isinstance(item.get("analysis"), dict) else {}

        source_path = _extract_source_path(contract_data)
        contract_key = _normalize_contract_key(source_path)
        if not contract_key:
            continue

        prediction_data = (
            analysis.get("vulnerability_prediction")
            if isinstance(analysis.get("vulnerability_prediction"), dict)
            else {}
        )
        ml_probability, ml_model = _extract_ml_probability(prediction_data)

        features = contract_data.get("features") if isinstance(contract_data.get("features"), dict) else {}
        contract_size = _safe_int(features.get("length"), 0)
        function_count = _safe_int(features.get("num_functions"), 0)
        external_calls = _safe_int(features.get("num_external_calls"), 0)
        state_variables = _safe_int(features.get("num_state_vars"), 0)

        gas_analysis = analysis.get("gas_analysis") if isinstance(analysis.get("gas_analysis"), dict) else {}
        gas_proxy = _safe_float(
            gas_analysis.get("estimated_gas")
            or gas_analysis.get("gas_estimate")
            or gas_analysis.get("estimate"),
            default=None,
        )
        if gas_proxy is None:
            gas_proxy = _estimate_gas_proxy(
                contract_size=contract_size,
                function_count=function_count,
                external_calls=external_calls,
                state_variables=state_variables,
            )

        lookup[contract_key] = {
            "contract_key": contract_key,
            "source_path": source_path,
            "risk_score_json": _safe_float(analysis.get("risk_score"), default=None),
            "ml_probability": ml_probability,
            "ml_model": ml_model,
            "gas_proxy": float(gas_proxy),
            "contract_size_json": contract_size,
            "function_count_json": function_count,
            "external_calls_json": external_calls,
            "state_variables_json": state_variables,
        }

    return lookup


def build_unified_dataset(
    summary_csv_path: Optional[Path] = None,
    smartbugs_pkl_path: Optional[Path] = None,
    ml_json_path: Optional[Path] = None,
    exploit_loss_usd: float = 300_000.0,
    governance_hourly_usd: float = 85.0,
    review_base_hours: float = 1.5,
) -> List[Dict[str, Any]]:
    if summary_csv_path is None and smartbugs_pkl_path is None:
        raise ValueError("Provide either summary_csv_path or smartbugs_pkl_path")
    if summary_csv_path is not None and smartbugs_pkl_path is not None:
        raise ValueError("Use one primary source: summary_csv_path or smartbugs_pkl_path")

    if summary_csv_path is not None:
        summary_rows = load_smartbugs_summary_csv(summary_csv_path)
    else:
        summary_rows = load_smartbugs_summary_pkl(smartbugs_pkl_path)  # type: ignore[arg-type]

    ml_lookup: Dict[str, Dict[str, Any]] = {}
    if ml_json_path is not None and ml_json_path.exists():
        ml_lookup = load_smartbugs_ml_json(ml_json_path)

    dataset: List[Dict[str, Any]] = []
    for row in summary_rows:
        contract_key = row["contract_key"]
        ml_row = ml_lookup.get(contract_key)

        risk_score = float(row["risk_score"])
        function_count = int(row["function_count"])
        external_calls = int(row["external_calls"])
        state_variables = int(row["state_variables"])
        contract_size = int(row["contract_size"])

        if ml_row and ml_row.get("ml_probability") is not None:
            p_exploit = float(ml_row["ml_probability"])
            p_exploit_source = f"ml:{ml_row.get('ml_model') or 'unknown'}"
            has_ml = 1
        else:
            p_exploit = _clamp(risk_score * 4.0, 0.01, 0.99)
            p_exploit_source = "risk_proxy"
            has_ml = 0

        gas_proxy = (
            float(ml_row["gas_proxy"])
            if ml_row and ml_row.get("gas_proxy") is not None
            else _estimate_gas_proxy(contract_size, function_count, external_calls, state_variables)
        )

        delay_proxy = _estimate_delay_proxy(function_count=function_count, external_calls=external_calls)
        governance_cost = _estimate_governance_cost(
            delay_proxy=delay_proxy,
            hourly_rate=governance_hourly_usd,
            base_hours=review_base_hours,
        )

        # Vulnerability count scales impact assumptions in scenario analysis.
        exploit_loss_scaled = float(round(exploit_loss_usd * (1.0 + 0.08 * int(row["vulnerabilities"])), 2))

        dataset.append(
            {
                "contract_key": contract_key,
                "source_path": row["source_path"],
                "risk": round(risk_score, 6),
                "gas": round(gas_proxy, 2),
                "delay": round(delay_proxy, 4),
                "p_exploit": round(p_exploit, 6),
                "p_exploit_source": p_exploit_source,
                "exploit_loss_usd": exploit_loss_scaled,
                "governance_cost_usd": governance_cost,
                "vulnerabilities": int(row["vulnerabilities"]),
                "contract_size": contract_size,
                "function_count": function_count,
                "modifier_count": int(row["modifier_count"]),
                "external_calls": external_calls,
                "state_variables": state_variables,
                "has_ml": has_ml,
            }
        )

    return dataset


def write_dataset_csv(rows: Sequence[Dict[str, Any]], output_path: Path) -> None:
    if not rows:
        output_path.write_text("", encoding="utf-8")
        return

    fieldnames = list(rows[0].keys())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def write_dataset_jsonl(rows: Sequence[Dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=True) + "\n")
