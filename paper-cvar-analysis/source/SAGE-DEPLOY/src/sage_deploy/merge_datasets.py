import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .dataset_adapter import build_unified_dataset, write_dataset_csv, write_dataset_jsonl


@dataclass(frozen=True)
class SourceConfig:
    name: str
    summary_csv_path: Optional[Path] = None
    pkl_path: Optional[Path] = None
    ml_json_path: Optional[Path] = None
    exploit_loss_usd: float = 300_000.0


def _normalize_key(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return Path(text).name.lower()


def _build_source_rows(
    config: SourceConfig,
    governance_hourly_usd: float,
    review_base_hours: float,
) -> List[Dict[str, Any]]:
    if config.summary_csv_path is None and config.pkl_path is None:
        return []

    rows = build_unified_dataset(
        summary_csv_path=config.summary_csv_path,
        smartbugs_pkl_path=config.pkl_path,
        ml_json_path=config.ml_json_path,
        exploit_loss_usd=float(config.exploit_loss_usd),
        governance_hourly_usd=float(governance_hourly_usd),
        review_base_hours=float(review_base_hours),
    )

    tagged_rows: List[Dict[str, Any]] = []
    for row in rows:
        cloned = dict(row)
        cloned["dataset"] = config.name
        source_token = str(cloned.get("source_path") or cloned.get("contract_key") or "")
        cloned["record_id"] = f"{config.name}:{source_token}"
        tagged_rows.append(cloned)
    return tagged_rows


def _pick_better_row(left: Dict[str, Any], right: Dict[str, Any]) -> Dict[str, Any]:
    # Prefer rows enriched by ML; if tied, keep the first one deterministically.
    left_ml = int(left.get("has_ml", 0))
    right_ml = int(right.get("has_ml", 0))
    if right_ml > left_ml:
        return right
    return left


def deduplicate_rows(rows: Sequence[Dict[str, Any]], mode: str = "none") -> Tuple[List[Dict[str, Any]], int]:
    if mode == "none":
        return list(rows), 0

    if mode not in {"source_path", "contract_key"}:
        raise ValueError("mode must be one of: none, source_path, contract_key")

    selected: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []

    for idx, row in enumerate(rows):
        if mode == "source_path":
            key_part = _normalize_key(row.get("source_path")) or _normalize_key(row.get("contract_key"))
        else:
            key_part = _normalize_key(row.get("contract_key"))

        # Namespace by dataset to avoid accidental cross-dataset collisions.
        dataset = str(row.get("dataset") or "unknown")
        key = f"{dataset}:{key_part}" if key_part else f"fallback:{idx}"

        if key not in selected:
            selected[key] = dict(row)
            order.append(key)
            continue

        selected[key] = _pick_better_row(selected[key], dict(row))

    merged = [selected[key] for key in order]
    removed = len(rows) - len(merged)
    return merged, removed


def _summarize(rows: Sequence[Dict[str, Any]], dedup_removed: int) -> Dict[str, Any]:
    by_dataset: Dict[str, Dict[str, int]] = {}
    for row in rows:
        name = str(row.get("dataset") or "unknown")
        bucket = by_dataset.setdefault(name, {"rows": 0, "ml_rows": 0})
        bucket["rows"] += 1
        if int(row.get("has_ml", 0)) == 1:
            bucket["ml_rows"] += 1

    return {
        "rows": len(rows),
        "dedup_removed": int(dedup_removed),
        "by_dataset": by_dataset,
    }


def merge_unified_datasets(
    source_configs: Sequence[SourceConfig],
    governance_hourly_usd: float = 85.0,
    review_base_hours: float = 1.5,
    dedup_mode: str = "none",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    for config in source_configs:
        source_rows = _build_source_rows(
            config=config,
            governance_hourly_usd=governance_hourly_usd,
            review_base_hours=review_base_hours,
        )
        merged.extend(source_rows)

    merged_rows, dedup_removed = deduplicate_rows(merged, mode=dedup_mode)
    summary = _summarize(merged_rows, dedup_removed=dedup_removed)
    return merged_rows, summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Merge SmartBugs and SolidiFI unified datasets")

    parser.add_argument("--smartbugs-csv", help="Path to SmartBugs summary CSV")
    parser.add_argument("--smartbugs-pkl", help="Path to SmartBugs PKL")
    parser.add_argument("--smartbugs-ml-json", help="Path to SmartBugs ML JSON")
    parser.add_argument("--smartbugs-exploit-loss-usd", type=float, default=300000.0)

    parser.add_argument("--solidifi-csv", help="Path to SolidiFI summary CSV")
    parser.add_argument("--solidifi-pkl", help="Path to SolidiFI PKL")
    parser.add_argument("--solidifi-ml-json", help="Path to SolidiFI ML JSON")
    parser.add_argument("--solidifi-exploit-loss-usd", type=float, default=300000.0)

    parser.add_argument("--governance-hourly-usd", type=float, default=85.0)
    parser.add_argument("--review-base-hours", type=float, default=1.5)
    parser.add_argument(
        "--dedup-mode",
        choices=["none", "source_path", "contract_key"],
        default="none",
        help="Optional deduplication strategy",
    )

    parser.add_argument("--out-csv", required=True, help="Output merged CSV path")
    parser.add_argument("--out-jsonl", help="Output merged JSONL path")
    parser.add_argument("--summary-json", help="Optional summary JSON output path")

    args = parser.parse_args()

    source_configs: List[SourceConfig] = []

    if args.smartbugs_csv or args.smartbugs_pkl:
        source_configs.append(
            SourceConfig(
                name="smartbugs",
                summary_csv_path=Path(args.smartbugs_csv) if args.smartbugs_csv else None,
                pkl_path=Path(args.smartbugs_pkl) if args.smartbugs_pkl else None,
                ml_json_path=Path(args.smartbugs_ml_json) if args.smartbugs_ml_json else None,
                exploit_loss_usd=float(args.smartbugs_exploit_loss_usd),
            )
        )

    if args.solidifi_csv or args.solidifi_pkl:
        source_configs.append(
            SourceConfig(
                name="solidifi",
                summary_csv_path=Path(args.solidifi_csv) if args.solidifi_csv else None,
                pkl_path=Path(args.solidifi_pkl) if args.solidifi_pkl else None,
                ml_json_path=Path(args.solidifi_ml_json) if args.solidifi_ml_json else None,
                exploit_loss_usd=float(args.solidifi_exploit_loss_usd),
            )
        )

    if not source_configs:
        raise ValueError("Provide at least one source dataset (SmartBugs or SolidiFI)")

    merged_rows, summary = merge_unified_datasets(
        source_configs=source_configs,
        governance_hourly_usd=float(args.governance_hourly_usd),
        review_base_hours=float(args.review_base_hours),
        dedup_mode=str(args.dedup_mode),
    )

    out_csv = Path(args.out_csv)
    write_dataset_csv(merged_rows, out_csv)

    out_jsonl = None
    if args.out_jsonl:
        out_jsonl = Path(args.out_jsonl)
        write_dataset_jsonl(merged_rows, out_jsonl)

    output = {
        **summary,
        "output_csv": str(out_csv),
        "output_jsonl": str(out_jsonl) if out_jsonl else None,
    }

    if args.summary_json:
        summary_path = Path(args.summary_json)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(json.dumps(output, indent=2), encoding="utf-8")
        output["summary_json"] = str(summary_path)

    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
