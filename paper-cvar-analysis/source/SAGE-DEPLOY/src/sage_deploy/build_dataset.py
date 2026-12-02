import argparse
import json
from pathlib import Path

from .dataset_adapter import build_unified_dataset, write_dataset_csv, write_dataset_jsonl


def main() -> None:
    parser = argparse.ArgumentParser(description="Build unified SmartBugs experiment dataset")

    primary_input = parser.add_mutually_exclusive_group(required=True)
    primary_input.add_argument("--summary-csv", help="Path to SmartBugs full summary CSV")
    primary_input.add_argument("--smartbugs-pkl", help="Path to SmartBugs PKL (full raw list)")

    parser.add_argument("--ml-json", help="Path to SmartBugs JSON with ML predictions (optional)")
    parser.add_argument("--out-csv", required=True, help="Output CSV path")
    parser.add_argument("--out-jsonl", help="Output JSONL path (optional)")
    parser.add_argument("--exploit-loss-usd", type=float, default=300000.0)
    parser.add_argument("--governance-hourly-usd", type=float, default=85.0)
    parser.add_argument("--review-base-hours", type=float, default=1.5)
    args = parser.parse_args()

    rows = build_unified_dataset(
        summary_csv_path=Path(args.summary_csv) if args.summary_csv else None,
        smartbugs_pkl_path=Path(args.smartbugs_pkl) if args.smartbugs_pkl else None,
        ml_json_path=Path(args.ml_json) if args.ml_json else None,
        exploit_loss_usd=args.exploit_loss_usd,
        governance_hourly_usd=args.governance_hourly_usd,
        review_base_hours=args.review_base_hours,
    )

    out_csv = Path(args.out_csv)
    write_dataset_csv(rows, out_csv)

    out_jsonl = None
    if args.out_jsonl:
        out_jsonl = Path(args.out_jsonl)
        write_dataset_jsonl(rows, out_jsonl)

    summary = {
        "rows": len(rows),
        "output_csv": str(out_csv),
        "output_jsonl": str(out_jsonl) if out_jsonl else None,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
