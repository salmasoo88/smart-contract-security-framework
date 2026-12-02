# SAGE-Deploy

Security-Aware Governance and Economic Deployment framework for smart contracts.

## Focus

This scaffold is aligned with journal-ready directions:
- Paper 2: Multi-objective constrained deployment optimization.
- Paper 4: Economic value modeling (EU/ROI/break-even).
- Next-stage: uncertainty-certified economic control with CVaR risk certificates.

## Project layout

- `src/sage_deploy/policy.py`: hard safety constraints and rule-based gating.
- `src/sage_deploy/optimizer.py`: multi-objective action selection under constraints.
- `src/sage_deploy/economics.py`: expected utility and ROI analysis utilities.
- `src/sage_deploy/dataset_adapter.py`: single-source unified dataset builder.
- `src/sage_deploy/merge_datasets.py`: merge SmartBugs and SolidiFI unified datasets.
- `src/sage_deploy/calibration.py`: risk-to-probability calibration + uncertainty bounds.
- `src/sage_deploy/pareto.py`: weight-grid search and Pareto-front extraction.
- `src/sage_deploy/robustness.py`: threshold sweep + bootstrap confidence intervals.
- `src/sage_deploy/uncertainty.py`: Monte Carlo utility uncertainty analysis.
- `src/sage_deploy/risk_certificate.py`: CVaR-based uncertainty-certified economic control.
- `src/sage_deploy/pilot_artifacts.py`: generate paper-ready tables and figures.
- `src/sage_deploy/run_all_stages.py`: one-command end-to-end pipeline.
- `tests/`: unit tests.

## Quick start

```bash
cd /Users/salmasoo/Desktop/SAGE-Deploy
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Merge SmartBugs + SolidiFI into one dataset

```bash
cd /Users/salmasoo/Desktop/SAGE-Deploy
PYTHONPATH=src python3 -m sage_deploy.merge_datasets \
  --smartbugs-pkl '/Users/salmasoo/Downloads/Phd_project/pkl-v7/SmartBugs.pkl' \
  --smartbugs-ml-json '/Users/salmasoo/Desktop/phd main/json-csv/2-With-ML-Result/smartbugs/smarrtbugs_raw_results–2000.json' \
  --solidifi-pkl '/Users/salmasoo/Desktop/medioator/salma/SolidiFI.pkl' \
  --out-csv '/Users/salmasoo/Desktop/SAGE-Deploy/docs/merged_smartbugs_solidifi.csv' \
  --out-jsonl '/Users/salmasoo/Desktop/SAGE-Deploy/docs/merged_smartbugs_solidifi.jsonl' \
  --summary-json '/Users/salmasoo/Desktop/SAGE-Deploy/docs/merged_smartbugs_solidifi_summary.json'
```

## Run all stages (PKL primary + optional ML JSON)

```bash
cd /Users/salmasoo/Desktop/SAGE-Deploy
PYTHONPATH=src python3 -m sage_deploy.run_all_stages \
  --smartbugs-pkl '/Users/salmasoo/Downloads/Phd_project/pkl-v7/SmartBugs.pkl' \
  --ml-json '/Users/salmasoo/Desktop/phd main/json-csv/2-With-ML-Result/smartbugs/smarrtbugs_raw_results–2000.json' \
  --output-dir '/Users/salmasoo/Desktop/SAGE-Deploy/docs/full_run_from_pkl' \
  --pareto-step 0.1 \
  --bootstrap-iterations 120 \
  --uncertainty-trials 10000 \
  --certificate-alpha 0.95 \
  --certificate-budget-factor 1.0
```

## Generate pilot tables and figures (for paper)

```bash
cd /Users/salmasoo/Desktop/SAGE-Deploy
PYTHONPATH=src python3 -m sage_deploy.pilot_artifacts \
  --stage2-csv '/Users/salmasoo/Desktop/SAGE-Deploy/docs/full_run_from_pkl/stage2_calibrated.csv' \
  --out-dir '/Users/salmasoo/Desktop/SAGE-Deploy/docs/pilot_artifacts' \
  --alphas '0.90,0.95,0.99' \
  --budget-factors '1,5,10,25,50,100,250,500,1000' \
  --budget-alpha 0.95 \
  --alpha-budget 100
```

## Stage artifacts

- `stage1_unified.csv/jsonl`
- `stage2_calibrated.csv/jsonl`
- `stage2_calibration_report.json`
- `stage3_pareto.json`
- `stage4_robustness.json`
- `stage5_uncertainty.json`
- `stage6_certified_control.csv`
- `stage6_certified_control.json`
- `manifest.json`

## Reproduce the recalibrated paper mode

The recalibrated SmartBugs paper run fits the structural-risk calibration on all
structural-score / vulnerability-label pairs, including records without an
optional ML JSON match. The source archive's historical default fits only rows
with `has_ml=1`; that default returns the fallback calibrator for the supplied
recalibrated Stage-1 file. The package copy in this revision adds an explicit
mode for the all-record run:

```bash
PYTHONPATH=src python3 -m sage_deploy.run_all_stages \
  --summary-csv PATH_TO_INPUT_SUMMARY.csv \
  --output-dir PATH_TO_OUTPUT \
  --certificate-alpha 0.95 \
  --certificate-budget-factor 1000 \
  --seed 42 \
  --calibrate-all-structural-scores
```

For the supplied Stage-1 CSV and calibration outputs, use the project-level
`scripts/rebuild_calibration_from_stage1.py`. It rebuilds the calibrator and
Stage-2 probabilities directly without needing the original PKL or JSON inputs.
