# Calibration and CVaR Decision Analysis for Smart-Contract Deployment

This subproject contains the revised SAGE-DEPLOY calibration/policy code and analysis scripts associated with a study of risk-budgeted smart-contract deployment.

## Study scope

The work derives the decision boundary for a Bernoulli Conditional Value-at-Risk (CVaR) controller and analyzes when calibration can change a deployment decision. An audit of the supplied SmartBugs implementation found that the structural score reuses static vulnerability findings that also define the target. The original high calibration and AUC values therefore measure agreement under direct target overlap and are not independent vulnerability-prediction evidence.

Exploratory analyses remove the overlapping score component and group byte-identical sources for a sensitivity split. These checks do not rule out related-version or semantic-clone leakage, and they do not validate deployment safety. Loss, review cost, alpha, lambda, and mitigation values remain scenario assumptions without external operational justification.

## Contents

- `source/SAGE-DEPLOY/`: the Python package, configuration, and unit-test source.
- `scripts/`: calibration rebuild, policy evidence, source-hash grouping, and SolidiFI category-audit scripts.
- `TITLE_OPTIONS.md`: suggested paper titles.

## Reproduction inputs

This code-only public export does not include raw SmartBugs JSON, Solidity source files, reviewer correspondence, or the manuscript PDF. The analysis scripts expect the derived Stage-1/Stage-2/Stage-6 files under the project `data/` layout; the source-hash audit also needs a locally held, authorized raw archive. Add those inputs only after confirming data and source redistribution terms. See the full local revision bundle for the current analysis outputs and response materials.

Use Python 3.10 or later. The package declares its dependencies in `source/SAGE-DEPLOY/pyproject.toml`. Example commands from the repository root:

```powershell
python -m pip install -e source/SAGE-DEPLOY
python scripts/rebuild_calibration_from_stage1.py
python scripts/rebuild_reviewer_evidence.py
python scripts/rebuild_leakage_excluded_analysis.py --raw-zip <authorized-json-csv-archive>
python scripts/evaluate_grouped_source_split.py
```

## Suggested paper title

**Calibration and Risk Budgets for Smart-Contract Deployment: A CVaR Decision-Boundary Analysis**

See `TITLE_OPTIONS.md` for alternatives.

## Reuse

No open-source license is declared for this subproject. Confirm code ownership and choose a license before inviting reuse. Benchmark and contract-source terms must be checked separately.
