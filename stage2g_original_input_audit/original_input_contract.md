# Original Mediator input contract: forensic recovery

## CONFIRMED

`codex.ipynb` executed `/content/evaluate_dynamic_stage.py --dataset /content/SolidiFI.json` and recorded uploads of `SolidiFI.json`, `evaluate_dynamic_stage.py`, and `mediator.py`. Those uploaded files are not retained locally.

## STRONGLY SUPPORTED candidate record shape

`{contract_data: {contract: str, features: object, label: object, metadata: {file_path: str, dataset: str, timestamp: str}}, analysis: {static_analysis: object, vulnerability_prediction: object, gas_analysis: object, code_quality: object, embedding: vector-like value, risk_score: number, dynamic_analysis: object}}`

The recovered JSON has per-model probability/prediction containers, static finding counts/locations, a risk scalar, gas-related fields, and cached 768-dimensional embeddings.

## INFERRED

The evaluator probably transformed per-contract JSON records into mediator evidence, associated by `metadata.file_path` or an equivalent name. This is not confirmed because source is missing.

## UNKNOWN

Whether a pickle was passed directly; exact historical JSON checksum/schema; required versus optional fields; model-to-contract mapping; and whether revised labels changed historical mediator inputs.

## CONTRADICTED

The all-false recovered `contract_data.label` cannot be treated as reliable historical ground truth.
