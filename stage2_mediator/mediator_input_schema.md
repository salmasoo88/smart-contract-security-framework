# Mediator input schema

Required: `contract_data.contract` string. Identity is `contract_data.metadata.file_path` where present, otherwise source SHA-256.

Optional evidence: aggregate ML probability only when explicitly supplied as `analysis.vulnerability_prediction.aggregated_probability` or `.probability`; static findings with explicit `severity` and `count`; `analysis.structural_analysis.complexity`; `analysis.gas_analysis.estimated_gas`; and `analysis.risk_score` as archived provenance.

Per-model prediction vectors, embedded labels, and static categories without explicit severity are preserved but not converted into scoring values. Missing aggregate ML evidence routes to REVIEW.
