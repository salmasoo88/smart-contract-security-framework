# Mediator decision logic

The evaluator preserves the existing precedence: compiler infrastructure issues review; documented compilation failure rejects under the reconstruction profile; deployment/probe infrastructure or failures review; incomplete runtime and missing gas review; then score thresholds decide deploy/review/reject.

The adapter adds `ml_prediction_missing` before scoring when no explicit aggregate ML probability exists. This avoids treating absent model evidence as a fabricated neutral prediction. `stage1_risk_score` is retained for traceability and is not an R2 component.
