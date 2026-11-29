# Controlled real-record validation

One preserved Stage 1 JSON record, index 0 of `raw_results.json`, was processed twice in fresh isolated PyEVM chains. It was not part of a dataset-scale run.

The adapter preserved the contract ID, source SHA-256, raw prediction/static evidence, and Stage 1 risk score. It correctly recorded missing aggregate ML probability, missing static severity mapping, and missing complexity rather than inventing values.

The selected `owned` contract compiled with project-local solc 0.5.11, deployed locally, and completed `owner()` successfully. The final decision was `REVIEW` with reason `ml_prediction_missing`. The two runs matched on all semantic outputs; elapsed timings are environment dependent.

A separate synthetic missing-ML edge case also produced `REVIEW / ml_prediction_missing`. No full benchmark execution, model training, or historical-file modification occurred.
