# Stage 2G audit summary

This audit did not deserialize, retrain, or execute any model or contract, and did not alter historical artefacts.

## A. Original Stage-1 artefacts consumed by Mediator

CONFIRMED: the historical evaluator consumed `/content/SolidiFI.json`. UNKNOWN: the retained file, checksum, and whether surviving `.pkl` files supplied it or were passed to the mediator.

## B. Recoverable input format

The supported candidate is the per-contract record documented in `original_input_contract.md`: source/path metadata, static findings, model prediction/probability containers, embedding-like vector, gas-related fields, and risk score. Requiredness is unknown.

## C. Track separation

All recovered pickles and archive JSON exports are UNCLASSIFIED for original-versus-revised mediator use. Revised-label notebooks are not substituted for original mediator input.

## D. Missing evidence

Missing historical `mediator.py`, `evaluate_dynamic_stage.py`, successful-run `SolidiFI.json`, model/config files, and contract-level detail output prevent a complete recovered input contract.

## E. Next stage

Recover the historical uploaded JSON and source from a Colab export, archive, or Mac recovery image. If unavailable, define a new reconstruction schema mapped from one preserved export without claiming historical equivalence.
