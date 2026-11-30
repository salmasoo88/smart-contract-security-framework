# Smart Contract Security Framework

This repository preserves and develops the S3-Guard PhD research framework for
AI-driven Ethereum smart-contract security assessment.

## Repository structure

```text
stage1_classification/  Stage-1 source-level classification work
stage2_mediator/        Reconstructed deployment-time mediator and evidence
```

## S3-Guard process

```text
Solidity source
   ↓
Stage 1: semantic, static and structural source evidence
   ↓
Stage 2: local compilation, isolated deployment and bounded ABI probes
   ↓
Explicit deployment policy
   ↓
DEPLOY / REVIEW / REJECT recommendation
```

Stage 1 produces source-level evidence and classifier outputs. Stage 2 adds
local feasibility and constrained execution evidence. A Stage-2 decision is
decision support: it is not proof of contract safety or exploitability.

## Research integrity

- Historical recovered evidence remains separate from new reconstruction output.
- Reconstructed results are not claimed to reproduce the inaccessible historical
  implementation.
- Slither and similar tools are separate baselines/ablation evidence, not
  automatically Stage-2 S3-Guard inputs.
- Local environments only are used for runtime checks; no public chain is used.

See [Stage 2](stage2_mediator/README.md) for installation and dashboard use.
