# S3-Guard Stage 2 Viva Glossary

All examples describe the reconstructed local workflow. They do not claim to be historical Chapter 8 executions.

## ABI

The **Application Binary Interface** is compiler-generated contract interface metadata. It states the callable functions, inputs, outputs and mutability. Example: an ABI entry can state that `owner()` takes no input and returns an address.

## Bytecode

**Bytecode** is the compiled EVM program sent in a deployment transaction. Example: Stage 2 needs non-empty bytecode before it can deploy `owned` on local Ganache.

## Function Selector

A **function selector** is the first four bytes of Keccak-256 of an ABI signature. Example: `owner()` has selector `0x8da5cb5b`; the reconstruction derives it from the ABI signature.

## Probe

A **probe** is one bounded, recorded attempt to call an ABI function. Example: calling no-argument `owner()` after local deployment and recording its return value is a probe.

## Revert

A **revert** is an EVM execution outcome that cancels a call/transaction under its current conditions. Example: a withdrawal may revert because its caller lacks balance; this is recorded, not automatically labelled vulnerable.

## Timeout

A **timeout** means a receipt or RPC operation did not complete within the configured period. Example: receipt wait exceeding 30 seconds is a timeout and routes to REVIEW, not a vulnerability finding.

## RPC Error

An **RPC error** means the local Web3 client cannot obtain a response from the configured local node. Example: Ganache is stopped at `127.0.0.1:8545`; the result is `rpc_unavailable`.

## ML Probability

The **ML probability** is the explicit aggregated vulnerability probability supplied by Stage 1. Example: `aggregated_probability=0.20` is transformed into an ML security-side score. A missing vector is not aggregated by the reconstruction.

## Static Analysis

**Static analysis** inspects source without executing it. In the mediator score it means supplied S3-Guard rule findings with explicit High/Medium/Low severity and counts. Example: one medium and two low findings affect `S_rule`. Slither remains a separate baseline unless provenance proves otherwise.

## Structural Complexity

**Structural complexity** is the recorded scalar `x(c)` supplied to the policy. Example: `x=10` is compared with reference 35. The current project does not prove that it is LOC, cyclomatic complexity, number of branches, or another calculated metric.

## Historical Risk Score

The **Historical Risk Score**, `R1(c)`, is an archived auxiliary Stage-1 scalar. Example: a retained record may carry `risk_score=0.40`. It is not a classifier probability and is not a weighted component of the current Stage-2 score.

## Deployment Score

The **Deployment Score**, `R2(c)`, is the policy-oriented complement of internal security score: `R2=100-S2`. Example: `S2=61.66` gives `R2=38.34`. It is not a probability of safety or exploitability.

## Geometric Fusion

**Geometric fusion** multiplies the influence of component scores in log space. It is sensitive to a low component. Example: a very low static security component reduces `G` even when gas and ML components are high.

## Arithmetic Fusion

**Arithmetic fusion** is a weighted sum of component scores. Example: the balanced reconstruction uses 45% rule, 30% ML, 20% gas, and 5% complexity.

## Threshold

A **threshold** is a configured policy boundary. Example: current reconstruction `S2 >= 68` gives DEPLOY after all gates pass. It is a reconstruction setting, not a universally validated safety boundary.

## Hard Gate

A **hard gate** is a condition evaluated before score thresholds. Example: missing aggregate ML input produces `REVIEW / ml_prediction_missing` even if a diagnostic score is present.

## Evidence Completeness

**Evidence completeness** means whether required processing/evidence is available under the current policy. Example: compiler incompatibility prevents bytecode, deployment, and probes, so the record is incomplete and receives REVIEW.

## Deployment Mediator

The **Deployment Mediator** is Stage 2's decision-support workflow. Example: it combines Stage-1 evidence with local compilation, Ganache deployment, bounded ABI probes, and policy gates to recommend DEPLOY, REVIEW, or REJECT; it does not deploy to production or prove contract safety.
