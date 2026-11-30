# S3-Guard Stage 2: Chapter 8 Technical Audit

**Audit scope.** This report compares the dissertation's Chapter 8, retained notebook outputs, the archived input evidence, and the current reconstructed implementation. It is an audit only: no contract, benchmark, policy threshold, or historical record was changed; no 350-record experiment was executed.

**Evidence terms.** **Verified** means supported by a cited local source. **Reconstruction choice** means implemented now but not recovered as original historical source. **Unknown** means the available artefacts cannot establish it.

## 1. Executive Summary

The current project is a traceable *reconstruction*, not the lost historical Stage-2 implementation. It correctly implements the Chapter 8 equations (8.1-8.9) for the documented balanced score parameters. It also implements local compiler selection, loopback-only Ganache/PyEVM deployment, ABI-derived bounded calls, provenance checks, and explicit infrastructure statuses.

However, it does **not** recover the historical Quart mediator, `mediator.py`, `evaluate_dynamic_stage.py`, original v4 policy configuration, exact fixed probe sequence, five historical profile parameter sets, original ML-probability aggregation, complexity definition, or per-record historical outputs. Consequently, it cannot reproduce Tables 8.2-8.4 as a new experiment.

The largest implementation concern is missing structural complexity: `to_evidence_record()` replaces a missing value with `0.0`, which yields a favourable complexity component while only attaching a warning. Missing ML is safer because it has an explicit `ml_evidence_available` gate. This distinction is material for dashboard interpretation.

## 2. Original Chapter 8 Methodology

Chapter 8 defines Stage 2 as local, bounded, deployment-oriented decision support. It supplements Stage-1 source evidence with compilation, local deployment, and fixed probes; it is not fuzzing, symbolic execution, adversarial exploit generation, runtime enforcement, or a proof of safety.

Documented processing order (Chapter 8, Table 8.1):

1. Compile source with an applicable local compiler.
2. Deploy usable bytecode if constructor requirements can be satisfied.
3. Optionally send a zero/minimal-value fallback or receive transaction where eligible.
4. Probe eligible ABI-discoverable public/external no-argument functions.
5. Preserve receipts, gas, returns, logs/events, reverts and errors, then apply policy.

Chapter 8 states that compilation/deployment failures are feasibility observations, not positive vulnerability labels. Its historical environment was described as a Quart asynchronous mediator using `solc/solcx` and Web3.py. The current reconstruction is synchronous Python/Streamlit, so that historical execution architecture is not recovered.

## 3. Current Reconstructed Architecture

| Layer | Current code | Status |
|---|---|---|
| Stage-1 adapter | `mediator.py:40-100` | Reconstruction; conservative field adapter |
| Score equations | `policy.py:64-102` | Matches Chapter 8 equations/parameters |
| Decision gates | `evaluator.py:185-231` | Reconstruction gate order/thresholds |
| Compilation | `compiler.py:204-341` | Reconstruction; pragma-aware local compiler selection |
| Deployment/probes | `runtime.py` | Reconstruction; Web3 local EVM/Ganache or explicit PyEVM |
| Workflow | `workflow.py:45-86` | Reconstruction end-to-end orchestration |
| Dashboard | `webapp.py:36-153` | New reconstruction UI, explicitly labelled |

The candidate configuration is `config/reconstruction_candidate_v1.json`. It labels itself `candidate_not_frozen` and explicitly records that 68/50 thresholds, current gate sequence, PyEVM defaults, and default probes are reconstruction choices.

## 4. ABI and Probe Mechanism

### ABI meaning and creation

An ABI is the compiler-produced interface description used by Web3 to encode calls and decode returned values. `CompilerSettings.as_standard_json()` in `compiler.py:50-65` requests `abi`, bytecode, and deployed bytecode. `compile_sources()` stores the selected contract's ABI and bytecode in `CompilationResult` (`compiler.py:331-341`).

### Function extraction and selectors

`runtime.py:abi_probe_interface()` examines ABI entries with `type == "function"`. For each, it records name, signature, inputs, outputs, state mutability, read-only status, no-argument eligibility, and selector. The signature is `name(type1,type2,...)`; `_selector()` computes `keccak(text=signature)[:4].hex()` and prefixes `0x`.

### Invocation policy actually implemented

| ABI class | Automatic default probe? | Current behaviour |
|---|---|---|
| `view` / `pure`, no arguments | Yes | `default_probe_specs()` selects unique function names, sorted by signature |
| `view` / `pure`, arguments required | No | No arguments are generated; caller must supply `ProbeSpec` |
| `nonpayable` / `payable` | No | Requires `ProbeSpec.execute_transaction=True`, `allow_state_changing=True`, and a gas limit |
| fallback / receive | No | Not implemented as an automatic reconstruction probe |
| overloaded name | No default | Marked skipped as `ambiguous_overloaded_function` |

The default uses `call()` for read-only functions. Transactions use `transact()` and `wait_for_transaction_receipt()`. `estimate_gas` is recorded separately from `gasUsed` in a receipt. It records raw receipts in dashboard exports; it does not decode events into semantic event fields and does not implement EVM execution tracing.

A `Probe` is the auditable attempt to invoke one ABI function: `ProbeResult` includes contract ID, source SHA-256, contract name/address, probe ID, function name/selector, arguments, mutability, estimated gas, estimation error, actual gas, transaction hash, return value, elapsed milliseconds, error and skip reason (`runtime.py:66-91`).

Statuses are `success`, `skipped`, `invalid_arguments`, `reverted`, `timeout`, `rpc_unavailable`, and `failed`. `_status_for_exception()` classifies timeout/revert/RPC patterns. A revert is not treated as a vulnerability finding.

### Methodology differences

* Chapter 8 includes a conditional fallback/receive step; the current default has none.
* Chapter 8 permits public/external no-argument functions subject to policy. The reconstruction limits automatic calls further to `view`/`pure`; state-changing calls are manual and explicitly approved.
* The current deployment call always invokes `contract.constructor()` with no supplied arguments (`runtime.py:351`); constructor-argument support is absent.
* `workflow.py:85` marks `dynamic_ok` true when every selected result is in `success`, `reverted`, `skipped`, or `invalid_arguments`; an empty default probe list also satisfies `all(...)`. This is not proof that the historical fixed sequence completed.

## 5. Structural Complexity Definition

**Verified implementation result: no structural metric is calculated in this project.**

| Question | Finding |
|---|---|
| Variable | `analysis.structural_analysis.complexity`, falling back to root `complexity` |
| Adapter | `mediator.py:74-78` |
| Dashboard input | Manual `Complexity (optional)` field, `webapp.py:71-82` |
| Calculation in current code | None |
| LOC / function / branch / cyclomatic / loops / inheritance calculation | None found |
| Normalisation | Logistic transformation in `policy.resource_security()` |
| Reference | `complexity_reference = 35.0`, slope `6.0` |
| Score effect | 5% component weight |

Thus `x(c)` is an externally supplied recorded scalar. Chapter 8 also deliberately calls it “recorded complexity input” and does not define it as cyclomatic complexity. Its original historical feature definition is **unknown**.

Important discrepancy: missing complexity yields warning `complexity_missing`, but `to_evidence_record()` uses `value.complexity or 0.0` (`mediator.py:97`). This makes the score treat missing complexity as zero even though the warning remains. No `complexity_evidence_available` gate exists.

## 6. ML Evidence and Probability Aggregation

Chapter 8 uses `pML(c)`, described as the aggregated vulnerability probability supplied to the mediator; it explicitly says its meaning follows the corresponding implementation. It does not state the historical aggregation formula or calibration method.

Current acceptance is intentionally narrow: `mediator.py:60` accepts only `analysis.vulnerability_prediction.aggregated_probability`, then `.probability`, when numeric. Per-model vectors are retained in `raw_prediction` but not aggregated. Missing input sets warning `ml_aggregate_probability_missing` and `ml_evidence_available=False` (`mediator.py:91-99`). `evaluator.decide()` then returns `REVIEW / ml_prediction_missing` before score thresholds.

Chapter 8 confirms the historical ML-only, ML+Static, and Full modes all used classifier output. The exact historical aggregation, calibration, and mapping from per-family probabilities remain **unknown** because the historical evaluator source is not recovered.

## 7. Static Security Evidence

Chapter 8 rule evidence is profile-supplied finding categories with counts and assigned High/Medium/Low severities; it distinguishes them from the four classifier targets. Current code aggregates only explicit `severity` and `count` fields into `{high, medium, low}` (`mediator.py:63-73`). Category names are discarded after this aggregation.

No code invokes Slither. Slither is separate baseline/ablation evidence and is not a mediator input unless an external user manually mislabels it as S3-Guard evidence; doing so would not be methodologically valid. The recovered JSON's finding categories lack explicit severity mapping, so the adapter warns `static_severity_missing` instead of inventing one.

## 8. Historical Risk Score

The historical field is `analysis.risk_score`, retained as `stage1_risk_score` (`mediator.py:86`, `evaluator.py:56`). It is exported for provenance but is not one of the four current score components. Chapter 8 says R1 is an archived auxiliary scalar, not a calibrated exploitability probability; its construction includes mixed-stage/out-of-scope components. Its exact formula and range are **not recovered**.

This differs from retained notebook output, which contains historical reason code `risk_score_low`. That reason is absent from current `evaluator.py`, demonstrating that the historical decision policy is not reproduced.

## 9. Mathematical Scoring Formulas

The following equations are verified both in Chapter 8 and current `policy.py`.

For severity `s` with count `n_s`, saturation `alpha_s`, and weight `w_s`:

`R_rule = 100 * min(1, sum_s w_s(1-exp(-alpha_s*n_s)) + delta_HM + 0.05*max(0,k-1))`

`S_rule = 100 - R_rule`

where `k` is the number of non-zero severity groups. Code: `policy.py:64-80`. Current `delta_HM` is `high_medium_adjustment=0.0`, a reconstruction value; Chapter 8 documents the term but does not recover its historical magnitude.

`S_ML = 100 * sigmoid((0.5-p_ML)/0.13)` (`policy.py:83-84`).

`S_gas = 100 * sigmoid(7*(1-g/5,500,000))` and `S_cx = 100 * sigmoid(6*(1-x/35))` (`policy.py:87-88`, configuration lines 40-44).

`A = .45*S_rule + .30*S_ML + .20*S_gas + .05*S_cx`.

`G = 100*exp(sum_j rho_j*log(max(S_j/100, 10^-6)))`.

`S2 = .60*G + .40*A`; `R2 = 100-S2` (`policy.py:91-102`). The dashboard calls `R2` `stage2_deployment_score`.

### Worked hypothetical example

Assume one medium and two low findings, `pML=.20`, `g=1,000,000`, `x=10`, and all gates pass. Current code produces:

| Component | Value |
|---|---:|
| `S_rule` | 32.2440 |
| `S_ML` | 90.9512 |
| `S_gas` | 99.6755 |
| `S_cx` | 98.6423 |
| Arithmetic `A` | 66.6624 |
| Fused internal `S2` | 61.6608 |
| Deployment Score `R2` | 38.3392 |

With the current reconstruction thresholds and no gate, `S2` in [50,68) gives `REVIEW`. This is illustrative only, not an experimental result.

## 10. Thresholds and Policy Profiles

### Current code

Exactly one instantiated profile exists: `BALANCED_POLICY` / `balanced-reconstruction-v1` (`policy.py:57-61`). It has `deploy_min_security=68` and `review_min_security=50`. `max_estimated_gas=5,500,000`; complexity has no hard limit, only score transformation. Missing ML is a hard REVIEW gate; missing complexity is not. Runtime completeness is required by default.

Score routing, after gates: `S2 >= 68 => DEPLOY`; `50 <= S2 < 68 => REVIEW`; otherwise `REJECT`.

### Historical profiles

Chapter 8 reports strict, balanced, cost-aware, security-first and throughput profiles. Retained `codex2.ipynb` code names these profiles, but original profile configuration/parameters are missing. The current repository implements none of strict, cost-aware, security-first, or throughput. Their thresholds, gas limits, complexity limits, severity gates, and missing-evidence behaviour are therefore **unknown**, not inferred.

The 68/50 values exist in the current code and candidate JSON, but the candidate JSON explicitly labels them a reconstruction decision, not recovered historical v4 thresholds.

## 11. Compiler and Runtime Gates

`evaluator.decide()` (`evaluator.py:185-231`) applies this precedence:

1. compiler unavailable/incompatible/not attempted -> REVIEW;
2. missing ML -> REVIEW;
3. compilation failure -> REJECT when `reject_compile_failure=True`;
4. RPC unavailable, deployment timeout/failure -> REVIEW;
5. probe RPC error/timeout -> REVIEW;
6. incomplete runtime -> REVIEW;
7. missing/excessive estimated gas -> REVIEW;
8. only then score threshold routing.

Reason codes include `compiler_unavailable`, `compiler_version_incompatible`, `compilation_not_attempted`, `ml_prediction_missing`, `compile_fail`, `evm_rpc_unavailable`, `deployment_timeout`, `deployment_failed`, `probe_rpc_unavailable`, `probe_timeout`, `runtime_incomplete`, `gas_estimation_missing`, `gas_limit_exceeded`, `policy_threshold_met`, `security_score_review_band`, and `security_score_low`.

Chapter 8 leaves mappings from failure to decisions to the configured policy. Thus this order is defensible as reconstruction safety behaviour, but not verified historical v4 behaviour.

## 12. Ganache Deployment

`ganache_manager.py` permits loopback hosts only and records executable, endpoint, reachability, chain ID, accounts, and balances. The dashboard can start/stop a project-local Ganache and selects Ganache only when the user checks `Use reachable Ganache` (`webapp.py:46-58, 84-90`). Otherwise it uses explicit in-memory PyEVM.

The current reconstructed record retains deployment transaction hash, address, gas used, elapsed time and error. The dashboard retrieves a raw deployment receipt. The project contains controlled new Ganache validation evidence, including one recovered-record run. This is verified reconstruction evidence, not a historical Chapter 8 result.

## 13. Historical Experiment Results

Chapter 8 Table 8.2 reports: 350 submitted, 343 compilation successes, 7 compilation failures, 277 runtime completions, 0 Deploy, 55 Review, 295 Reject. Table 8.3 reports ML-only 5/56/289 and 0.286 false block; ML+Static 0/57/293 and 0.000; Full 0/55/295 and 0.000. Table 8.4 reports overall mean 70.37 ms, median 45.0 ms, P90 66.0 ms.

Retained `codex2.ipynb` executed outputs independently support the counts and rates for the runtime-gated later run: compilation .98 (343/350), dynamic .7914 (277/350), and 5/56/289, 0/57/293, 0/55/295. It also records historical reasons `risk_score_low`, `complexity_high`, `gas_estimation_missing`, `bytecode_too_large`, and `compile_fail`.

But the same notebook's cell 16 reports false-block 1.0 for ML+Static and Full, contradicting the dissertation table's 0.000. Stage 2G also found that the 343/7 partition is derived from static-finding presence while embedded labels mark all 350 non-vulnerable. Therefore false-block and unsafe-deploy metrics are not defensible as independently validated safe-contract rates.

The current reconstruction cannot reproduce Tables 8.2-8.4: it lacks the original source/configuration, exact v4 profile, successful historical dataset payload, exact probes, timing boundary, contract-level output, and defensible decision-level labels.

## 14. Dashboard Consistency

The dashboard calls `run_dashboard_contract()`, which calls `compile_sources`, `apply_compilation`, deployment, `execute_abi_probes`, and `decide`; displayed scores use current policy code. It labels outputs as new reconstruction evidence.

It clearly preserves `ml_evidence_available` and warnings. It exports Stage-1 Risk Score separately when supplied, and compiler errors are distinct from vulnerability claims. Probe provenance checks contract ID and source SHA-256 before attachment.

Issues:

* The dashboard asks for “Complexity” without defining its metric and lets missing complexity become numerical zero downstream.
* It asks for generic static JSON, which could invite accidental use of Slither output as S3-Guard evidence; there is no provenance selector.
* Ganache status checks correctly, but a run can use PyEVM unless the checkbox is selected; exported `environment` must be consulted.
* State-changing probe receipts contain raw logs but no decoded event view or execution trace.
* Mitigation workspace is a new controlled extension, not Chapter 8 historical functionality.

## 15. Methodology vs Implementation Discrepancies

| Feature | Original Chapter 8 | Current Reconstruction | Verified? | Required Action |
|---|---|---|---|---|
| Mediator host | Quart asynchronous | Synchronous Python/Streamlit | Difference verified | Label as reconstruction; do not claim equivalence |
| Score equations | Eqs. 8.1-8.9 | Same balanced constants/formulas | Yes | Retain tests |
| Thresholds | Active profile, historical values not printed | 68/50 candidate thresholds | No historical recovery | Do not call them v4 |
| Profiles | Five reported | One implemented | Difference verified | Recover profile configs or report unavailable |
| Fallback/receive | Conditional fixed probe | Not automatic | Difference verified | Add only with evidence/new protocol |
| Public/external probes | Eligible no-argument policy | Default is read-only no-argument only | Difference verified | Document narrower coverage |
| Constructor inputs | Where locally satisfiable | Zero-argument only | Difference verified | Document limitation |
| Complexity | Recorded scalar; definition absent | Supplied scalar; no calculator | Definition unknown | Preserve provenance; prevent silent zero substitution |
| ML aggregation | Supplied aggregate; formula unspecified | Requires explicit aggregate/probability | Historical aggregation unknown | Do not derive vectors |
| Static evidence | Profile findings | Explicit severity/count only | Partly verified | Do not import Slither as S3-Guard evidence |
| Historical results | Saved v4 summary | New tests/dashboard only | Not reproducible | Keep historical tables archival |
| Latency | 350-record timing boundary | Per-operation/decision fields | Not comparable | Do not compare numerical latency |

## 16. Viva Questions and Scientifically Defensible Answers

**Did Stage 2 prove contracts safe?** No. It produced evidence-conditioned deployment recommendations; local completion concerns only attempted operations.

**Is Deployment Score a vulnerability probability?** No. It is `R2=100-S2`, a policy quantity, distinct from Stage-1 probabilities and archived R1.

**Why can compilation failure lead to REVIEW or REJECT?** That mapping is a policy decision; failures are feasibility outcomes, not vulnerability labels.

**Did Slither supply Stage-2 static features?** No verified evidence supports that. Slither is a separate baseline/ablation tool.

**What is complexity?** In surviving evidence it is a recorded input; neither Chapter 8 nor current code proves LOC, cyclomatic complexity, or another derived metric.

**Can the current code reproduce Table 8.3?** No. It can demonstrate a new traceable workflow but lacks original v4 configuration and defensible reference labels.

## 17. Recommended Corrections

1. Do not change historical tables. Add reconstruction provenance to all new dashboard exports.
2. Correct the dashboard/data model so missing complexity is represented as missing, not score input zero; retain the existing warning until a separately reviewed implementation change.
3. Label static evidence with source/provenance and prevent baseline Slither output from being presented as S3-Guard rule evidence.
4. Add a dashboard explanation that default probes are ABI-derived `view`/`pure` no-argument calls, not the recovered historical fixed sequence.
5. Keep only `balanced-reconstruction-v1` selectable until the five historical profiles and parameter sets are recovered.
6. Do not compute false-block or safety classification metrics from the contradictory archive labels.

## 18. Unresolved Questions and Missing Evidence

* Original `mediator.py`, `evaluate_dynamic_stage.py`, successful historical `SolidiFI.json`, v4 policy profile configuration, probe manifest, and contract-level detail output are absent.
* Historical ML aggregation/calibration is absent.
* Historical complexity definition and provenance are absent.
* `delta_HM` historical value/activation definition is absent.
* Historical Ganache configuration, Quart concurrency, and timing boundary are absent.
* The 343/7 label partition conflicts with embedded all-false labels; decision-level reference labels are not recovered.

## Five discrepancies to resolve before viva

1. The historical v4 policy profiles and thresholds are unrecovered; current 68/50 is a reconstruction choice.
2. Complexity is undefined historically and silently becomes zero in current score calculations when missing.
3. Historical false-block values conflict with retained notebook output and lack an independently defensible safe-reference population.
4. The current default probe sequence omits fallback/receive and restricts automatic calls more narrowly than Table 8.1.
5. The historical mediator/runtime sources, exact Ganache environment, and timing boundary are missing, so historical latency and result reproduction cannot be claimed.
