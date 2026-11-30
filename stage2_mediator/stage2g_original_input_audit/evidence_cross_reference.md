# Evidence cross-reference

| Conclusion | Status | Evidence level | Evidence |
|---|---|---:|---|
| Historical evaluator accepted a JSON dataset path | CONFIRMED | 2 | Executed `codex.ipynb` command |
| Colab uploaded mediator/evaluator/JSON together | CONFIRMED | 2 | Executed upload cell in `codex.ipynb` |
| Pickles contain contract records and cached embeddings | STRONGLY SUPPORTED | 3 | Static opcode inspection only |
| Recovered JSON contains predictions, static findings, gas and risk fields | CONFIRMED | 3 | Parsed archive entries |
| Mediator consumed the recovered archive JSON | UNKNOWN | 3 | Historical `SolidiFI.json` absent |
| Mediator consumed a pickle directly | UNKNOWN | 2-3 | No invocation/source proves this |
| 343/7 is verified ground truth | CONTRADICTED | 2-3 | It matches static-finding presence rather than embedded labels |
