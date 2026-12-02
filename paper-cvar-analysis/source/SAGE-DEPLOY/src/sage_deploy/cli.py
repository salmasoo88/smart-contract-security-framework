import argparse
import json

from .pipeline import evaluate_contract
from .types import ContractFeatures, ObjectiveWeights, PolicyConstraints


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SAGE-Deploy evaluation")
    parser.add_argument("--input", required=True, help="Path to input JSON")
    args = parser.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        payload = json.load(f)

    features = ContractFeatures(**payload["features"])
    weights = ObjectiveWeights(**payload.get("weights", {}))
    constraints = PolicyConstraints(**payload.get("constraints", {}))

    result = evaluate_contract(
        features=features,
        weights=weights,
        constraints=constraints,
        p_exploit_baseline=payload["p_exploit_baseline"],
        p_exploit_mediated=payload["p_exploit_mediated"],
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
