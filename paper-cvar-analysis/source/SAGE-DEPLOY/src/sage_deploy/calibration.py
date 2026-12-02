import math
import random
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class CalibrationSplit:
    train: List[Tuple[float, int]]
    val: List[Tuple[float, int]]
    test: List[Tuple[float, int]]


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _proxy_probability_from_risk(risk: float) -> float:
    return _clamp01(max(0.01, min(0.99, risk * 4.0)))


def _quantile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    sorted_values = sorted(float(v) for v in values)
    idx = int(round(q * (len(sorted_values) - 1)))
    idx = max(0, min(len(sorted_values) - 1, idx))
    return float(sorted_values[idx])


def _brier_score(pred: Sequence[float], target: Sequence[int]) -> float:
    if not pred:
        return 0.0
    return float(sum((float(p) - float(y)) ** 2 for p, y in zip(pred, target)) / len(pred))


def _ece_score(pred: Sequence[float], target: Sequence[int], bins: int = 10) -> float:
    if not pred:
        return 0.0
    n = len(pred)
    ece = 0.0
    for b in range(bins):
        low = b / float(bins)
        high = (b + 1) / float(bins)
        idx = [i for i, p in enumerate(pred) if (low <= p < high) or (b == bins - 1 and p == 1.0)]
        if not idx:
            continue
        conf = sum(pred[i] for i in idx) / len(idx)
        acc = sum(target[i] for i in idx) / len(idx)
        ece += (len(idx) / n) * abs(acc - conf)
    return float(ece)


def _auc_score(pred: Sequence[float], target: Sequence[int]) -> Optional[float]:
    # Mann-Whitney U statistic implementation.
    pairs = [(float(p), int(y)) for p, y in zip(pred, target)]
    pos = sum(1 for _, y in pairs if y == 1)
    neg = sum(1 for _, y in pairs if y == 0)
    if pos == 0 or neg == 0:
        return None

    sorted_pairs = sorted(enumerate(pairs), key=lambda x: x[1][0])
    ranks = [0.0] * len(sorted_pairs)
    i = 0
    while i < len(sorted_pairs):
        j = i + 1
        while j < len(sorted_pairs) and sorted_pairs[j][1][0] == sorted_pairs[i][1][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = avg_rank
        i = j

    rank_sum_pos = 0.0
    for rank, (_, (_, y)) in zip(ranks, sorted_pairs):
        if y == 1:
            rank_sum_pos += rank

    auc = (rank_sum_pos - (pos * (pos + 1) / 2.0)) / (pos * neg)
    return float(max(0.0, min(1.0, auc)))


def _split_pairs(
    pairs: Sequence[Tuple[float, int]],
    seed: int,
    train_ratio: float,
    val_ratio: float,
) -> CalibrationSplit:
    shuffled = list(pairs)
    random.Random(seed).shuffle(shuffled)

    n = len(shuffled)
    n_train = int(math.floor(n * train_ratio))
    n_val = int(math.floor(n * val_ratio))

    train = shuffled[:n_train]
    val = shuffled[n_train : n_train + n_val]
    test = shuffled[n_train + n_val :]

    if not train and shuffled:
        train = shuffled[: max(1, len(shuffled) // 2)]
        rest = shuffled[len(train) :]
        midpoint = len(rest) // 2
        val = rest[:midpoint]
        test = rest[midpoint:]

    return CalibrationSplit(train=train, val=val, test=test)


def _fit_binned_monotonic_calibrator(
    pairs: Sequence[Tuple[float, int]],
    n_bins: int = 25,
    min_bin_size: int = 30,
) -> Dict[str, Any]:
    if not pairs:
        raise ValueError("Cannot fit calibrator on empty data")

    sorted_pairs = sorted((float(r), int(y)) for r, y in pairs)
    n = len(sorted_pairs)
    target_bins = max(2, min(n_bins, n))
    bin_size = max(min_bin_size, int(math.ceil(n / float(target_bins))))

    buckets: List[Dict[str, float]] = []
    start = 0
    while start < n:
        end = min(start + bin_size, n)
        chunk = sorted_pairs[start:end]
        weights = float(len(chunk))
        x_mean = sum(x for x, _ in chunk) / weights
        y_mean = sum(y for _, y in chunk) / weights
        buckets.append({"x": float(x_mean), "y": float(y_mean), "w": weights})
        start = end

    # Pool Adjacent Violators Algorithm for isotonic monotonicity.
    i = 0
    while i < len(buckets) - 1:
        if buckets[i]["y"] <= buckets[i + 1]["y"]:
            i += 1
            continue

        total_w = buckets[i]["w"] + buckets[i + 1]["w"]
        merged = {
            "x": (buckets[i]["x"] * buckets[i]["w"] + buckets[i + 1]["x"] * buckets[i + 1]["w"]) / total_w,
            "y": (buckets[i]["y"] * buckets[i]["w"] + buckets[i + 1]["y"] * buckets[i + 1]["w"]) / total_w,
            "w": total_w,
        }
        buckets[i : i + 2] = [merged]
        if i > 0:
            i -= 1

    # Ensure strict x monotonicity for interpolation stability.
    for j in range(1, len(buckets)):
        if buckets[j]["x"] <= buckets[j - 1]["x"]:
            buckets[j]["x"] = buckets[j - 1]["x"] + 1e-9

    return {
        "method": "monotonic_bin_pava_v1",
        "knots": [{"risk": b["x"], "probability": _clamp01(b["y"])} for b in buckets],
        "train_size": len(sorted_pairs),
    }


def predict_calibrated_probability(risk: float, calibrator: Dict[str, Any]) -> float:
    knots = calibrator.get("knots") if isinstance(calibrator, dict) else None
    if not isinstance(knots, list) or not knots:
        return _proxy_probability_from_risk(risk)

    x = float(risk)
    first = knots[0]
    last = knots[-1]
    if x <= float(first["risk"]):
        return _clamp01(float(first["probability"]))
    if x >= float(last["risk"]):
        return _clamp01(float(last["probability"]))

    for i in range(1, len(knots)):
        left = knots[i - 1]
        right = knots[i]
        x0 = float(left["risk"])
        x1 = float(right["risk"])
        if x0 <= x <= x1:
            if abs(x1 - x0) < 1e-12:
                return _clamp01(float(left["probability"]))
            y0 = float(left["probability"])
            y1 = float(right["probability"])
            t = (x - x0) / (x1 - x0)
            return _clamp01(y0 + t * (y1 - y0))

    return _clamp01(float(last["probability"]))


def _evaluate_pairs(pairs: Sequence[Tuple[float, int]], calibrator: Dict[str, Any]) -> Dict[str, Any]:
    if not pairs:
        return {
            "count": 0,
            "proxy": {"brier": 0.0, "ece": 0.0, "auc": None},
            "calibrated": {"brier": 0.0, "ece": 0.0, "auc": None},
            "calibration_uncertainty": {"mae": 0.0, "p90_abs_error": 0.0, "p95_abs_error": 0.0},
        }

    risk_values = [float(r) for r, _ in pairs]
    y_true = [int(y) for _, y in pairs]

    pred_proxy = [_proxy_probability_from_risk(r) for r in risk_values]
    pred_cal = [predict_calibrated_probability(r, calibrator) for r in risk_values]
    abs_errors = [abs(float(p) - float(y)) for p, y in zip(pred_cal, y_true)]

    return {
        "count": len(pairs),
        "proxy": {
            "brier": _brier_score(pred_proxy, y_true),
            "ece": _ece_score(pred_proxy, y_true),
            "auc": _auc_score(pred_proxy, y_true),
        },
        "calibrated": {
            "brier": _brier_score(pred_cal, y_true),
            "ece": _ece_score(pred_cal, y_true),
            "auc": _auc_score(pred_cal, y_true),
        },
        "calibration_uncertainty": {
            "mae": float(sum(abs_errors) / len(abs_errors)),
            "p90_abs_error": _quantile(abs_errors, 0.90),
            "p95_abs_error": _quantile(abs_errors, 0.95),
        },
    }


def fit_risk_calibrator(
    rows: Sequence[Dict[str, Any]],
    seed: int = 42,
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
    n_bins: int = 25,
    min_bin_size: int = 30,
    include_all_structural: bool = False,
) -> Dict[str, Any]:
    ml_pairs: List[Tuple[float, int]] = []
    for row in rows:
        # The paper's recalibrated SmartBugs run fits the structural risk score
        # against labels for every row. Older runs may instead restrict fitting
        # to records with an optional ML JSON match.
        if not include_all_structural and int(row.get("has_ml", 0)) != 1:
            continue
        risk = float(row.get("risk", 0.0))
        label = 1 if int(row.get("vulnerabilities", 0)) > 0 else 0
        ml_pairs.append((risk, label))

    if len(ml_pairs) < 50:
        # Fallback: identity-ish proxy when ML supervision is too small.
        return {
            "method": "fallback_proxy",
            "knots": [
                {"risk": 0.0, "probability": 0.01},
                {"risk": 0.25, "probability": 0.99},
            ],
            "train_size": len(ml_pairs),
            "uncertainty_margin": 0.20,
            "split_metrics": {
                "train": {"count": 0, "proxy": {}, "calibrated": {}, "calibration_uncertainty": {}},
                "val": {"count": 0, "proxy": {}, "calibrated": {}, "calibration_uncertainty": {}},
                "test": {"count": 0, "proxy": {}, "calibrated": {}, "calibration_uncertainty": {}},
            },
        }

    split = _split_pairs(ml_pairs, seed=seed, train_ratio=train_ratio, val_ratio=val_ratio)
    calibrator = _fit_binned_monotonic_calibrator(
        split.train,
        n_bins=n_bins,
        min_bin_size=min_bin_size,
    )

    split_metrics = {
        "train": _evaluate_pairs(split.train, calibrator),
        "val": _evaluate_pairs(split.val, calibrator),
        "test": _evaluate_pairs(split.test, calibrator),
    }
    calibrator["split_metrics"] = split_metrics

    # Use validation 95th-percentile calibration error as a conservative global uncertainty margin.
    val_unc = split_metrics.get("val", {}).get("calibration_uncertainty", {})
    margin = float(val_unc.get("p95_abs_error", 0.20) or 0.20)
    margin = max(0.02, min(0.45, margin))

    calibrator["uncertainty_margin"] = margin
    calibrator["ml_pair_count"] = len(ml_pairs)
    calibrator["seed"] = int(seed)
    return calibrator


def apply_risk_calibration(
    rows: Sequence[Dict[str, Any]],
    calibrator: Dict[str, Any],
    keep_ml_as_final: bool = True,
) -> List[Dict[str, Any]]:
    out_rows: List[Dict[str, Any]] = []
    uncertainty_margin = float(calibrator.get("uncertainty_margin", 0.20) or 0.20)
    uncertainty_margin = max(0.02, min(0.45, uncertainty_margin))

    for row in rows:
        cloned = dict(row)
        risk = float(cloned.get("risk", 0.0))
        calibrated = predict_calibrated_probability(risk, calibrator)
        cloned["p_exploit_calibrated"] = round(calibrated, 6)

        has_ml = int(cloned.get("has_ml", 0)) == 1
        if keep_ml_as_final and has_ml:
            final_prob = float(cloned.get("p_exploit", calibrated))
            cloned["p_exploit_final_source"] = "ml"
        else:
            final_prob = calibrated
            cloned["p_exploit_final_source"] = "calibrated_risk"

        final_prob = _clamp01(final_prob)
        p_low = _clamp01(final_prob - uncertainty_margin)
        p_high = _clamp01(final_prob + uncertainty_margin)

        cloned["p_exploit_final"] = round(final_prob, 6)
        cloned["p_exploit_lower"] = round(p_low, 6)
        cloned["p_exploit_upper"] = round(p_high, 6)
        cloned["p_exploit_uncertainty_margin"] = round(uncertainty_margin, 6)
        out_rows.append(cloned)
    return out_rows
