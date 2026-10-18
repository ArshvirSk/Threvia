"""Reliability of the learned risk score and an alert-budget curve.

Both views use the held-out Friday test windows only (train Mon-Wed, validate
Thursday). nothing is refit here: this module reads ``risk/scores.parquet`` and
describes how the score behaves when it is used as a probability.

Reliability bins are fixed score ranges, not ten equal-count bins. The score
has a large mass at exactly 0, so equal-count bins collapse to a handful of
unstable groups; fixed ranges keep the low end readable and merge the sparse
high-risk tail into wider bins.

The alert budget treats a threshold crossing per host as one alert. That is the
same rising-edge rule the Alerts page uses. Expected alerts/day is the number of
those crossings on the single Friday test day, so it is a measured daily count,
not a scaled projection.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from common.io_utils import write_artifact
from evaluation.common import (TARGET_FALSE_ALARM_RATE, WINDOW_MINUTES,
                               load_scores)

CALIBRATION_EDGES = (0.0, 0.01, 0.05, 0.10, 0.20, 0.40, 0.60, 1.0001)


def _calibration(predicted: np.ndarray, labels: np.ndarray) -> dict:
    bins = []
    for lower, upper in zip(CALIBRATION_EDGES[:-1], CALIBRATION_EDGES[1:]):
        mask = (predicted >= lower) & (predicted < upper)
        count = int(mask.sum())
        if count == 0:
            continue
        bins.append({
            "lower": round(lower, 4),
            "upper": round(upper, 4),
            "count": count,
            "mean_predicted": round(float(predicted[mask].mean()), 6),
            "observed_rate": round(float(labels[mask].mean()), 6),
        })
    gaps = np.asarray([abs(row["observed_rate"] - row["mean_predicted"]) for row in bins])
    counts = np.asarray([row["count"] for row in bins], dtype=float)
    ece = float((gaps * counts).sum() / counts.sum()) if counts.sum() else None
    brier = float(np.mean((predicted - labels) ** 2))
    base_rate = float(labels.mean())
    base_brier = float(np.mean((base_rate - labels) ** 2))
    return {
        "bins": bins,
        "ece": round(ece, 6) if ece is not None else None,
        "brier_score": round(brier, 6),
        "base_brier": round(base_brier, 6),
        "brier_skill_score": round(1.0 - brier / base_brier, 6) if base_brier else None,
        "base_rate": round(base_rate, 6),
    }


def _budget(test: pd.DataFrame, frame: pd.DataFrame, threshold: float) -> dict:
    flagged = test["risk"] >= threshold
    previous = frame.groupby("host")["risk"].shift(1)
    edges = flagged & (previous.isna() | (previous < threshold))
    days = max(int(test["day"].nunique()) if "day" in test.columns else 1, 1)
    attacks = test["label_next"] == 1
    benign = ~attacks
    caught = int((flagged & attacks).sum())
    flagged_count = int(flagged.sum())
    return {
        "threshold": round(float(threshold), 4),
        "alerts": int(edges.sum()),
        "alerts_per_day": round(float(edges.sum()) / days, 2),
        "flagged_windows": flagged_count,
        "flagged_windows_per_day": round(flagged_count / days, 2),
        "window_precision": round(caught / flagged_count, 6) if flagged_count else None,
        "window_recall": round(caught / int(attacks.sum()), 6) if attacks.any() else None,
        "benign_window_false_alarm_rate": round(
            float((flagged & benign).sum() / int(benign.sum())), 6
        ) if benign.any() else None,
    }


def run(frame: pd.DataFrame | None = None) -> dict:
    frame = load_scores() if frame is None else frame
    if frame is None or frame.empty:
        raise SystemExit("artifacts/risk/scores.parquet missing; run `python -m risk.train`")

    frame = frame.copy()
    frame["window_start"] = pd.to_datetime(frame["window_start"])
    frame = frame.sort_values(["host", "window_start"]).reset_index(drop=True)
    test = frame[frame["split"] == "test"].copy()
    if test.empty:
        raise SystemExit("No Friday test rows in scores.parquet")

    predicted = test["risk"].to_numpy(dtype=float) / 100.0
    labels = test["label_next"].to_numpy(dtype=int)
    calibration = _calibration(predicted, labels)

    validation_benign = frame[(frame["split"] == "val") & (frame["label_next"] == 0)]
    if validation_benign.empty:
        raise SystemExit("No Thursday validation benign rows to set the default threshold")
    default_threshold = float(
        validation_benign["risk"].quantile(1.0 - TARGET_FALSE_ALARM_RATE)
    )

    thresholds = sorted({
        1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0,
        *range(12, 101, 2),
        round(default_threshold, 4),
    })
    budget = [_budget(test, frame, threshold) for threshold in thresholds]
    operating = min(budget, key=lambda row: abs(row["threshold"] - default_threshold))

    return {
        "split": "Friday test (2017-07-07); no random split",
        "window_minutes": WINDOW_MINUTES,
        "windows": int(len(test)),
        "hosts": int(test["host"].nunique()),
        "positive_windows": int(labels.sum()),
        "positive_rate": round(float(labels.mean()), 6),
        "calibration_definition": (
            "fixed risk bins on Friday test host-windows; mean predicted risk "
            "versus the share whose next window is attacked"
        ),
        "budget_definition": (
            "rising edge per host (risk >= threshold and previous window below it); "
            "alerts/day is the measured count on the single Friday test day, not a scaled projection"
        ),
        "default_threshold": round(default_threshold, 4),
        "default_target_false_alarm_rate": TARGET_FALSE_ALARM_RATE,
        "operating_point": operating,
        "calibration": calibration,
        "budget": budget,
    }


def write(frame: pd.DataFrame | None = None) -> dict:
    payload = run(frame)
    write_artifact("eval/calibration.json", payload,
                   generator="evaluation.calibration",
                   params={"default_threshold": payload["default_threshold"],
                           "window_minutes": payload["window_minutes"]},
                   rows=payload["windows"])
    return payload


if __name__ == "__main__":
    payload = write()
    print(payload["calibration"])
    print(payload["operating_point"])
