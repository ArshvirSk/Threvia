"""Early-warning lead time at a fixed benign false-alarm rate.

The reported operating point is calibrated on **Thursday validation** benign
host-windows only: the score that leaves 5% of them above it. Friday test is
never used to choose the threshold, so ``test_false_alarm_rate`` is the realised
rate at that threshold, not a target that was fitted on the test set.

For completeness the artifact also carries an *oracle* operating point: the
threshold that would give exactly 5% false alarms on Friday benign windows.
That number is explicitly labelled oracle, because choosing a threshold on the
evaluation day is not something a deployed detector can do.

For every host attacked on Friday, the lead time is counted from the first test
window at or before the attack label where the score crossed the threshold.
A host that never crosses before its first attack stays in the denominator as
undetected, which is what keeps the median honest.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from common.io_utils import write_artifact
from evaluation.common import TARGET_FALSE_ALARM_RATE, WINDOW_MINUTES, load_scores


def _evaluate(test: pd.DataFrame, attacked: pd.DataFrame, threshold: float) -> dict:
    rows = []
    for host, group in attacked.groupby("host"):
        group = group.sort_values("window_start")
        first_attack = group.iloc[0]
        attack_idx = int(first_attack["window_idx"])
        history = test[(test["host"] == host) & (test["window_idx"] <= attack_idx)] \
            .sort_values("window_start")
        crossings = history[history["risk"] >= threshold]
        if len(crossings):
            crossing = crossings.iloc[0]
            lead_windows = attack_idx + 1 - int(crossing["window_idx"])
            crossing_window = crossing["window_start"]
            crossing_risk = float(crossing["risk"])
        else:
            lead_windows = None
            crossing_window = None
            crossing_risk = None
        rows.append({
            "host": host,
            "first_attack_window": first_attack["window_start"].isoformat(),
            "first_attack_idx": attack_idx,
            "first_crossing_window": crossing_window.isoformat()
            if crossing_window is not None else None,
            "lead_windows": lead_windows,
            "lead_minutes": lead_windows * WINDOW_MINUTES if lead_windows else None,
            "risk_at_crossing": round(crossing_risk, 4) if crossing_risk is not None else None,
            "detected_before_attack": lead_windows is not None,
        })

    detected = [row["lead_windows"] for row in rows if row["lead_windows"] is not None]
    distribution = {}
    for value in detected:
        bucket = str(value) if value <= 10 else ">10"
        distribution[bucket] = distribution.get(bucket, 0) + 1
    distribution["undetected"] = sum(row["lead_windows"] is None for row in rows)

    summary = {
        "attacked_hosts": len(rows),
        "detected_before_attack": len(detected),
        "undetected": len(rows) - len(detected),
        "median_lead_windows": round(float(np.median(detected)), 3) if detected else None,
        "median_lead_minutes": round(float(np.median(detected)) * WINDOW_MINUTES, 2)
        if detected else None,
        "mean_lead_windows": round(float(np.mean(detected)), 3) if detected else None,
        "max_lead_windows": int(max(detected)) if detected else None,
    }
    return {"rows": rows, "summary": summary, "distribution": distribution}


def run(frame: pd.DataFrame | None = None) -> dict:
    frame = load_scores() if frame is None else frame
    if frame is None or frame.empty:
        raise SystemExit("artifacts/risk/scores.parquet missing; run `python -m risk.train`")

    frame = frame.copy()
    frame["window_start"] = pd.to_datetime(frame["window_start"])
    val_benign = frame[(frame["split"] == "val") & (frame["label_next"] == 0)]
    if val_benign.empty:
        raise SystemExit("No validation benign rows to calibrate the threshold")
    threshold = float(val_benign["risk"].quantile(1.0 - TARGET_FALSE_ALARM_RATE))

    test = frame[frame["split"] == "test"].sort_values(["host", "window_start"])
    test_benign = test[test["label_next"] == 0]
    if test_benign.empty:
        raise SystemExit("No Friday benign rows to measure the realised false-alarm rate")
    actual_false_alarm = float((test_benign["risk"] >= threshold).mean())

    attacked = test[test["label_next"] == 1]
    primary = _evaluate(test, attacked, threshold)

    # Oracle reference only: a threshold fitted on the evaluation day itself.
    oracle_threshold = float(test_benign["risk"].quantile(1.0 - TARGET_FALSE_ALARM_RATE))
    oracle = _evaluate(test, attacked, oracle_threshold)

    return {
        "window_minutes": WINDOW_MINUTES,
        "threshold": round(threshold, 4),
        "threshold_units": "risk percent",
        "threshold_source": "Thursday validation benign host-windows at the 95th percentile (no test leakage)",
        "target_false_alarm_rate": TARGET_FALSE_ALARM_RATE,
        "test_false_alarm_rate": round(actual_false_alarm, 6),
        "test_benign_windows": int(len(test_benign)),
        "definition": "lead_windows = attack_label_window + 1 - first_crossing_window; a crossing on the attack-label window is 1 window (5 min) of warning",
        "summary": primary["summary"],
        "distribution": primary["distribution"],
        "hosts": primary["rows"],
        "split": "train Mon-Wed; threshold on Thu validation; reported on Fri test",
        "oracle": {
            "note": "reference only: threshold fitted on Friday benign windows, which a deployed detector cannot do",
            "threshold": round(oracle_threshold, 4),
            "test_false_alarm_rate": round(
                float((test_benign["risk"] >= oracle_threshold).mean()), 6
            ),
            "summary": oracle["summary"],
            "distribution": oracle["distribution"],
            "hosts": oracle["rows"],
        },
    }


def write(frame: pd.DataFrame | None = None) -> dict:
    payload = run(frame)
    write_artifact("eval/lead_time.json", payload,
                   generator="evaluation.lead_time",
                   params={"target_false_alarm_rate": payload["target_false_alarm_rate"],
                           "window_minutes": payload["window_minutes"]},
                   rows=payload["summary"]["attacked_hosts"])
    return payload


if __name__ == "__main__":
    payload = write()
    print(payload["summary"])
