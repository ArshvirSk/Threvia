"""Precision/recall of the DGIM spike threshold against event labels.

The alert list and the displayed precision/recall must agree. This artifact
replays the same event stream that produced the dashboard's ``attack_rate``
and sweeps the threshold, so the Alerts page can read the operating point for
any slider value instead of estimating it.

Labels are the CICIDS flow labels: an event is positive iff its
``attack_type`` is non-BENIGN.
"""
from __future__ import annotations

import numpy as np

from common.io_utils import write_artifact
from evaluation.common import SPIKE_THRESHOLD, load_events


def _rates(events: list[dict]) -> list[float]:
    if all("attack_rate" in event for event in events):
        return [float(event.get("attack_rate") or 0.0) for event in events]

    # Fallback: replay the same decaying-window detector as the simulator.
    from datetime import datetime
    from streaming.dgim import DecayingWindow

    detector = DecayingWindow(decay_rate=0.95)
    rates = []
    for event in sorted(events, key=lambda row: row.get("timestamp", "")):
        try:
            timestamp = datetime.fromisoformat(event.get("timestamp")).timestamp()
        except (TypeError, ValueError):
            timestamp = 0.0
        attack = event.get("attack_type", "BENIGN") != "BENIGN"
        rates.append(detector.add_event(event.get("src_ip"), timestamp, is_attack=attack))
    return rates


def run(events: list[dict] | None = None) -> dict:
    events = events or load_events()
    if not events:
        raise SystemExit("No events; run `python streaming/simulator.py` first")
    rates = np.asarray(_rates(events), dtype=float)
    labels = np.asarray([event.get("attack_type", "BENIGN") != "BENIGN"
                         for event in events], dtype=bool)

    curve = []
    for threshold in range(2, 31):
        flagged = rates > threshold
        tp = int(np.sum(flagged & labels))
        fp = int(np.sum(flagged & ~labels))
        fn = int(np.sum(~flagged & labels))
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = (2 * precision * recall / (precision + recall)
              if precision is not None and recall is not None
              and precision + recall > 0 else None)
        curve.append({
            "threshold": threshold,
            "flagged_events": int(flagged.sum()),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": round(float(precision), 6) if precision is not None else None,
            "recall": round(float(recall), 6) if recall is not None else None,
            "f1": round(float(f1), 6) if f1 is not None else None,
        })

    operating = min(curve, key=lambda row: abs(row["threshold"] - SPIKE_THRESHOLD))
    return {
        "events": len(events),
        "attack_events": int(labels.sum()),
        "prevalence": round(float(labels.mean()), 6),
        "default_threshold": SPIKE_THRESHOLD,
        "operating_point": operating,
        "definition": "flagged = DGIM/decaying-window attack rate > threshold; positive = non-BENIGN flow label",
        "curve": curve,
    }


def write(events: list[dict] | None = None) -> dict:
    payload = run(events)
    write_artifact("eval/threshold_curve.json", payload,
                   generator="evaluation.threshold_curve",
                   params={"default_threshold": payload["default_threshold"]},
                   rows=len(payload["curve"]))
    return payload


if __name__ == "__main__":
    payload = write()
    print(payload["operating_point"])
