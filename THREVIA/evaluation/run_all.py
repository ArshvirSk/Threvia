"""Run every evaluation job and write ``artifacts/eval/*.json``.

    python -m evaluation.run_all

The dashboard reads only these artifacts (plus the existing benchmark and risk
artifacts). Run after ``make pipeline``, ``make risk`` and the simulator so the
scores, event rates and labels exist.
"""
from __future__ import annotations

import time

from evaluation import (calibration, classifier_metrics, complementarity,
                        forecast, incidents, lead_time, leave_one_out,
                        threshold_curve)
from evaluation.common import load_events, load_scores


def _communities() -> dict:
    frame = load_scores()
    if frame is None or "community_id" not in frame.columns:
        return {}
    latest = frame.sort_values("window_start").groupby("host").tail(1)
    return {str(row.host): int(row.community_id) for row in latest.itertuples()}


def main():
    started = time.time()
    records, events = None, None

    print("eval: classifier metrics")
    classifier_metrics.write()

    print("eval: leave-one-attack-class-out")
    leave_one_out.write()

    print("eval: early-warning lead time")
    lead_time.write()

    print("eval: risk forecasting (5/10/15 min)")
    forecast.write()

    print("eval: detector complementarity")
    complementarity.write()

    print("eval: DGIM threshold curve")
    threshold_curve.write()

    print("eval: risk calibration and alert budget")
    calibration.write()

    print("eval: incident grouping")
    incidents.write(communities=_communities())

    print(f"eval artifacts written in {time.time() - started:.1f}s")


if __name__ == "__main__":
    main()
