import numpy as np
import pandas as pd

from evaluation.calibration import run as calibration_run
from evaluation.incidents import group_incidents, severity_for
from evaluation.lead_time import run as lead_time_run
from evaluation.threshold_curve import run as curve_run


def _alert(host, time, rate, severity="LOW", community=0):
    return {
        "src_ip": host,
        "community": community,
        "time": time,
        "rate": rate,
        "severity": severity,
        "attack_type": "DoS",
        "dst_ip": "192.168.10.50",
    }


def test_incidents_merge_by_source_or_community_within_the_gap():
    alerts = [
        _alert("10.0.0.1", "2017-07-07T01:00:00", 20),
        _alert("10.0.0.1", "2017-07-07T01:10:00", 30, "HIGH"),
        _alert("10.0.0.1", "2017-07-07T02:00:00", 40, "CRITICAL"),
        _alert("10.0.0.2", "2017-07-07T01:05:00", 15),
        _alert("10.0.0.3", "2017-07-07T01:06:00", 12, "LOW", community=1),
    ]
    incidents = group_incidents(alerts, gap_minutes=15)
    # 10.0.0.2 shares community 0 and is 5 minutes from 10.0.0.1, so it joins.
    # The 02:00 alert is beyond the 15-minute gap; 10.0.0.3 is in community 1.
    assert len(incidents) == 3
    merged = max(incidents, key=lambda row: row["alert_count"])
    assert merged["alert_count"] == 3
    assert merged["sources"] == ["10.0.0.1", "10.0.0.2"]
    assert merged["max_severity"] == "HIGH"
    assert merged["stage"] == "Impact"


def test_severity_uses_global_peak_and_host_baseline():
    baseline = {"known_bad": True, "p90": 5.0, "p99": 100.0}
    assert severity_for(200, baseline, global_p90=50, global_p99=150) == "CRITICAL"
    assert severity_for(60, baseline, global_p90=50, global_p99=150) == "HIGH"
    assert severity_for(10, baseline, global_p90=50, global_p99=150) == "MEDIUM"
    assert severity_for(4, baseline, global_p90=50, global_p99=150) == "LOW"


def test_threshold_curve_operating_point_is_computed_from_labels():
    events = [
        {"attack_rate": 12, "attack_type": "DoS"},
        {"attack_rate": 12, "attack_type": "BENIGN"},
        {"attack_rate": 4, "attack_type": "BENIGN"},
        {"attack_rate": 4, "attack_type": "DoS"},
    ]
    payload = curve_run(events)
    operating = payload["operating_point"]
    assert operating["threshold"] == 10
    assert operating["true_positives"] == 1
    assert operating["false_positives"] == 1
    assert operating["precision"] == 0.5
    assert operating["recall"] == 0.5


def test_calibration_and_budget_are_computed_from_test_scores():
    rows = []
    for idx in range(20):
        rows.append({
            "host": "v", "window_start": pd.Timestamp("2017-07-06T01:00:00")
            + pd.Timedelta(minutes=5 * idx), "split": "val", "risk": 0.0,
            "label_next": 0, "day": "2017-07-06",
        })
    for idx in range(10):
        rows.append({
            "host": "a", "window_start": pd.Timestamp("2017-07-07T01:00:00")
            + pd.Timedelta(minutes=5 * idx), "split": "test",
            "risk": float(idx * 10), "label_next": 1 if idx >= 5 else 0,
            "day": "2017-07-07",
        })
    payload = calibration_run(pd.DataFrame(rows))
    assert payload["windows"] == 10
    assert payload["default_threshold"] == 0.0
    assert payload["calibration"]["brier_score"] is not None
    assert 0.0 <= payload["calibration"]["ece"] <= 1.0
    alerts = [row["alerts_per_day"] for row in payload["budget"]]
    assert all(left >= right for left, right in zip(alerts, alerts[1:]))
    assert payload["operating_point"]["threshold"] == 0.0


def test_lead_time_counts_the_attack_label_window_as_one_window():
    rows = []
    # A benign test host sets the 5% threshold at 2.0; the attacked host is
    # quiet until it crosses at window 3, two windows before the attack label.
    for idx in range(20):
        rows.append({"host": "b", "window_start": pd.Timestamp("2017-07-07T01:00:00")
                     + pd.Timedelta(minutes=5 * idx), "window_idx": idx,
                     "split": "test", "risk": 2.0, "label_next": 0})
    for idx in range(20):
        rows.append({"host": "t", "window_start": pd.Timestamp("2017-07-07T01:00:00")
                     + pd.Timedelta(minutes=5 * idx), "window_idx": idx,
                     "split": "test", "risk": 10.0 if idx == 3 else 0.0,
                     "label_next": 1 if idx == 4 else 0})
    rows.append({"host": "v", "window_start": pd.Timestamp("2017-07-06T01:00:00"),
                 "window_idx": 0, "split": "val", "risk": 5.0, "label_next": 0})
    payload = lead_time_run(pd.DataFrame(rows))
    host = payload["hosts"][0]
    assert host["lead_windows"] == 2  # crossing 2 windows before the attack label
    assert host["detected_before_attack"] is True
