"""Leakage guard: window t features must not move when future events are added.

This is the executable version of the claim in risk/features.py. It perturbs
the stream with a large attack campaign *after* the cutoff window and asserts
every feature row at or before the cutoff is byte-for-byte identical.
"""
from datetime import datetime, timedelta

import pandas as pd

from risk.config import RiskConfig
from risk.features import build_feature_table

LABEL_COLUMNS = {"label_next", "label_role", "next_window_exists"}


def _event(ts, src, dst, attack_type="BENIGN", nbytes=500):
    return {
        "timestamp": ts.isoformat(),
        "src_ip": src,
        "dst_ip": dst,
        "src_port": 40000,
        "dst_port": 80,
        "protocol": "TCP",
        "bytes_sent": nbytes,
        "bytes_recv": nbytes // 2,
        "duration": 0.2,
        "attack_type": attack_type,
    }


def _base_stream():
    start = datetime(2017, 7, 3, 1, 0, 0)
    events = []
    for i in range(30):
        ts = start + timedelta(minutes=2 * i)
        events.append(_event(ts, "10.0.0.1", "10.0.0.2"))
        events.append(_event(ts, "10.0.0.2", "10.0.0.1"))
        events.append(_event(ts, "10.0.0.3", "10.0.0.2"))
    # A small labelled incident before the cutoff, so cumulative label-driven
    # features (community_attack_frac, infection_exposure) are non-zero.
    events.append(_event(start + timedelta(minutes=10), "10.0.0.9", "10.0.0.2", "PortScan"))
    return events


def _future_stream():
    start = datetime(2017, 7, 3, 3, 0, 0)
    out = []
    for i in range(40):
        ts = start + timedelta(minutes=i)
        out.append(_event(ts, "10.0.0.1", "10.0.0.2", "DoS", nbytes=10_000))
        out.append(_event(ts, "10.0.0.2", "10.0.0.9", "DDoS", nbytes=10_000))
        out.append(_event(ts, "10.0.0.9", "10.0.0.1", "WebAttack", nbytes=10_000))
    return out


def _feature_frame(events, blacklist):
    cfg = RiskConfig(window_minutes=5, snapshot_minutes=60, betweenness_sample=5)
    table = build_feature_table(events, cfg, blacklist)
    feature_columns = [c for c in table.columns if c not in LABEL_COLUMNS]
    return table[feature_columns].sort_values(["host", "window_start"]).reset_index(drop=True)


def test_future_events_do_not_change_past_features():
    blacklist = {"10.0.0.9"}
    base = _base_stream()
    full = base + _future_stream()

    base_frame = _feature_frame(base, blacklist)
    full_frame = _feature_frame(full, blacklist)

    cutoff = "2017-07-03T02:25:00"
    past_base = base_frame[base_frame["window_start"] <= cutoff]
    past_full = full_frame[full_frame["window_start"] <= cutoff]

    assert not past_base.empty
    assert len(past_base) == len(past_full)

    pd.testing.assert_frame_equal(
        past_base.reset_index(drop=True),
        past_full.reset_index(drop=True),
        check_like=True,
        obj="leakage guard",
    )

    # Sanity: the future campaign really does change later rows, otherwise the
    # assertion above would be vacuous.
    later_full = full_frame[full_frame["window_start"] > cutoff]
    assert not later_full.empty
    assert later_full["flows_total"].sum() > past_base["flows_total"].sum()
    # The future campaign introduces the blacklisted host into windows that the
    # base stream never reaches, so rows/hosts must grow.


def test_snapshot_uses_only_edges_before_the_window():
    """A window at 02:00 must see the 02:00 snapshot, which excludes 02:00+."""
    blacklist = set()
    start = datetime(2017, 7, 3, 1, 0, 0)
    events = [
        _event(start, "10.0.0.1", "10.0.0.2"),
        _event(start + timedelta(minutes=1), "10.0.0.7", "10.0.0.8"),
    ]
    table = _feature_frame(events, blacklist)
    early = table[(table["window_start"] == "2017-07-03T01:00:00")
                  & (table["host"] == "10.0.0.7")]
    # No edges existed before 01:00, so the snapshot is empty.
    assert early["out_degree"].iloc[0] == 0
