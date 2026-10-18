import numpy as np
import pandas as pd

from risk.metrics import (average_precision, calibration_table, evaluate,
                          precision_recall_at_k, roc_auc)


def test_precision_at_k_is_computed_within_each_window():
    windows = ["w1", "w1", "w1", "w1", "w2", "w2", "w2", "w2"]
    labels = [1, 0, 0, 0, 0, 0, 1, 0]
    scores = [0.9, 0.8, 0.1, 0.0, 0.9, 0.0, 0.1, 0.2]
    result = precision_recall_at_k(windows, labels, scores, k_values=(1, 2))
    # w1: top1 = positive -> P@1 = 1; w2: top1 wrong -> P@1 = 0
    assert result["precision@1"] == 0.5
    # w1 top2 = [1, 0] -> 0.5; w2 top2 = [0, 0] -> 0.0
    assert result["precision@2"] == 0.25
    assert result["windows_without_positives"] == 0


def test_windows_without_positives_are_excluded_and_counted():
    result = precision_recall_at_k(
        ["w1", "w1", "w2", "w2"], [1, 1, 0, 0], [0.4, 0.5, 0.1, 0.2], k_values=(5,)
    )
    assert result["precision@5"] == 1.0
    assert result["windows_without_positives"] == 1
    assert result["windows_with_positives"] == 1


def test_roc_auc_perfect_and_inverted():
    assert roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]) == 1.0
    assert roc_auc([0, 0, 1, 1], [0.9, 0.8, 0.2, 0.1]) == 0.0


def test_roc_auc_handles_ties():
    # All scores equal -> AUC 0.5
    assert roc_auc([0, 1, 0, 1], [0.3, 0.3, 0.3, 0.3]) == 0.5


def test_average_precision_matches_hand_calculation():
    # ranked labels: 1, 0, 1 -> precision 1, .5, .667; AP = (1 + .667)/2
    assert average_precision([1, 0, 1], [0.9, 0.8, 0.7]) == 0.8333


def test_calibration_and_brier_are_finite():
    table = calibration_table([0, 0, 1, 1], [0.05, 0.45, 0.55, 0.95], bins=5)
    assert sum(row["count"] for row in table) == 4
    assert all(0 <= row["observed"] <= 1 for row in table)
    result = evaluate([0, 1], [0.2, 0.8], ["w", "w"], k_values=(1,))
    assert result["brier"] == 0.04


def test_labels_mark_only_attacks_in_the_immediately_following_window():
    from risk.labels import add_next_window_labels

    rows = []
    # host A active in windows 0-3, attacked in window 2
    for idx in range(4):
        rows.append({
            "host": "A", "window_idx": idx, "window_start": f"2017-07-03T01:0{idx}:00",
            "attack_flows_now": 1 if idx == 2 else 0,
            "attack_as_src_now": 0,
            "attack_as_dst_now": 1 if idx == 2 else 0,
        })
    # host B only appears in window 0 -> absent later means label 0, not missing
    rows.append({
        "host": "B", "window_idx": 0, "window_start": "2017-07-03T01:00:00",
        "attack_flows_now": 0, "attack_as_src_now": 0, "attack_as_dst_now": 0,
    })
    labelled = add_next_window_labels(pd.DataFrame(rows))
    by_key = {(r.host, r.window_idx): r for r in labelled.itertuples()}
    assert by_key[("A", 1)].label_next == 1
    assert by_key[("A", 1)].label_role == "victim"
    assert by_key[("A", 0)].label_next == 0
    assert by_key[("B", 0)].label_next == 0
    # window 3 has no following window in the data -> dropped, not zero
    assert by_key[("A", 3)].label_next == -1


def test_labels_drop_missing_global_next_window():
    from risk.labels import add_next_window_labels

    # Windows 0 and 5 exist; 0's next slot (1) is missing globally.
    table = pd.DataFrame([
        {"host": "A", "window_idx": 0, "window_start": "2017-07-03T01:00:00",
         "attack_flows_now": 0, "attack_as_src_now": 0, "attack_as_dst_now": 0},
        {"host": "A", "window_idx": 5, "window_start": "2017-07-03T01:25:00",
         "attack_flows_now": 0, "attack_as_src_now": 0, "attack_as_dst_now": 0},
    ])
    labelled = add_next_window_labels(table)
    assert set(labelled["label_next"]) == {-1}
