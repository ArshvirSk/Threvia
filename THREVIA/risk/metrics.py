"""Ranking metrics for windowed risk scores.

Pure functions only, so they can be unit-tested without Spark or a dataset.
Conventions:
  * every row belongs to one window; ranking is always WITHIN a window
  * windows with no positive rows contribute nothing to precision@k (they are
    counted in ``windows_without_positives`` so a model cannot look good by
    ranking empty windows)
  * k is clipped to the number of rows in the window
"""
from __future__ import annotations

from collections import defaultdict

import numpy as np


def _group_windows(windows, scores) -> dict:
    grouped = defaultdict(list)
    for window, score in zip(windows, scores):
        grouped[window].append(float(score))
    return grouped


def precision_recall_at_k(windows, labels, scores, k_values=(5, 10, 20)) -> dict:
    grouped_scores = defaultdict(list)
    grouped_labels = defaultdict(list)
    for w, y, s in zip(windows, labels, scores):
        grouped_scores[w].append(float(s))
        grouped_labels[w].append(int(y))

    result = {}
    n_windows = len(grouped_scores)
    for k in k_values:
        precisions, recalls = [], []
        skipped = 0
        for w, vals in grouped_scores.items():
            ys = np.asarray(grouped_labels[w])
            positives = int(ys.sum())
            if positives == 0:
                skipped += 1
                continue
            order = np.argsort(-np.asarray(vals), kind="stable")
            top = ys[order[: min(k, len(ys))]]
            hits = int(top.sum())
            precisions.append(hits / min(k, len(ys)))
            recalls.append(hits / positives)
        result[f"precision@{k}"] = round(float(np.mean(precisions)), 4) if precisions else None
        result[f"recall@{k}"] = round(float(np.mean(recalls)), 4) if recalls else None
    result["windows"] = n_windows
    result["windows_with_positives"] = n_windows - skipped
    result["windows_without_positives"] = skipped
    return result


def roc_auc(labels, scores):
    """Rank-based ROC-AUC (handles ties by average rank), no sklearn needed."""
    y = np.asarray(labels, dtype=int)
    s = np.asarray(scores, dtype=float)
    pos = int(y.sum())
    neg = len(y) - pos
    if pos == 0 or neg == 0:
        return None
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=float)
    sorted_s = s[order]
    i = 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and sorted_s[j + 1] == sorted_s[i]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        ranks[order[i:j + 1]] = avg_rank
        i = j + 1
    return round(float((ranks[y == 1].sum() - pos * (pos + 1) / 2.0) / (pos * neg)), 4)


def average_precision(labels, scores):
    """Area under the precision-recall curve (step-wise, like sklearn)."""
    y = np.asarray(labels, dtype=int)
    s = np.asarray(scores, dtype=float)
    if y.sum() == 0:
        return None
    order = np.argsort(-s, kind="mergesort")
    y = y[order]
    tp = np.cumsum(y)
    fp = np.cumsum(1 - y)
    precision = tp / np.maximum(tp + fp, 1e-12)
    recall = tp / y.sum()
    # trapezoid over recall, with precision constant between positives
    ap = 0.0
    prev_recall = 0.0
    for p, r in zip(precision, recall):
        ap += p * (r - prev_recall)
        prev_recall = r
    return round(float(ap), 4)


def calibration_table(labels, scores, bins: int = 10) -> list[dict]:
    """Reliability table: mean predicted vs observed rate per score bin."""
    y = np.asarray(labels, dtype=float)
    s = np.asarray(scores, dtype=float)
    rows = []
    edges = np.linspace(0.0, 1.0, bins + 1)
    for i in range(bins):
        lo, hi = edges[i], edges[i + 1]
        mask = (s >= lo) & (s < hi if i < bins - 1 else s <= hi)
        if mask.sum() == 0:
            continue
        rows.append({
            "bin": f"{lo:.2f}-{hi:.2f}",
            "count": int(mask.sum()),
            "mean_predicted": round(float(s[mask].mean()), 4),
            "observed": round(float(y[mask].mean()), 4),
        })
    return rows


def brier_score(labels, scores) -> float | None:
    y = np.asarray(labels, dtype=float)
    s = np.asarray(scores, dtype=float)
    if len(y) == 0:
        return None
    return round(float(np.mean((s - y) ** 2)), 4)


def evaluate(labels, scores, windows, k_values=(5, 10, 20)) -> dict:
    return {
        "roc_auc": roc_auc(labels, scores),
        "pr_auc": average_precision(labels, scores),
        "brier": brier_score(labels, scores),
        **precision_recall_at_k(windows, labels, scores, k_values),
        "calibration": calibration_table(labels, scores),
        "positives": int(np.sum(labels)),
        "rows": int(len(labels)),
        "positive_rate": round(float(np.mean(labels)), 4) if len(labels) else None,
    }
