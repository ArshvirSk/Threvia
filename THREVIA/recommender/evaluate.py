"""Ranking metrics for top-k attack-type recommendations.

All functions are pure so they can be unit-tested without Spark.
"""
from __future__ import annotations

import numpy as np


def hit_rate_at_k(observed: dict, recommended: dict, k: int) -> float | None:
    """Share of evaluated hosts with at least one observed type in top-k."""
    hits, total = 0, 0
    for host, types in observed.items():
        if not types or host not in recommended:
            continue
        total += 1
        top = [item[0] for item in recommended[host][:k]]
        if set(top) & set(types):
            hits += 1
    return round(hits / total, 4) if total else None


def map_at_k(observed: dict, recommended: dict, k: int) -> float | None:
    """Mean average precision@k over hosts with at least one observed type."""
    scores = []
    for host, types in observed.items():
        if not types or host not in recommended:
            continue
        top = [item[0] for item in recommended[host][:k]]
        hits, precision_sum = 0, 0.0
        for position, attack_type in enumerate(top, start=1):
            if attack_type in types:
                hits += 1
                precision_sum += hits / position
        denominator = min(len(types), k)
        scores.append(precision_sum / denominator if denominator else 0.0)
    return round(float(np.mean(scores)), 4) if scores else None


def summarize(observed: dict, recommended: dict, k: int = 3) -> dict:
    evaluated = [host for host, types in observed.items() if types and host in recommended]
    return {
        "hit_rate_at_k": hit_rate_at_k(observed, recommended, k),
        "map_at_k": map_at_k(observed, recommended, k),
        "k": k,
        "hosts_with_observed_types": len([h for h, t in observed.items() if t]),
        "hosts_evaluated": len(evaluated),
        "hosts_without_recommendation": len([h for h, t in observed.items() if t]) - len(evaluated),
    }
