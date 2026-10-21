"""How much each detector catches, per attack class.

Rows are attack classes; columns are the four detectors the project actually
runs:

* Bloom filter -- source IP is in the threat-intel set (static membership).
* DGIM / decaying window -- event attack rate is above the threshold.
* K-Means anomaly -- per-IP row distance is above the 95th percentile of
  benign training rows.
* Random Forest -- per-IP attacker probability is above the 95th percentile of
  benign training rows.

The K-Means and Random Forest models are fitted on Mon-Wed only. Attack classes
that also occur on Mon-Wed are therefore in-sample; the artifact and UI label
that split instead of presenting every cell as out-of-sample.
"""
from __future__ import annotations

import numpy as np

from common.io_utils import write_artifact
from evaluation.common import (ATTACK_TYPES, FEATURE_COLUMNS, SPIKE_THRESHOLD,
                               TRAIN_DAYS, load_aggregated, load_events,
                               prepare_matrix)


def _thresholds(train_distances, train_probabilities, benign_mask):
    distance_threshold = float(np.quantile(train_distances[benign_mask], 0.95)) \
        if benign_mask.any() else float("inf")
    probability_threshold = float(np.quantile(train_probabilities[benign_mask], 0.95)) \
        if benign_mask.any() else float("inf")
    return distance_threshold, probability_threshold


def run(records: list[dict] | None = None, events: list[dict] | None = None) -> dict:
    from sklearn.cluster import KMeans
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler

    records = records or load_aggregated()
    events = events or load_events()
    rows, matrix, labels = prepare_matrix(records)
    dates = np.asarray([row.get("date") for row in rows])
    train_mask = np.isin(dates, TRAIN_DAYS)
    if not train_mask.any() or not (~train_mask).any():
        raise ValueError("Need both training and held-out/other days")

    logged = np.log1p(np.maximum(matrix, 0.0))
    scaler = StandardScaler().fit(logged[train_mask])
    scaled = scaler.transform(logged)
    k = min(4, int(train_mask.sum()))
    kmeans = KMeans(n_clusters=k, random_state=42, n_init=10).fit(scaled[train_mask])
    train_distances_all = kmeans.transform(scaled[train_mask])
    train_assigned = train_distances_all[np.arange(len(train_distances_all)),
                                         kmeans.labels_]
    classifier = RandomForestClassifier(
        n_estimators=200, max_depth=8, class_weight="balanced",
        random_state=42, n_jobs=-1,
    ).fit(scaled[train_mask], labels[train_mask])
    train_probabilities = classifier.predict_proba(scaled[train_mask])[:, 1]
    train_benign = labels[train_mask] == 0
    distance_threshold, probability_threshold = _thresholds(
        train_assigned, train_probabilities, train_benign
    )

    assigned = kmeans.predict(scaled)
    distances = kmeans.transform(scaled)
    assigned_distances = distances[np.arange(len(scaled)), assigned]
    probabilities = classifier.predict_proba(scaled)[:, 1]
    by_host_day = {}
    for row, distance, probability in zip(rows, assigned_distances, probabilities):
        by_host_day[(row.get("src_ip"), row.get("date"))] = {
            "kmeans": bool(distance > distance_threshold),
            # Strict comparison: with only a handful of attacker rows the
            # benign P95 can be exactly 0.0, and >= would then flag every row.
            "random_forest": bool(probability > probability_threshold),
        }

    per_class = {name: {"bloom": [0, 0], "dgim": [0, 0],
                        "kmeans": [0, 0], "random_forest": [0, 0]}
                 for name in ATTACK_TYPES}
    days = {name: set() for name in ATTACK_TYPES}
    for event in events:
        name = event.get("attack_type", "BENIGN")
        if name not in per_class:
            continue
        key = (event.get("src_ip"), (event.get("timestamp") or "")[:10])
        prediction = by_host_day.get(key, {})
        flags = {
            "bloom": bool(event.get("is_known_bad", False)),
            "dgim": float(event.get("attack_rate") or 0.0) > SPIKE_THRESHOLD,
            "kmeans": prediction.get("kmeans", False),
            "random_forest": prediction.get("random_forest", False),
        }
        days[name].add(key[1])
        for detector, flagged in flags.items():
            per_class[name][detector][1] += 1
            if flagged:
                per_class[name][detector][0] += 1

    results = []
    for name in ATTACK_TYPES:
        counts = per_class[name]
        if counts["bloom"][1] == 0:
            continue
        result = {
            "class": name,
            "events": counts["bloom"][1],
            "days": sorted(day for day in days[name] if day),
            "in_sample": bool(days[name] & set(TRAIN_DAYS)),
        }
        for detector in ("bloom", "dgim", "kmeans", "random_forest"):
            hit, total = counts[detector]
            result[detector] = round(hit / total, 6) if total else None
        results.append(result)

    return {
        "method": "per-event detector flags joined to attack-class labels",
        "scope": "K-Means/Random Forest fitted Mon-Wed; classes occurring on those days are in-sample, and attack source hosts recur across days, so this is not host-disjoint either",
        "thresholds": {
            "dgim": SPIKE_THRESHOLD,
            "kmeans_distance": round(distance_threshold, 6),
            "random_forest_probability": round(probability_threshold, 6),
        },
        "flag_rule": "flagged when the value is strictly greater than the benign P95 threshold; a >= comparison degenerates to 'flag everything' when that P95 is 0.0",
        "results": results,
    }


def write(records: list[dict] | None = None, events: list[dict] | None = None) -> dict:
    payload = run(records, events)
    write_artifact("eval/complementarity.json", payload,
                   generator="evaluation.complementarity",
                   params={"train_days": list(TRAIN_DAYS)},
                   rows=len(payload["results"]))
    return payload


if __name__ == "__main__":
    payload = write()
    for row in payload["results"]:
        print(row)
