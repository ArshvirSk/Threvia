"""Leave-one-attack-class-out test for unseen attacks.

For each attack class: remove every row of that class, refit the scaler,
K-Means anomaly model and Random-Forest classifier on the remaining data, then
measure how often the held-out class is flagged. The anomaly threshold and the
classifier probability threshold are both set to a 5% false-alarm rate on the
benign rows that remain.

This is a class-out generalisation test, not a temporal estimate. The temporal
estimates live in ``classifier_metrics.json`` and ``lead_time.json`` and are
labelled separately in the UI.
"""
from __future__ import annotations

import numpy as np

from common.io_utils import write_artifact
from evaluation.common import (ATTACK_TYPES, TARGET_FALSE_ALARM_RATE,
                               class_counts, load_aggregated, prepare_matrix)


def _flag_threshold(values, benign_mask, target=TARGET_FALSE_ALARM_RATE):
    reference = np.asarray(values)[benign_mask]
    if len(reference) == 0:
        return float("inf")
    return float(np.quantile(reference, 1.0 - target))


def run(records: list[dict] | None = None) -> dict:
    from sklearn.cluster import KMeans
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler

    records = records or load_aggregated()
    rows, matrix, labels = prepare_matrix(records)
    classes = [r.get("label") for r in rows]
    present = [name for name in ATTACK_TYPES if name in classes]
    all_counts = class_counts(rows)

    results = []
    for held in present:
        train_mask = np.asarray([name != held for name in classes], dtype=bool)
        held_mask = np.asarray([name == held for name in classes], dtype=bool)
        benign_mask = np.asarray([name == "BENIGN" for name in classes], dtype=bool)

        logged = np.log1p(np.maximum(matrix, 0.0))
        scaler = StandardScaler().fit(logged[train_mask])
        train_scaled = scaler.transform(logged[train_mask])
        held_scaled = scaler.transform(logged[held_mask])

        k = min(4, len(train_scaled))
        kmeans = KMeans(n_clusters=k, random_state=42, n_init=10).fit(train_scaled)
        train_distances = kmeans.transform(train_scaled)
        train_assigned = train_distances[np.arange(len(train_scaled)), kmeans.labels_]
        distance_threshold = _flag_threshold(train_assigned, benign_mask[train_mask])
        held_distances = kmeans.transform(held_scaled)
        held_assigned = held_distances[np.arange(len(held_scaled)), kmeans.predict(held_scaled)]
        anomaly_detected = held_assigned > distance_threshold

        classifier = RandomForestClassifier(
            n_estimators=200, max_depth=8, class_weight="balanced",
            random_state=42, n_jobs=-1,
        ).fit(train_scaled, labels[train_mask])
        train_probabilities = classifier.predict_proba(train_scaled)[:, 1]
        probability_threshold = _flag_threshold(
            train_probabilities, benign_mask[train_mask]
        )
        held_probabilities = classifier.predict_proba(held_scaled)[:, 1]
        # Strict comparison for the same reason as complementarity: the benign
        # P95 of a model with only a few attacker rows can be exactly 0.0.
        classifier_detected = held_probabilities > probability_threshold

        held_hosts = {row.get("src_ip") for row, keep in zip(rows, held_mask) if keep}
        detected_hosts = {
            row.get("src_ip") for row, keep, detected
            in zip(rows, held_mask, anomaly_detected) if keep and detected
        }
        results.append({
            "class": held,
            "held_out_rows": int(held_mask.sum()),
            "held_out_hosts": len(held_hosts),
            "detected_hosts": len(detected_hosts),
            "detection_rate": round(float(anomaly_detected.mean()), 6)
            if len(anomaly_detected) else None,
            "false_alarm_rate_benign": round(float(
                (train_assigned[benign_mask[train_mask]] > distance_threshold).mean()
            ), 6) if benign_mask[train_mask].any() else None,
            "classifier_detection_rate": round(float(classifier_detected.mean()), 6)
            if len(classifier_detected) else None,
            "classifier_false_alarm_rate_benign": round(float(
                (train_probabilities[benign_mask[train_mask]] > probability_threshold).mean()
            ), 6) if benign_mask[train_mask].any() else None,
            "distance_threshold": round(distance_threshold, 6),
            "classifier_probability_threshold": round(probability_threshold, 6),
        })

    return {
        "method": "leave-one-attack-class-out; scaler, K-Means and Random Forest refit without the held-out class",
        "scope": "class-out generalisation, not a temporal split; every class is unseen at fit time",
        "false_alarm_target": TARGET_FALSE_ALARM_RATE,
        "anomaly_definition": "distance to assigned K-Means centroid above the 95th percentile of benign training rows",
        "classifier_definition": "attacker probability above the 95th percentile of benign training rows (strict >, so a zero percentile does not flag every row)",
        "class_counts": all_counts,
        "results": results,
    }


def write(records: list[dict] | None = None) -> dict:
    payload = run(records)
    write_artifact("eval/leave_one_out.json", payload,
                   generator="evaluation.leave_one_out",
                   params={"false_alarm_target": payload["false_alarm_target"]},
                   rows=len(payload["results"]))
    return payload


if __name__ == "__main__":
    payload = write()
    for row in payload["results"]:
        print(f"{row['class']}: detection={row['detection_rate']} "
              f"FA={row['false_alarm_rate_benign']}")
