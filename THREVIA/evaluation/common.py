"""Shared loaders and detector helpers for the evaluation jobs.

Data sources are deliberately simple:

* ``data/processed/aggregated_features.json`` -- one row per (src_ip, date)
  with the six classifier features and ``is_attacker``.
* ``data/processed/local_db.json`` -- the simulator's replayed events,
  including ``attack_rate`` and ``is_known_bad``. If the simulator has not run,
  raw JSONL is used and DGIM rates are recomputed.
* ``artifacts/risk/scores.parquet`` -- the learned risk score per host-window.
"""
from __future__ import annotations

import json
import os
from collections import Counter, defaultdict

import numpy as np
import pandas as pd

from common.io_utils import BASE_DIR, artifact_path, load_jsonl, read_events

ATTACK_TYPES = ["DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Botnet",
                "Infiltration"]
FEATURE_COLUMNS = [
    "total_bytes_sent", "total_bytes_recv", "total_duration",
    "connection_count", "avg_bytes_sent", "avg_bytes_recv",
]
TRAIN_DAYS = ("2017-07-03", "2017-07-04", "2017-07-05")
VAL_DAYS = ("2017-07-06",)
TEST_DAYS = ("2017-07-07",)
SPIKE_THRESHOLD = 10.0
WINDOW_MINUTES = 5
TARGET_FALSE_ALARM_RATE = 0.05


def load_aggregated() -> list[dict]:
    path = os.path.join(BASE_DIR, "data", "processed", "aggregated_features.json")
    return load_jsonl(path)


def load_events() -> list[dict]:
    local_path = os.path.join(BASE_DIR, "data", "processed", "local_db.json")
    if os.path.exists(local_path):
        try:
            with open(local_path, "r", encoding="utf-8") as f:
                events = json.load(f)
            if events:
                return events
        except (json.JSONDecodeError, OSError):
            pass
    return list(read_events())


def load_scores() -> pd.DataFrame | None:
    path = artifact_path("risk", "scores.parquet")
    if not os.path.exists(path):
        return None
    return pd.read_parquet(path)


def prepare_matrix(records: list[dict]):
    rows = [r for r in records
            if all(r.get(feature) is not None for feature in FEATURE_COLUMNS)
            and r.get("is_attacker") is not None]
    matrix = np.asarray(
        [[float(row[feature]) for feature in FEATURE_COLUMNS] for row in rows],
        dtype=float,
    )
    labels = np.asarray([int(row["is_attacker"]) for row in rows], dtype=int)
    return rows, matrix, labels


def log_standardise(matrix: np.ndarray, reference: np.ndarray | None = None):
    """log1p then standardise using ``reference`` (or the same matrix)."""
    from sklearn.preprocessing import StandardScaler

    logged = np.log1p(np.maximum(matrix, 0.0))
    reference_logged = logged if reference is None else np.log1p(
        np.maximum(reference, 0.0)
    )
    scaler = StandardScaler().fit(reference_logged)
    return scaler.transform(logged), scaler


def fit_classifier(matrix: np.ndarray, labels: np.ndarray):
    from sklearn.ensemble import RandomForestClassifier

    model = RandomForestClassifier(
        n_estimators=200, max_depth=8, class_weight="balanced",
        random_state=42, n_jobs=-1,
    )
    model.fit(matrix, labels)
    return model


def fit_kmeans(matrix: np.ndarray, k: int = 4):
    from sklearn.cluster import KMeans

    k = max(1, min(k, len(matrix)))
    model = KMeans(n_clusters=k, random_state=42, n_init=10)
    model.fit(matrix)
    return model


def threshold_at_false_alarm(scores, target: float = TARGET_FALSE_ALARM_RATE) -> float:
    """Value that leaves roughly ``target`` of the reference scores above it."""
    values = np.asarray([v for v in scores if np.isfinite(v)], dtype=float)
    if len(values) == 0:
        return float("inf")
    return float(np.quantile(values, 1.0 - target))


def event_date(event: dict) -> str:
    return (event.get("timestamp") or "")[:10]


def attack_type(event: dict) -> str:
    return event.get("attack_type", "BENIGN")


def temporal_masks(records: list[dict]):
    train = np.asarray([r.get("date") in TRAIN_DAYS for r in records], dtype=bool)
    val = np.asarray([r.get("date") in VAL_DAYS for r in records], dtype=bool)
    test = np.asarray([r.get("date") in TEST_DAYS for r in records], dtype=bool)
    return train, val, test


def aggregate_predictions(records: list[dict], matrix: np.ndarray,
                          classifier, kmeans, benign_distance_threshold: float,
                          benign_probability_threshold: float) -> dict:
    """Map row-level detector decisions back to (src_ip, date)."""
    scaled, _ = log_standardise(matrix)
    distances = kmeans.transform(scaled)
    assigned = distances[np.arange(len(scaled)), kmeans.labels_]
    probabilities = classifier.predict_proba(scaled)[:, 1]
    predictions = {}
    for row, distance, probability in zip(records, assigned, probabilities):
        key = (row.get("src_ip"), row.get("date"))
        predictions[key] = {
            "kmeans_anomaly": bool(distance > benign_distance_threshold),
            "classifier_flag": bool(probability >= benign_probability_threshold),
            "classifier_probability": round(float(probability), 6),
            "distance": round(float(distance), 6),
        }
    return predictions


def class_counts(records: list[dict]) -> dict:
    counts = Counter(r.get("label") for r in records)
    return {name: int(counts.get(name, 0)) for name in ["BENIGN", *ATTACK_TYPES]}


def day_class_counts(records: list[dict]) -> dict:
    """Counts keyed by day then class, used for the scope note on the UI."""
    out = defaultdict(Counter)
    for row in records:
        out[row.get("date")][row.get("label")] += 1
    return {day: dict(counter) for day, counter in sorted(out.items())}
