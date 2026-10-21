"""Temporal (Mon-Wed train, Thu/Fri test) metrics for the per-IP classifier.

The old Model Insights page showed only accuracy/F1 on a random split of 1,370
mostly-benign rows. This module keeps the same six-feature scikit-learn path
but reports the full picture: confusion matrix, per-class precision/recall/F1,
support, PR-AUC and ROC-AUC. The split is by date, never random.
"""
from __future__ import annotations

from datetime import datetime, timezone

import numpy as np

from common.io_utils import write_artifact
from evaluation.common import (FEATURE_COLUMNS, TRAIN_DAYS, VAL_DAYS, TEST_DAYS,
                               load_aggregated, prepare_matrix)

HOLDOUT_DAYS = VAL_DAYS + TEST_DAYS


def _positive_scores(model, matrix) -> np.ndarray:
    probabilities = model.predict_proba(matrix)
    return probabilities[:, 1] if probabilities.shape[1] > 1 else probabilities[:, 0]


def compute(records: list[dict] | None = None) -> dict:
    from sklearn.cluster import KMeans
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import (accuracy_score, average_precision_score,
                                 confusion_matrix, f1_score,
                                 precision_recall_fscore_support, roc_auc_score,
                                 silhouette_score)
    from sklearn.preprocessing import StandardScaler

    records = records or load_aggregated()
    rows, matrix, labels = prepare_matrix(records)
    if len(rows) < 10:
        raise ValueError("aggregated_features.json has too few labelled rows")

    dates = np.asarray([r.get("date") for r in rows])
    train_mask = np.isin(dates, TRAIN_DAYS)
    test_mask = np.isin(dates, HOLDOUT_DAYS)
    if not train_mask.any() or not test_mask.any():
        raise ValueError("temporal split produced an empty train or test set")

    logged = np.log1p(np.maximum(matrix, 0.0))
    scaler = StandardScaler().fit(logged[train_mask])
    scaled = scaler.transform(logged)

    model = RandomForestClassifier(
        n_estimators=200, max_depth=8, class_weight="balanced",
        random_state=42, n_jobs=-1,
    ).fit(scaled[train_mask], labels[train_mask])
    predictions = model.predict(scaled[test_mask])
    scores = _positive_scores(model, scaled[test_mask])
    y_test = labels[test_mask]

    cm = confusion_matrix(y_test, predictions, labels=[0, 1])
    precision, recall, f1, support = precision_recall_fscore_support(
        y_test, predictions, labels=[0, 1], zero_division=0,
    )
    per_class = []
    for index, name in enumerate(("BENIGN", "attacker")):
        per_class.append({
            "class": name,
            "precision": round(float(precision[index]), 6),
            "recall": round(float(recall[index]), 6),
            "f1": round(float(f1[index]), 6),
            "support": int(support[index]),
        })

    roc_auc = None
    pr_auc = None
    if len(np.unique(y_test)) > 1:
        roc_auc = round(float(roc_auc_score(y_test, scores)), 6)
        pr_auc = round(float(average_precision_score(y_test, scores)), 6)

    k = min(4, len(scaled[train_mask]))
    kmeans = KMeans(n_clusters=k, random_state=42, n_init=10).fit(scaled[train_mask])
    clusters = kmeans.predict(scaled)
    cluster_counts = {str(i): int((clusters == i).sum()) for i in range(k)}
    try:
        silhouette = round(float(silhouette_score(scaled[test_mask], clusters[test_mask])), 6)
    except ValueError:
        silhouette = None

    train_counts = {
        "BENIGN": int((labels[train_mask] == 0).sum()),
        "attacker": int((labels[train_mask] == 1).sum()),
    }
    test_counts = {
        "BENIGN": int((labels[test_mask] == 0).sum()),
        "attacker": int((labels[test_mask] == 1).sum()),
    }

    return {
        "trained": True,
        "sample_count": int(len(rows)),
        "accuracy": round(float(accuracy_score(y_test, predictions)), 6),
        "f1_score": round(float(f1_score(y_test, predictions, average="weighted",
                                         zero_division=0)), 6),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "confusion_matrix": {
            "labels": ["BENIGN", "attacker"],
            "matrix": cm.astype(int).tolist(),
            "tn": int(cm[0, 0]), "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]), "tp": int(cm[1, 1]),
        },
        "per_class": per_class,
        "class_counts": {"train": train_counts, "test": test_counts,
                         "all": {"BENIGN": int((labels == 0).sum()),
                                 "attacker": int((labels == 1).sum())}},
        "imbalance_note": (
            "Accuracy is dominated by BENIGN rows; the attacker class has only "
            f"{int((labels == 1).sum())} of {len(labels)} aggregated rows. "
            "PR-AUC and per-class recall are the useful numbers here."
        ),
        "split": {
            "method": "temporal by date, no random split",
            "train_dates": list(TRAIN_DAYS),
            "test_dates": list(HOLDOUT_DAYS),
            "train_rows": int(train_mask.sum()),
            "test_rows": int(test_mask.sum()),
        },
        "feature_importance": {
            feature: round(float(value), 6)
            for feature, value in sorted(
                zip(FEATURE_COLUMNS, model.feature_importances_),
                key=lambda pair: -pair[1],
            )
        },
        "silhouette_score": silhouette,
        "cluster_counts": cluster_counts,
        "k": k,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def write(records: list[dict] | None = None) -> dict:
    payload = compute(records)
    write_artifact("eval/classifier_metrics.json", payload,
                   generator="evaluation.classifier_metrics",
                   params={"split": "temporal", "train_dates": list(TRAIN_DAYS),
                           "test_dates": list(HOLDOUT_DAYS)},
                   rows=payload["sample_count"])
    return payload


if __name__ == "__main__":
    result = write()
    print(f"Classifier metrics: accuracy={result['accuracy']} "
          f"PR-AUC={result['pr_auc']} ROC-AUC={result['roc_auc']}")
