"""SHAP explanations for the top-risk host-windows.

The production model is Spark MLlib RandomForest, which has no Python
TreeSHAP path. Following the documented fallback, this script explains a
scikit-learn RandomForest **surrogate** trained on exactly the same features
and labels (saved by risk/train.py as surrogate.joblib). The artifact says so,
so an explanation is never presented as if it came from the Spark model.

    python -m explanations.shap_explain --rows 800

Output: artifacts/risk/explanations.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import joblib
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from common.io_utils import artifact_path, read_artifact, write_artifact
from evaluation.common import TRAIN_DAYS, VAL_DAYS, TEST_DAYS

HOLDOUT_DAYS = VAL_DAYS + TEST_DAYS

TOP_FEATURES = 5
CLASSIFIER_FEATURES = [
    "total_bytes_sent", "total_bytes_recv", "total_duration",
    "connection_count", "avg_bytes_sent", "avg_bytes_recv",
]
CLASSIFIER_DATA = os.path.join("data", "processed", "aggregated_features.json")


def explain_matrix(model, feature_matrix, feature_names):
    """Return (base_value, shap_matrix, predictions) for the positive class.

    Handles both SHAP return layouts (list of per-class arrays and a 3-D
    ndarray) so the script does not break on a shap version bump.
    """
    import shap

    explainer = shap.TreeExplainer(model)
    values = explainer.shap_values(feature_matrix)
    if isinstance(values, list):
        values = values[1]
    elif getattr(values, "ndim", 2) == 3:
        values = values[:, :, 1]
    base = explainer.expected_value
    if isinstance(base, (list, np.ndarray)):
        base = base[1] if len(base) > 1 else base[0]
    predictions = model.predict_proba(feature_matrix)[:, 1]
    return float(base), np.asarray(values, dtype=float), predictions


def run(rows: int = 800) -> dict:
    model_path = artifact_path("risk", "surrogate.joblib")
    table_path = artifact_path("risk", "feature_table.parquet")
    if not os.path.exists(model_path) or not os.path.exists(table_path):
        raise SystemExit("Run `python -m risk.train` first: surrogate/feature table missing")

    bundle = joblib.load(model_path)
    model, features = bundle["model"], bundle["features"]
    table = pd.read_parquet(table_path)
    pool = table[table["split"].isin(["val", "test"])].nlargest(min(rows, len(table)), "risk")
    if pool.empty:
        raise SystemExit("No val/test rows to explain")

    matrix = pool[features].to_numpy(dtype=float)
    base, shap_values, predictions = explain_matrix(model, matrix, features)

    explanations = []
    for i, (_, row) in enumerate(pool.iterrows()):
        contributions = sorted(
            (
                {"feature": feature,
                 "value": round(float(matrix[i, j]), 6),
                 "shap": round(float(shap_values[i, j]), 6)}
                for j, feature in enumerate(features)
            ),
            key=lambda item: -abs(item["shap"]),
        )[:TOP_FEATURES]
        explanations.append({
            "host": row["host"],
            "window_start": row["window_start"],
            "split": row["split"],
            "risk": float(row["risk"]),
            "surrogate_prediction": round(float(predictions[i]), 6),
            "base_value": round(base, 6),
            "contributions": contributions,
        })

    additivity = np.abs(base + shap_values.sum(axis=1) - predictions)
    return {
        "method": "shap.TreeExplainer on a scikit-learn RandomForest surrogate",
        "target": "label_next (host is attacker or victim in the next window)",
        "model_note": "Spark MLlib RandomForest is not TreeSHAP-explainable from Python; "
                      "the surrogate is trained on identical features and labels.",
        "features": list(features),
        "explained_rows": len(explanations),
        "validation": {
            "max_additivity_error": float(additivity.max()),
            "mean_additivity_error": float(additivity.mean()),
        },
        "explanations": explanations,
    }


def run_classifier(top_n: int = 25) -> dict:
    """Explain the per-IP attacker classifier with a temporal surrogate.

    ``batch/spark_ml.py`` trains a Spark RandomForest on six aggregated
    features. Spark models cannot be passed to Python's TreeExplainer, so this
    fits a scikit-learn RandomForest on the same six features/labels and
    explains its highest-probability test rows. The split is Mon-Wed train /
    Thu-Fri test, matching the rest of the project. If the Spark prediction
    artifact exists, the artifact also reports hard-label agreement between
    the surrogate and Spark -- a fidelity number, not just surrogate accuracy.
    """
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import accuracy_score

    path = os.path.join(BASE_DIR, CLASSIFIER_DATA)
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    with open(path, "r", encoding="utf-8") as f:
        try:
            records = json.load(f)
        except json.JSONDecodeError:
            # batch/run_mapreduce.py writes JSONL, not a JSON array.
            f.seek(0)
            records = [json.loads(line) for line in f if line.strip()]
    rows = [r for r in records
            if all(r.get(feature) is not None for feature in CLASSIFIER_FEATURES)
            and r.get("is_attacker") is not None]
    if len(rows) < 10:
        raise ValueError("aggregated_features.json has too few labelled rows")

    matrix = np.asarray([[float(r[feature]) for feature in CLASSIFIER_FEATURES]
                         for r in rows], dtype=float)
    labels = np.asarray([int(r["is_attacker"]) for r in rows], dtype=int)
    train_mask = np.asarray([r.get("date") in TRAIN_DAYS for r in rows], dtype=bool)
    test_mask = np.asarray([r.get("date") in HOLDOUT_DAYS for r in rows], dtype=bool)
    if not train_mask.any() or not test_mask.any():
        raise ValueError("temporal split produced an empty classifier train/test set")

    model = RandomForestClassifier(
        n_estimators=200, max_depth=8, class_weight="balanced",
        random_state=42, n_jobs=-1,
    ).fit(matrix[train_mask], labels[train_mask])
    test_x, test_y = matrix[test_mask], labels[test_mask]
    test_hosts = [r.get("src_ip") for r, keep in zip(rows, test_mask) if keep]
    test_keys = [(r.get("src_ip"), r.get("date"))
                 for r, keep in zip(rows, test_mask) if keep]
    accuracy = float(accuracy_score(test_y, model.predict(test_x)))
    base, shap_values, predictions = explain_matrix(model, test_x, CLASSIFIER_FEATURES)

    # Fidelity against the Spark model's saved predictions, when available.
    spark = read_artifact("eval/spark_predictions.json") or {}
    spark_by_key = {}
    for row in spark.get("predictions", []):
        spark_by_key[(row.get("src_ip"), row.get("date"))] = float(row.get("probability", 0.0))
    paired = [(float(predictions[i]), spark_by_key[key])
              for i, key in enumerate(test_keys) if key in spark_by_key]
    if paired:
        surrogate_hard = np.asarray([p >= 0.5 for p, _ in paired])
        spark_hard = np.asarray([p >= 0.5 for _, p in paired])
        fidelity = {
            "available": True,
            "reference": "Spark MLlib RandomForest predictions",
            "rows_compared": len(paired),
            "hard_label_agreement": round(float(np.mean(surrogate_hard == spark_hard)), 6),
            "mean_absolute_probability_error": round(float(np.mean(
                [abs(p - s) for p, s in paired])), 6),
        }
    else:
        fidelity = {
            "available": False,
            "reference": "Spark MLlib RandomForest predictions",
            "reason": "artifacts/eval/spark_predictions.json missing; run batch/spark_ml.py",
        }

    order = np.argsort(-predictions)[:top_n]
    alerts = []
    for i in order:
        contributions = sorted(
            ({"feature": feature,
              "value": round(float(test_x[i, j]), 6),
              "shap": round(float(shap_values[i, j]), 6)}
             for j, feature in enumerate(CLASSIFIER_FEATURES)),
            key=lambda item: -abs(item["shap"]),
        )[:TOP_FEATURES]
        alerts.append({
            "host": test_hosts[i],
            "prediction": round(float(predictions[i]), 6),
            "label": int(test_y[i]),
            "contributions": contributions,
        })

    return {
        "method": "shap.TreeExplainer on a scikit-learn RandomForest surrogate",
        "target": "is_attacker (flow aggregation for one source IP)",
        "model_note": "batch/spark_ml.py trains the production Spark model; the "
                      "surrogate is fitted on the same six aggregated features and labels.",
        "features": CLASSIFIER_FEATURES,
        "evaluated_rows": int(len(test_y)),
        "split": {"train_dates": list(TRAIN_DAYS), "test_dates": list(HOLDOUT_DAYS),
                  "method": "temporal"},
        "surrogate_accuracy": round(accuracy, 6),
        "surrogate_fidelity": fidelity,
        "base_value": round(base, 6),
        "validation": {
            "max_additivity_error": float(
                np.abs(base + shap_values.sum(axis=1) - predictions).max()
            ),
        },
        "alerts": alerts,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=800)
    args = parser.parse_args()

    payload = run(args.rows)
    write_artifact("risk/explanations.json", payload,
                   generator="explanations.shap_explain",
                   params={"rows": args.rows, "method": payload["method"]},
                   rows=payload["explained_rows"])
    print(f"Explained {payload['explained_rows']} rows; "
          f"max additivity error={payload['validation']['max_additivity_error']:.2e}")

    try:
        classifier_payload = run_classifier()
    except (FileNotFoundError, ValueError) as exc:
        print(f"Skipped classifier explanations: {exc}")
    else:
        write_artifact("explanations/classifier.json", classifier_payload,
                       generator="explanations.shap_explain",
                       params={"top_n": 25, "method": classifier_payload["method"]},
                       rows=len(classifier_payload["alerts"]))
        print(f"Explained {len(classifier_payload['alerts'])} classifier alerts; "
              f"surrogate accuracy={classifier_payload['surrogate_accuracy']:.3f}")


if __name__ == "__main__":
    main()
