"""Spark MLlib classifier on the aggregated per-IP features.

Split: Mon-Wed train, Thu-Fri test. The script now also writes
``artifacts/eval/spark_predictions.json`` so the SHAP explainer can report
surrogate-vs-Spark fidelity instead of only surrogate accuracy.

Run: python batch/spark_ml.py
"""
from __future__ import annotations

import os
import sys

from pyspark.sql import SparkSession
from pyspark.sql.functions import col, when
from pyspark.ml.classification import RandomForestClassifier
from pyspark.ml.clustering import KMeans
from pyspark.ml.evaluation import (BinaryClassificationEvaluator,
                                   MulticlassClassificationEvaluator,
                                   ClusteringEvaluator)
from pyspark.ml.feature import StandardScaler, VectorAssembler

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from common.io_utils import write_artifact

FEATURE_COLS = [
    "total_bytes_sent",
    "total_bytes_recv",
    "total_duration",
    "connection_count",
    "avg_bytes_sent",
    "avg_bytes_recv",
]
TRAIN_DAYS = ["2017-07-03", "2017-07-04", "2017-07-05"]
TEST_DAYS = ["2017-07-06", "2017-07-07"]  # Thu validation + Fri test, one holdout


def run_spark_ml():
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    os.environ.setdefault("PYSPARK_DRIVER_PYTHON", sys.executable)
    spark = (SparkSession.builder
             .appName("THREVIA_SparkML")
             .master("local[2]")
             .config("spark.ui.enabled", "false")
             .config("spark.sql.shuffle.partitions", "4")
             .getOrCreate())
    spark.sparkContext.setLogLevel("WARN")

    data_path = os.path.join(BASE_DIR, "data", "processed", "aggregated_features.json")
    if not os.path.exists(data_path):
        print(f"Error: {data_path} not found.")
        spark.stop()
        return

    df = spark.read.json(data_path)
    df = df.na.drop(subset=FEATURE_COLS + ["is_attacker", "date"])
    assembler = VectorAssembler(inputCols=FEATURE_COLS, outputCol="features")
    feature_df = assembler.transform(df).select(
        "src_ip", "date", "features", col("is_attacker").alias("label")
    )

    train_data = feature_df.filter(col("date").isin(TRAIN_DAYS))
    test_data = feature_df.filter(col("date").isin(TEST_DAYS))
    if train_data.count() == 0 or test_data.count() == 0:
        raise SystemExit("Temporal split produced an empty Spark train/test set")

    positives = train_data.filter(col("label") == 1).count()
    negatives = train_data.filter(col("label") == 0).count()
    total = positives + negatives
    if positives and negatives:
        train_data = train_data.withColumn(
            "weight",
            when(col("label") == 1, total / (2.0 * positives))
            .otherwise(total / (2.0 * negatives)),
        )
    else:
        train_data = train_data.withColumn("weight", when(col("label") >= 0, 1.0))

    rf = RandomForestClassifier(
        featuresCol="features", labelCol="label", weightCol="weight",
        numTrees=80, maxDepth=6, seed=42,
    )
    rf_model = rf.fit(train_data)

    predictions = rf_model.transform(feature_df)
    test_predictions = predictions.filter(col("date").isin(TEST_DAYS))

    accuracy = MulticlassClassificationEvaluator(
        labelCol="label", predictionCol="prediction", metricName="accuracy"
    ).evaluate(test_predictions)
    weighted_f1 = MulticlassClassificationEvaluator(
        labelCol="label", predictionCol="prediction", metricName="f1"
    ).evaluate(test_predictions)
    roc_auc = BinaryClassificationEvaluator(
        labelCol="label", rawPredictionCol="rawPrediction",
        metricName="areaUnderROC",
    ).evaluate(test_predictions)
    pr_auc = BinaryClassificationEvaluator(
        labelCol="label", rawPredictionCol="rawPrediction",
        metricName="areaUnderPR",
    ).evaluate(test_predictions)

    print(f"\n--- CLASSIFICATION (Random Forest, Mon-Wed train / Thu-Fri test) ---")
    print(f"Accuracy = {accuracy:.4f}")
    print(f"Weighted F1 = {weighted_f1:.4f}")
    print(f"ROC-AUC = {roc_auc:.4f}; PR-AUC = {pr_auc:.4f}")

    collected = (predictions.select("src_ip", "date", "label", "probability")
                 .collect())
    prediction_rows = [{
        "src_ip": row["src_ip"],
        "date": row["date"],
        "label": int(row["label"]),
        "probability": round(float(row["probability"][1]), 6),
    } for row in collected]
    write_artifact(
        "eval/spark_predictions.json",
        {
            "model": "Spark MLlib RandomForestClassifier",
            "train_dates": TRAIN_DAYS,
            "test_dates": TEST_DAYS,
            "metrics": {
                "accuracy": round(float(accuracy), 6),
                "weighted_f1": round(float(weighted_f1), 6),
                "roc_auc": round(float(roc_auc), 6),
                "pr_auc": round(float(pr_auc), 6),
            },
            "predictions": prediction_rows,
        },
        generator="batch.spark_ml",
        params={"train_dates": TRAIN_DAYS, "test_dates": TEST_DAYS},
        rows=len(prediction_rows),
    )

    print("\n--- CLUSTERING (K-Means) ---")
    scaler = StandardScaler(inputCol="features", outputCol="scaled_features",
                            withStd=True, withMean=False)
    scaler_model = scaler.fit(feature_df)
    scaled_df = scaler_model.transform(feature_df)
    kmeans = KMeans(featuresCol="scaled_features", k=4, seed=42)
    kmeans_model = kmeans.fit(scaled_df)
    cluster_predictions = kmeans_model.transform(scaled_df)
    silhouette = ClusteringEvaluator(
        featuresCol="scaled_features", predictionCol="prediction"
    ).evaluate(cluster_predictions)
    print(f"Silhouette = {silhouette:.4f}")
    spark.stop()


if __name__ == "__main__":
    run_spark_ml()
