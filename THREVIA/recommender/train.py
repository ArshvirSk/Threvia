"""Train the host-attack-type recommender.

    python -m recommender.train

Model: Spark MLlib ALS with implicitPrefs=True on log(1+flow count).
Tuning: small grid, selected on Thursday (validation), reported on Friday.
Baselines: global popularity and content-based cosine similarity.
Artifacts: artifacts/recommender/{metrics.json,predictions.json}
"""
from __future__ import annotations

import argparse
import os
import sys
import time

import numpy as np

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from common.io_utils import read_events, write_artifact
from recommender.evaluate import summarize
from recommender.matrix import (build_matrix, content_scores, host_features,
                                observed_types, scale_features)
from risk.config import RiskConfig

TOP_K = 3
GRID = [
    {"rank": 4, "regParam": 0.05, "alpha": 1.0},
    {"rank": 4, "regParam": 0.2, "alpha": 10.0},
    {"rank": 8, "regParam": 0.05, "alpha": 1.0},
    {"rank": 8, "regParam": 0.1, "alpha": 10.0},
]


def _spark_session():
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    os.environ.setdefault("PYSPARK_DRIVER_PYTHON", sys.executable)
    from pyspark.sql import SparkSession

    spark = (SparkSession.builder
             .master("local[2]")
             .appName("THREVIA_Recommender")
             .config("spark.ui.enabled", "false")
             .config("spark.sql.shuffle.partitions", "2")
             .config("spark.python.worker.timeout", "180")
             .getOrCreate())
    spark.sparkContext.setLogLevel("ERROR")
    return spark


def _fit_als(spark, hosts, values, config, k=TOP_K):
    """Fit ALS and return {host: [(attack_type, score), ...]}, plus the model."""
    from pyspark.ml.recommendation import ALS
    from pyspark.sql.types import DoubleType, IntegerType, StructField, StructType

    from risk.config import ATTACK_TYPES

    rows = [
        (i, j, float(values[i, j]))
        for i in range(values.shape[0])
        for j in range(values.shape[1])
        if values[i, j] > 0
    ]
    if not rows:
        return {}, None
    schema = StructType([
        StructField("host_id", IntegerType(), False),
        StructField("type_id", IntegerType(), False),
        StructField("rating", DoubleType(), False),
    ])
    frame = spark.createDataFrame(rows, schema=schema)
    als = ALS(
        rank=config["rank"], regParam=config["regParam"], alpha=config["alpha"],
        implicitPrefs=True, userCol="host_id", itemCol="type_id", ratingCol="rating",
        coldStartStrategy="drop", seed=42, maxIter=10,
    )
    model = als.fit(frame)
    recommendations = model.recommendForAllUsers(k).collect()
    result = {}
    for row in recommendations:
        host = hosts[row["host_id"]]
        result[host] = [
            (ATTACK_TYPES[item["type_id"]], float(item["rating"]))
            for item in row["recommendations"]
        ]
    return result, model


def _popularity(raw, k=TOP_K):
    totals = raw.sum(axis=0)
    from risk.config import ATTACK_TYPES

    order = np.argsort(-totals)
    return [(ATTACK_TYPES[j], float(totals[j])) for j in order[:k] if totals[j] > 0]


def _content_recommendations(events, train_days, observed_hosts, raw, k=TOP_K):
    from risk.config import ATTACK_TYPES

    hosts, features = host_features(events, train_days)
    scaled = scale_features(features)
    binary = (raw > 0).astype(float)
    recommendations = {}
    for host in observed_hosts:
        if host not in hosts:
            continue
        scores = content_scores(host, hosts, scaled, binary)
        order = np.argsort(-scores)[:k]
        recommendations[host] = [
            (ATTACK_TYPES[j], float(scores[j])) for j in order if scores[j] > 0
        ]
    return recommendations


def _normalise(recommendations, source="als"):
    normalised = {}
    for host, items in recommendations.items():
        peak = max((score for _, score in items), default=0.0)
        normalised[host] = [
            {"attack_type": attack_type,
             "score": round(score / peak, 4) if peak > 0 else 0.0,
             "raw_score": round(score, 6),
             "source": source}
            for attack_type, score in items
        ]
    return normalised


def evaluate_role(spark, events, cfg, role, tune):
    train_hosts, types, train_values, train_raw = build_matrix(events, cfg.train_days, role)
    val_observed = observed_types(events, cfg.val_days, role)
    test_observed = observed_types(events, cfg.test_days, role)
    popularity = _popularity(train_raw)

    tuning = []
    best_config, best_score = None, (-1.0, -1.0)
    configs = GRID if tune else [GRID[3]]
    for config in configs:
        recs, _ = _fit_als(spark, train_hosts, train_values, config)
        scores = summarize(val_observed, recs, TOP_K)
        tuning.append({
            **config,
            "val_hit_rate_at_3": scores["hit_rate_at_k"],
            "val_map_at_3": scores["map_at_k"],
        })
        key = (scores["hit_rate_at_k"] or 0.0, scores["map_at_k"] or 0.0)
        if key > best_score:
            best_score, best_config = key, config

    best_config = best_config or GRID[3]
    als_recs, _ = _fit_als(spark, train_hosts, train_values, best_config)

    popularity_recs = {
        host: [(attack_type, float(len(popularity) - i))
               for i, (attack_type, _) in enumerate(popularity)]
        for host, observed in test_observed.items() if observed
    }
    content_recs = _content_recommendations(
        events, cfg.train_days, list(test_observed), train_raw)

    evaluation = {
        "als": summarize(test_observed, als_recs, TOP_K),
        "popularity": summarize(test_observed, popularity_recs, TOP_K),
        "content": summarize(test_observed, content_recs, TOP_K),
    }
    # Hit-rate on the whole test set is not comparable across models when ALS
    # has no embedding for a host: it is only scored on the hosts it covers.
    # Report an aligned comparison on the intersection, plus coverage.
    aligned_hosts = {host: types for host, types in test_observed.items()
                     if types and host in als_recs}
    evaluation["aligned"] = {
        "hosts": len(aligned_hosts),
        "als": summarize(aligned_hosts, als_recs, TOP_K),
        "popularity": summarize(aligned_hosts, popularity_recs, TOP_K),
        "content": summarize(aligned_hosts, content_recs, TOP_K),
    }

    predictions = {}
    for host in train_hosts:
        if host in als_recs and als_recs[host]:
            predictions[host] = _normalise({host: als_recs[host]})[host]
    for host in test_observed:
        if host not in predictions:
            predictions[host] = _normalise({host: [
                (attack_type, float(len(popularity) - i))
                for i, (attack_type, _) in enumerate(popularity)
            ]}, source="popularity")[host]

    return {
        "matrix": {
            "role": role,
            "train_hosts": len(train_hosts),
            "attack_types": types,
            "nonzero_cells": int((train_raw > 0).sum()),
            "train_attack_flows": int(train_raw.sum()),
        },
        "tuning": tuning,
        "best_config": best_config,
        "evaluation": evaluation,
        "popularity": [attack_type for attack_type, _ in popularity],
        "predictions": predictions,
        "als_hosts": len(als_recs),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-frac", type=float, default=1.0)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--role", default="involved", choices=["involved", "dest"])
    args = parser.parse_args()

    started = time.time()
    cfg = RiskConfig(sample_frac=args.sample_frac)
    events = list(read_events(sample_frac=args.sample_frac, limit=args.limit))
    if not events:
        raise SystemExit("No events found")

    spark = _spark_session()
    try:
        involved = evaluate_role(spark, events, cfg, "involved", tune=True)
        dest = evaluate_role(spark, events, cfg, "dest", tune=False)
    finally:
        spark.stop()

    if args.role == "dest":
        selected, comparison = dest, involved
    else:
        selected, comparison = involved, dest

    evaluation = selected["evaluation"]
    payload = {
        "config": {
            "role": args.role,
            "k": TOP_K,
            "train_days": list(cfg.train_days),
            "val_days": list(cfg.val_days),
            "test_days": list(cfg.test_days),
            "grid": GRID,
            "value_transform": "log1p(flow_count)",
        },
        "matrix": selected["matrix"],
        "tuning": selected["tuning"],
        "best_config": selected["best_config"],
        "evaluation": evaluation,
        "role_comparison": {
            "dest": {k: dest[k] for k in ("matrix", "best_config", "evaluation")},
            "involved": {k: involved[k] for k in ("matrix", "best_config", "evaluation")},
        },
        "predictions": {
            "hosts": len(selected["predictions"]),
            "als_hosts": selected["als_hosts"],
            "fallback": "popularity for hosts unseen during training",
        },
        "caveats": [
            "CICIDS2017 aims almost every attack class at 192.168.10.50, so the "
            "destination-only matrix collapses to a handful of rows; the "
            "'involved' role keeps attacker and victim hosts and is used for UI predictions.",
            "With only 7 attack types, popularity is a very strong baseline. "
            "If ALS does not beat it, that is reported rather than hidden.",
        ],
        "run_seconds": round(time.time() - started, 1),
        "comparison_other_role": comparison["evaluation"],
    }

    write_artifact("recommender/metrics.json", payload,
                   generator="recommender.train",
                   params={"sample_frac": args.sample_frac, "role": args.role,
                           "k": TOP_K},
                   rows=len(events))
    write_artifact("recommender/predictions.json", {
        "role": args.role,
        "source": "als",
        "fallback": "popularity",
        "k": TOP_K,
        "predictions": selected["predictions"],
    }, generator="recommender.train",
        params={"sample_frac": args.sample_frac, "role": args.role},
        rows=len(selected["predictions"]))

    test = evaluation
    aligned = test["aligned"]
    print(f"ALS test hit@3={test['als']['hit_rate_at_k']} map@3={test['als']['map_at_k']} | "
          f"popularity hit@3={test['popularity']['hit_rate_at_k']} | "
          f"content hit@3={test['content']['hit_rate_at_k']}")
    print(f"Aligned on {aligned['hosts']} host(s) ALS can score: "
          f"ALS={aligned['als']['hit_rate_at_k']} "
          f"popularity={aligned['popularity']['hit_rate_at_k']} "
          f"content={aligned['content']['hit_rate_at_k']}")
    print(f"Wrote artifacts/recommender/* ({payload['run_seconds']}s)")


if __name__ == "__main__":
    main()
