"""Train the learned host risk score and write every dashboard artifact.

    python -m risk.train --sample-frac 1.0

Model: Spark MLlib RandomForestClassifier with class weights.
Split: Mon-Wed train, Thursday validation, Friday test. Never random.
Baselines: hand-weighted heuristic and logistic regression.
Outputs: artifacts/risk/{metrics.json,scores.parquet,scores_top.json,
         host_timelines.json,feature_importance.json}
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter, defaultdict

import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from common.io_utils import (BLACKLIST_PATH, read_events, write_artifact,
                             artifact_path, machine_info)
from risk.baselines import fit_logistic, heuristic_score, logistic_score
from risk.config import RiskConfig
from risk.features import (MODEL_FEATURES, add_cluster_features,
                           build_feature_table, split_masks)
from risk import metrics as risk_metrics


def log(message: str):
    print(f"[risk] {message}", flush=True)


def _spark_matrix(table: pd.DataFrame, feature_columns: list[str], labels=None,
                  weights=None):
    """Build a Spark DataFrame without Arrow (avoids pandas/pyarrow ABI drift)."""
    from pyspark.sql import Row
    from pyspark.sql.types import (DoubleType, IntegerType, StructField,
                                   StructType)

    # row_id is carried through the Spark job so predictions can be joined
    # back by identity instead of relying on collect() ordering (which Spark
    # does not guarantee after a distributed transform).
    fields = [StructField("row_id", IntegerType(), False)]
    fields += [StructField(c, DoubleType(), True) for c in feature_columns]
    if labels is not None:
        fields.append(StructField("label", IntegerType(), False))
    if weights is not None:
        fields.append(StructField("weight", DoubleType(), False))
    schema = StructType(fields)

    rows = []
    values = table[feature_columns].to_numpy(dtype=float)
    for i in range(len(table)):
        record = {"row_id": i}
        record.update({c: float(values[i, j]) for j, c in enumerate(feature_columns)})
        if labels is not None:
            record["label"] = int(labels[i])
        if weights is not None:
            record["weight"] = float(weights[i])
        rows.append(Row(**record))
    return rows, schema


def train_spark_rf(table: pd.DataFrame, feature_columns: list[str],
                   train_mask: pd.Series, cfg: RiskConfig, master: str = "local[2]"):
    """Fit Spark MLlib RandomForest with balanced class weights.

    Returns (probabilities for every row, feature importances, backend, note).
    Falls back to scikit-learn if Spark cannot start (e.g. no JVM), and says so
    in the artifact rather than pretending the distributed path ran.
    """
    # Windows + Spark 3.5: workers must use the same interpreter as the driver,
    # and local[*] can exhaust the loopback listener before workers connect
    # ("Accept timed out"). local[2] is the documented pseudo-distributed dev
    # setting; raise it with --spark-master on a machine that can take it.
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    os.environ.setdefault("PYSPARK_DRIVER_PYTHON", sys.executable)

    from pyspark.sql import SparkSession
    from pyspark.ml.classification import RandomForestClassifier
    from pyspark.ml.feature import VectorAssembler

    train = table[train_mask]
    y = train["label_next"].to_numpy(dtype=int)
    if len(np.unique(y)) < 2:
        raise ValueError("training split has a single class")

    positives = int(y.sum())
    negatives = len(y) - positives
    weights = np.where(y == 1, len(y) / (2.0 * max(positives, 1)),
                       len(y) / (2.0 * max(negatives, 1)))

    spark = (SparkSession.builder
             .master(master)
             .appName("THREVIA_RiskScore")
             .config("spark.ui.enabled", "false")
             .config("spark.sql.shuffle.partitions", "4")
             .config("spark.python.worker.timeout", "180")
             .getOrCreate())
    spark.sparkContext.setLogLevel("ERROR")
    try:
        rows, schema = _spark_matrix(train, feature_columns, labels=y, weights=weights)
        train_df = spark.createDataFrame(rows, schema=schema)
        assembler = VectorAssembler(inputCols=feature_columns, outputCol="features")
        train_df = assembler.transform(train_df)

        rf = RandomForestClassifier(
            featuresCol="features", labelCol="label", weightCol="weight",
            numTrees=120, maxDepth=6, seed=cfg.seed, featureSubsetStrategy="sqrt",
        )
        model = rf.fit(train_df)

        all_rows, all_schema = _spark_matrix(table, feature_columns)
        predict_df = assembler.transform(spark.createDataFrame(all_rows, schema=all_schema))
        collected = model.transform(predict_df).select("row_id", "probability").collect()
        collected.sort(key=lambda row: row["row_id"])
        probabilities = np.array([row["probability"][1] for row in collected])
        importances = model.featureImportances.toArray()
        backend = "spark-mllib"
        note = None
    finally:
        spark.stop()

    return probabilities, importances, backend, note


def train_sklearn_rf(table: pd.DataFrame, feature_columns: list[str],
                     train_mask: pd.Series, cfg: RiskConfig):
    from sklearn.ensemble import RandomForestClassifier

    train = table[train_mask]
    model = RandomForestClassifier(
        n_estimators=200, max_depth=6, class_weight="balanced",
        random_state=cfg.seed, n_jobs=-1,
    )
    model.fit(train[feature_columns].to_numpy(dtype=float),
              train["label_next"].to_numpy(dtype=int))
    probabilities = model.predict_proba(table[feature_columns].to_numpy(dtype=float))[:, 1]
    return probabilities, model.feature_importances_, "sklearn-fallback"


def _contribution_rows(table: pd.DataFrame, feature_columns: list[str],
                       importances: np.ndarray, train_mask: pd.Series) -> list[str]:
    train = table.loc[train_mask, feature_columns]
    mean = train.mean().to_numpy()
    std = train.std().to_numpy()
    # pandas 3.0 can hand back a read-only view; np.where keeps it writable-safe.
    std = np.where(std == 0, 1.0, std)
    z = (table[feature_columns].to_numpy(dtype=float) - mean) / std
    contributions = z * importances[None, :]
    out = []
    for row in contributions:
        order = np.argsort(-np.abs(row))[:3]
        out.append(json.dumps([
            {"feature": feature_columns[i], "contribution": round(float(row[i]), 4)}
            for i in order
        ]))
    return out


def build_attackers(events: list[dict], half_life_minutes: float = 15.0) -> dict:
    """Exponentially decayed attack count per source IP.

    The count is a causal trending signal, not a risk score: every non-BENIGN
    flow from a source adds 1, and the previous count is decayed by elapsed
    time. External attackers and internal hosts flagged by threat intel are
    eligible for the watchlist; the role is stored in the artifact so the UI
    never has to guess it from an IP string.
    """
    parsed = []
    for event in events:
        attack_type = event.get("attack_type", "BENIGN")
        if attack_type == "BENIGN":
            continue
        try:
            timestamp = pd.Timestamp(event.get("timestamp"))
        except (TypeError, ValueError):
            continue
        if pd.isna(timestamp) or not event.get("src_ip"):
            continue
        parsed.append((timestamp, event["src_ip"], attack_type,
                       event.get("dst_ip")))
    if not parsed:
        return {"as_of": None, "half_life_minutes": half_life_minutes, "hosts": []}

    parsed.sort(key=lambda row: row[0])
    half_life_seconds = max(float(half_life_minutes) * 60.0, 1.0)
    counts, last_seen, first_seen = {}, {}, {}
    classes, dsts, event_counts = defaultdict(Counter), defaultdict(set), defaultdict(int)
    for timestamp, src, attack_type, dst in parsed:
        previous = counts.get(src, 0.0)
        previous_ts = last_seen.get(src)
        if previous_ts is not None:
            elapsed = max(0.0, (timestamp - previous_ts).total_seconds())
            previous *= 0.5 ** (elapsed / half_life_seconds)
        counts[src] = previous + 1.0
        last_seen[src] = timestamp
        first_seen.setdefault(src, timestamp)
        classes[src][attack_type] += 1
        event_counts[src] += 1
        if dst:
            dsts[src].add(dst)

    as_of = parsed[-1][0]
    blacklist = set()
    if os.path.exists(BLACKLIST_PATH):
        with open(BLACKLIST_PATH, "r", encoding="utf-8") as f:
            blacklist = {line.strip() for line in f if line.strip()}

    hosts = []
    for src, score in counts.items():
        elapsed = max(0.0, (as_of - last_seen[src]).total_seconds())
        score *= 0.5 ** (elapsed / half_life_seconds)
        internal = src.startswith("192.168.10.")
        hosts.append({
            "host": src,
            "decayed_attacks": round(score, 4),
            "attack_count": event_counts[src],
            "attack_types": [name for name, _ in classes[src].most_common()],
            "distinct_targets": len(dsts[src]),
            "first_seen": first_seen[src].isoformat(),
            "last_seen": last_seen[src].isoformat(),
            "is_internal": internal,
            "known_bad": src in blacklist,
            "role": "internal" if internal else "external",
        })
    hosts.sort(key=lambda row: (-row["decayed_attacks"], row["host"]))
    return {
        "as_of": as_of.isoformat(),
        "half_life_minutes": half_life_minutes,
        "watchlist_rule": "external source IPs or threat-intel-flagged hosts, ranked by decayed attack count",
        "hosts": hosts,
    }


def _write_documents(records: list[dict]) -> str:
    """Write top-k per window to the risk_scores collection.

    Goes through the storage abstraction: MongoDB when it is reachable, a
    local JSON document file otherwise. The backend actually used is recorded
    in metrics.json.
    """
    from storage.abstraction import get_document_store

    store = get_document_store()
    backend = store.replace_many("risk_scores", records)
    status = store.status()
    return backend if not status.get("reason") else f"{backend} ({status['reason']})"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-frac", type=float, default=1.0)
    parser.add_argument("--window-minutes", type=int, default=5)
    parser.add_argument("--snapshot-minutes", type=int, default=60)
    parser.add_argument("--betweenness-sample", type=int, default=60)
    parser.add_argument("--kmeans-k", type=int, default=4)
    parser.add_argument("--spark-master", default="local[2]")
    parser.add_argument("--no-mongo", action="store_true")
    args = parser.parse_args()

    started = time.time()
    cfg = RiskConfig(
        sample_frac=args.sample_frac,
        window_minutes=args.window_minutes,
        snapshot_minutes=args.snapshot_minutes,
        betweenness_sample=args.betweenness_sample,
        kmeans_k=args.kmeans_k,
    )
    blacklist = set()
    if os.path.exists(BLACKLIST_PATH):
        with open(BLACKLIST_PATH, "r", encoding="utf-8") as f:
            blacklist = {line.strip() for line in f if line.strip()}

    log(f"reading events (sample_frac={cfg.sample_frac})")
    events = list(read_events(sample_frac=cfg.sample_frac))
    log(f"{len(events):,} events")

    log("building leak-safe host×window features")
    table = build_feature_table(events, cfg, blacklist)
    if table.empty:
        raise SystemExit("No feature rows produced; check data/raw/network_traffic.json")
    log(f"{len(table):,} host-window rows, {table['host'].nunique():,} hosts")

    masks = split_masks(table, cfg)
    labelled_train = masks["train"] & masks["labelled"]
    table, cluster_info = add_cluster_features(table, cfg, labelled_train)
    log(f"K-Means high-risk cluster: {cluster_info.get('high_risk_cluster')}")

    table = table[table["label_next"].isin([0, 1])].reset_index(drop=True)
    # Spark/RandomForest cannot consume NaN or +/-inf; every such value here is
    # a degenerate rate (0/0 duration, empty window), so 0 is the right fill.
    table[MODEL_FEATURES] = (table[MODEL_FEATURES]
                             .replace([np.inf, -np.inf], 0.0)
                             .fillna(0.0))
    masks = split_masks(table, cfg)
    log("split rows: " + ", ".join(
        f"{name}={int(masks[name].sum()):,}" for name in ("train", "val", "test")))

    log("fitting Spark MLlib RandomForest (balanced weights)")
    spark_note = None
    try:
        probabilities, importances, backend, spark_note = train_spark_rf(
            table, MODEL_FEATURES, masks["train"], cfg, master=args.spark_master)
    except Exception as exc:
        spark_note = f"{type(exc).__name__}: {exc}"
        log(f"Spark unavailable ({spark_note}); using scikit-learn fallback")
        probabilities, importances, backend = train_sklearn_rf(
            table, MODEL_FEATURES, masks["train"], cfg)

    log("fitting logistic-regression baseline")
    logistic_model = fit_logistic(table, MODEL_FEATURES, masks["train"])
    logistic_probabilities = logistic_score(logistic_model, table, MODEL_FEATURES)

    log("scoring hand-weighted heuristic baseline")
    heuristic_probabilities = heuristic_score(
        table, fit_table=table.loc[masks["train"]]).to_numpy()

    table["risk_probability"] = probabilities
    table["risk"] = np.round(probabilities * 100, 2)
    table["logistic_risk"] = np.round(logistic_probabilities * 100, 2)
    table["heuristic_risk"] = np.round(heuristic_probabilities * 100, 2)
    table["split"] = np.select(
        [masks["train"], masks["val"], masks["test"]],
        ["train", "val", "test"], default="other")
    table["top_features"] = _contribution_rows(
        table, MODEL_FEATURES, importances, masks["train"])

    evaluation = {}
    for name, scores in (
        ("learned", probabilities),
        ("logistic", logistic_probabilities),
        ("heuristic", heuristic_probabilities),
    ):
        evaluation[name] = {}
        for split in ("val", "test"):
            mask = masks[split]
            evaluation[name][split] = risk_metrics.evaluate(
                table.loc[mask, "label_next"].to_numpy(),
                np.asarray(scores)[mask.to_numpy()],
                table.loc[mask, "window_idx"].to_numpy(),
                cfg.k_values,
            )

    importance_map = {
        feature: round(float(value), 6)
        for feature, value in sorted(
            zip(MODEL_FEATURES, importances), key=lambda pair: -pair[1])
    }

    # Surrogate + feature table for SHAP. Spark's RandomForest is not
    # TreeSHAP-compatible from Python, so explanations/shap_explain.py explains
    # a scikit-learn surrogate trained on the identical features and labels.
    # Saving the table also means the explainer never re-runs feature building.
    from sklearn.ensemble import RandomForestClassifier

    surrogate = RandomForestClassifier(
        n_estimators=200, max_depth=8, class_weight="balanced",
        random_state=cfg.seed, n_jobs=-1,
    )
    surrogate.fit(table.loc[masks["train"], MODEL_FEATURES].to_numpy(dtype=float),
                  table.loc[masks["train"], "label_next"].to_numpy(dtype=int))
    import joblib

    os.makedirs(artifact_path("risk"), exist_ok=True)
    joblib.dump({"model": surrogate, "features": MODEL_FEATURES},
                artifact_path("risk", "surrogate.joblib"))
    table_out = table[["host", "window_start", "split", "risk", "label_next",
                       "top_features", *MODEL_FEATURES]].copy()
    table_out.to_parquet(artifact_path("risk", "feature_table.parquet"), index=False)

    # ---- artifacts -------------------------------------------------------
    score_columns = [
        "host", "window_start", "window_idx", "day", "split", "risk",
        "risk_probability", "logistic_risk", "heuristic_risk",
        "state_now", "label_next", "label_role", "top_features",
        "community_id", "cluster_risk_rate",
        "flows_total", "known_bad", "cluster", "cluster_is_high_risk",
        "pagerank", "infection_exposure", "dgim_count", "prev_attack_flows",
    ]
    scores = table[score_columns].copy()
    scores["top_features"] = scores["top_features"].astype(str)
    parquet_path = artifact_path("risk", "scores.parquet")
    os.makedirs(os.path.dirname(parquet_path), exist_ok=True)
    scores.to_parquet(parquet_path, index=False)

    latest_split = "test" if masks["test"].any() else "val"
    if not masks[latest_split].any():
        latest_split = "train"
    latest_pool = table[table["split"] == latest_split]
    latest_window = latest_pool["window_start"].max()
    # Radar = each host's peak risk over the last hour, not a single 5-minute
    # slot: the very last slot is usually tiny and would show only 2-5 hosts.
    latest_ts = pd.Timestamp(latest_window)
    radar_pool = latest_pool[pd.to_datetime(latest_pool["window_start"]) >= latest_ts - pd.Timedelta(hours=1)]
    latest = radar_pool.loc[radar_pool.groupby("host")["risk"].idxmax()].nlargest(20, "risk")

    top_records = []
    for _, row in latest.iterrows():
        top_records.append({
            "host": row["host"],
            "window_start": row["window_start"],
            "risk": float(row["risk"]),
            "state": row["state_now"],
            "label_next": int(row["label_next"]),
            "indicators": json.loads(row["top_features"]),
            "cluster_is_high_risk": int(row["cluster_is_high_risk"]),
            "community_id": int(row["community_id"]),
            "known_bad": int(row["known_bad"]),
            "flows_total": int(row["flows_total"]),
        })

    # Per-host history for the Investigate page (top 20 hosts by peak risk).
    peak = table.groupby("host")["risk"].max().nlargest(20)
    timeline_hosts = set(peak.index)
    timelines = {}
    for host, group in table[table["host"].isin(timeline_hosts)].groupby("host"):
        group = group.sort_values("window_start")
        timelines[host] = [
            {
                "window_start": row["window_start"],
                "risk": float(row["risk"]),
                "state": row["state_now"],
                "label_next": int(row["label_next"]),
                "top_features": json.loads(row["top_features"]),
            }
            for _, row in group.iterrows()
        ]

    # Top-k per window for MongoDB (and for the Investigate fallback).
    mongo_records = []
    for window_start, group in table.groupby("window_start"):
        for _, row in group.nlargest(10, "risk").iterrows():
            mongo_records.append({
                "host": row["host"],
                "window_start": window_start,
                "risk": float(row["risk"]),
                "state": row["state_now"],
                "top_features": json.loads(row["top_features"]),
            })
    if args.no_mongo:
        storage_status = "disabled"
    else:
        storage_status = _write_documents(mongo_records)

    dataset_summary = {
        "events": len(events),
        "host_window_rows": int(len(table)),
        "hosts": int(table["host"].nunique()),
        "days": sorted(table["day"].unique().tolist()),
        "sampled_fraction": cfg.sample_frac,
        "label_positive_rate": round(float(table["label_next"].mean()), 4),
    }

    metrics_payload = {
        "config": cfg.as_dict(),
        "dataset": dataset_summary,
        "model": {
            "kind": "Spark MLlib RandomForestClassifier (weighted)" if backend == "spark-mllib"
                    else "scikit-learn RandomForestClassifier (weighted, fallback)",
            "backend": backend,
            "spark_note": spark_note,
            "features": MODEL_FEATURES,
            "feature_importance": importance_map,
            "cluster_info": cluster_info,
        },
        "evaluation": evaluation,
        "storage": {"risk_scores": storage_status, "collection": "risk_scores"},
        "artifacts": {
            "scores_parquet": "artifacts/risk/scores.parquet",
            "scores_top": "artifacts/risk/scores_top.json",
            "host_timelines": "artifacts/risk/host_timelines.json",
            "attackers": "artifacts/risk/attackers.json",
            "feature_table": "artifacts/risk/feature_table.parquet",
            "surrogate": "artifacts/risk/surrogate.joblib",
        },
        "latest": {"split": latest_split, "window_start": latest_window},
        "run_seconds": round(time.time() - started, 1),
        "machine": machine_info(),
    }
    write_artifact(
        "risk/metrics.json", metrics_payload, generator="risk.train",
        params=cfg.as_dict(), rows=int(len(table)), data_summary=dataset_summary,
    )
    write_artifact(
        "risk/feature_importance.json", {"feature_importance": importance_map},
        generator="risk.train", params=cfg.as_dict(), rows=len(MODEL_FEATURES),
    )
    write_artifact(
        "risk/scores_top.json",
        {"latest": metrics_payload["latest"], "radar_window_minutes": 60,
         "hosts": top_records},
        generator="risk.train", params=cfg.as_dict(), rows=len(top_records),
        data_summary=dataset_summary,
    )
    write_artifact(
        "risk/host_timelines.json",
        {"hosts": timelines, "generated_from": "artifacts/risk/scores.parquet"},
        generator="risk.train", params=cfg.as_dict(), rows=len(timelines),
    )
    attackers = build_attackers(events)
    write_artifact(
        "risk/attackers.json", attackers, generator="risk.train",
        params={"half_life_minutes": attackers["half_life_minutes"]},
        rows=len(attackers["hosts"]),
    )

    test = evaluation["learned"]["test"]
    log("test metrics (learned): "
        f"PR-AUC={test['pr_auc']} ROC-AUC={test['roc_auc']} "
        f"P@5={test['precision@5']} P@10={test['precision@10']}")
    log(f"wrote artifacts/risk/* ({round(time.time() - started, 1)}s)")


if __name__ == "__main__":
    main()
