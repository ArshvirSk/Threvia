import json
import os
import sys
from flask import Flask, jsonify, request
from flask_cors import CORS

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient
from graph.graph_analytics import get_graph_data_for_ui
from streaming.bloom_filter import load_bloom_filter, HAS_MMH3
import numpy as np
from datetime import datetime as dt
from sklearn.ensemble import RandomForestClassifier
from sklearn.cluster import KMeans
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score, silhouette_score
app = Flask(__name__)
CORS(app)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SPIKE_THRESHOLD = 10.0  # keep in sync with streaming/simulator.py


def load_alerts_file():
    alerts_path = os.path.join(BASE_DIR, "data", "processed", "alerts.json")
    if os.path.exists(alerts_path):
        with open(alerts_path, "r") as f:
            return json.load(f)
    return []


def parse_filters():
    attack_type_param = request.args.get('attack_type')
    if attack_type_param:
        attack_types = set(t.strip() for t in attack_type_param.split(',') if t.strip())
    else:
        attack_types = None
    start = request.args.get('start') or None
    end = request.args.get('end') or None
    try:
        threshold = float(request.args.get('threshold', DEFAULT_SPIKE_THRESHOLD))
    except (TypeError, ValueError):
        threshold = DEFAULT_SPIKE_THRESHOLD
    return attack_types, start, end, threshold


def apply_filters(events, attack_types, start, end):
    filtered = events
    if attack_types:
        filtered = [e for e in filtered if e.get('attack_type', 'BENIGN') in attack_types]
    if start:
        filtered = [e for e in filtered if e.get('timestamp', '') >= start]
    if end:
        filtered = [e for e in filtered if e.get('timestamp', '') <= end]
    return filtered


def compute_live_alerts(events, threshold):
    sorted_events = sorted(events, key=lambda e: e.get('timestamp', ''))
    alerts = []
    was_above = {}
    for e in sorted_events:
        rate = e.get('attack_rate')
        if rate is None:
            continue
        src_ip = e.get('src_ip')
        crossed_now = rate > threshold
        prev = was_above.get(src_ip, False)
        if crossed_now and not prev:
            attack_type = e.get('attack_type', 'BENIGN')
            severity = "HIGH" if rate > threshold * 2 else "MEDIUM"
            label_note = f" [{attack_type}]" if attack_type != 'BENIGN' else ""
            alerts.append({
                "src_ip": src_ip,
                "ip": src_ip,
                "rate": round(rate, 2),
                "time": e.get('timestamp'),
                "severity": severity,
                "message": f"Attack rate spike ({rate:.1f}) detected from {src_ip}{label_note}"
            })
        was_above[src_ip] = crossed_now
    return alerts


@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    attack_types, start, end, threshold = parse_filters()
    events = apply_filters(events, attack_types, start, end)

    total_events = len(events)
    detected_attacks = sum(1 for e in events if e.get('attack_type', 'BENIGN') != 'BENIGN')
    known_bad_hits = sum(1 for e in events if e.get('is_known_bad', False))
    alerts = compute_live_alerts(events, threshold)

    distribution = {}
    for e in events:
        atype = e.get('attack_type', 'BENIGN')
        distribution[atype] = distribution.get(atype, 0) + 1

    return jsonify({
        "total_events": total_events,
        "detected_attacks": detected_attacks,
        "known_bad_hits": known_bad_hits,
        "attack_spikes": len(alerts),
        "distribution": distribution,
        "threshold": threshold
    })


@app.route('/api/timeseries', methods=['GET'])
def get_timeseries():
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    attack_types, start, end, _ = parse_filters()
    events = apply_filters(events, attack_types, start, end)

    ts_data = {}
    for e in events:
        ts_str = e.get('timestamp')
        if not ts_str:
            continue
        minute = ts_str[:16]
        ts_data[minute] = ts_data.get(minute, 0) + 1

    formatted = [{"time": k, "count": v} for k, v in sorted(ts_data.items())]
    return jsonify(formatted)


@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    attack_types, start, end, threshold = parse_filters()
    has_query = bool(request.args)
    if not has_query:
        alerts = load_alerts_file()
    else:
        db = DBClient(use_mongo=False)
        events = db.get_all_events()
        events = apply_filters(events, attack_types, start, end)
        alerts = compute_live_alerts(events, threshold)

    sorted_alerts = sorted(alerts, key=lambda x: x.get('time', ''), reverse=True)[:20]
    return jsonify(sorted_alerts)


@app.route('/api/investigate', methods=['GET'])
def investigate_ip():
    ip = (request.args.get('ip') or '').strip()
    if not ip:
        return jsonify({"error": "Provide an ?ip= query parameter"}), 400

    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    ip_events = [e for e in events if e.get('src_ip') == ip]

    ref_path = os.path.join(BASE_DIR, "data", "reference", "malicious_ips.txt")
    is_known_bad = False
    bf_details = None
    if os.path.exists(ref_path):
        bf = load_bloom_filter(ref_path)
        is_known_bad = bf.check(ip)
        digests = [bf._hash(ip, i) % bf.size for i in range(bf.hash_count)]
        bf_details = {
            "size": bf.size,
            "hash_count": bf.hash_count,
            "fp_prob": bf.fp_prob,
            "hash_algorithm": "MurmurHash3 (mmh3)" if HAS_MMH3 else "MD5 (Fallback)",
            "digests": digests
        }

    breakdown = {}
    for e in ip_events:
        atype = e.get('attack_type', 'BENIGN')
        breakdown[atype] = breakdown.get(atype, 0) + 1

    max_rate = max((e.get('attack_rate', 0) or 0 for e in ip_events), default=0)

    agg_record = None
    agg_path = os.path.join(BASE_DIR, "data", "processed", "aggregated_features.json")
    if os.path.exists(agg_path):
        with open(agg_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if rec.get('src_ip') == ip:
                    if agg_record is None or rec.get('date', '') > agg_record.get('date', ''):
                        agg_record = rec

    recent_events = sorted(ip_events, key=lambda e: e.get('timestamp', ''), reverse=True)[:50]

    return jsonify({
        "ip": ip,
        "found": len(ip_events) > 0,
        "is_known_bad": is_known_bad,
        "bloom_filter": bf_details,
        "total_events": len(ip_events),
        "attack_type_breakdown": breakdown,
        "max_attack_rate_seen": round(max_rate, 2),
        "aggregated_record": agg_record,
        "recent_events": recent_events
    })


@app.route('/api/graph', methods=['GET'])
def get_graph():
    try:
        data = get_graph_data_for_ui()
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
FEATURE_COLS = ["total_bytes_sent", "total_bytes_recv", "total_duration",
                "connection_count", "avg_bytes_sent", "avg_bytes_recv"]


def load_aggregated_features():
    agg_path = os.path.join(BASE_DIR, "data", "processed", "aggregated_features.json")
    records = []
    if os.path.exists(agg_path):
        with open(agg_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return records


@app.route('/api/model', methods=['GET'])
def get_model_metrics():
    metrics_path = os.path.join(BASE_DIR, "data", "processed", "model_metrics.json")
    if os.path.exists(metrics_path):
        with open(metrics_path, 'r') as f:
            return jsonify(json.load(f))
    return jsonify({"trained": False})


@app.route('/api/train', methods=['POST'])
def train_model():
    """
    Lightweight in-app retrain using scikit-learn on the already-aggregated
    per-(src_ip, date) features. This mirrors the RandomForest + KMeans
    approach in batch/spark_ml.py so the web app has a real, fast "Train
    Model" action -- spinning an actual Spark job per HTTP request isn't
    practical, so batch/spark_ml.py remains the documented distributed
    training path for the report, and this endpoint is the interactive demo.
    """
    records = load_aggregated_features()
    if len(records) < 10:
        return jsonify({"error": "Not enough aggregated data. Run the batch pipeline first."}), 400

    X = np.array([[r.get(c, 0) or 0 for c in FEATURE_COLS] for r in records])
    y = np.array([r.get('is_attacker', 0) for r in records])

    result = {"trained": True, "sample_count": len(records)}

    if len(set(y)) > 1:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        clf = RandomForestClassifier(n_estimators=50, random_state=42)
        clf.fit(X_train, y_train)
        preds = clf.predict(X_test)
        result["accuracy"] = round(accuracy_score(y_test, preds), 4)
        result["f1_score"] = round(f1_score(y_test, preds, zero_division=0), 4)
        result["feature_importance"] = {
            FEATURE_COLS[i]: round(float(imp), 4) for i, imp in enumerate(clf.feature_importances_)
        }
    else:
        result["accuracy"] = None
        result["f1_score"] = None
        result["note"] = "Only one class present in labels; skipping classification metrics."

    k = min(4, len(records))
    if k >= 2:
        km = KMeans(n_clusters=k, random_state=42, n_init=10)
        cluster_labels = km.fit_predict(X)
        if len(set(cluster_labels)) > 1:
            result["silhouette_score"] = round(float(silhouette_score(X, cluster_labels)), 4)
        else:
            result["silhouette_score"] = None
        cluster_counts = {}
        for c in cluster_labels:
            cluster_counts[int(c)] = cluster_counts.get(int(c), 0) + 1
        result["cluster_counts"] = cluster_counts
        result["k"] = k

    result["trained_at"] = dt.utcnow().isoformat()

    metrics_path = os.path.join(BASE_DIR, "data", "processed", "model_metrics.json")
    with open(metrics_path, "w") as f:
        json.dump(result, f)

    return jsonify(result)


if __name__ == '__main__':
    app.run(port=5001, debug=True)
