import json
import os
import sys
from flask import Flask, jsonify, request
from flask_cors import CORS

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient
from graph.graph_analytics import get_graph_data_for_ui
from streaming.bloom_filter import load_bloom_filter, HAS_MMH3
from api.insights import insights_bp, investigate_extras
from common.io_utils import read_artifact
from evaluation.incidents import build_alerts, group_incidents, summarize
from evaluation import classifier_metrics
from datetime import datetime as dt
app = Flask(__name__)
CORS(app)
app.register_blueprint(insights_bp)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SPIKE_THRESHOLD = 10.0  # keep in sync with streaming/simulator.py
_GRAPH_CACHE = {}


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


def compute_live_alerts(events, threshold, communities=None):
    """Rising-edge alerts with host-relative severity tiers.

    The old branch labelled everything just above threshold as MEDIUM. The
    shared evaluation helper uses each burst's peak against global alert P90/P99
    and the host's own P90, with a Bloom flag escalating the top tier.
    """
    return build_alerts(events, threshold, communities or {})


def community_map():
    """Source IP -> community id, cached for a minute.

    The id comes from the latest scored window, the same source the incident
    artifact uses, so the live grouping and the stored grouping agree.
    """
    import time

    global _GRAPH_CACHE
    now = time.time()
    if _GRAPH_CACHE.get("at", 0) > now - 60:
        return _GRAPH_CACHE.get("map", {})
    try:
        from api.insights import latest_communities

        mapping = latest_communities()
    except Exception:
        mapping = {}
    _GRAPH_CACHE = {"at": now, "map": mapping}
    return mapping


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
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    events = apply_filters(events, attack_types, start, end)
    alerts = compute_live_alerts(events, threshold, community_map())

    sorted_alerts = sorted(alerts, key=lambda x: x.get('time', ''), reverse=True)
    return jsonify(sorted_alerts)


@app.route('/api/incidents', methods=['GET'])
def get_incidents():
    """Group current-threshold alerts into incidents for the Alerts page."""
    attack_types, start, end, threshold = parse_filters()
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    events = apply_filters(events, attack_types, start, end)
    alerts = compute_live_alerts(events, threshold, community_map())
    incidents = group_incidents(alerts)
    return jsonify({
        "available": True,
        "threshold": threshold,
        "summary": summarize(alerts, incidents),
        "incidents": incidents,
    })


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

    payload = {
        "ip": ip,
        "found": len(ip_events) > 0,
        "is_known_bad": is_known_bad,
        "bloom_filter": bf_details,
        "total_events": len(ip_events),
        "attack_type_breakdown": breakdown,
        "max_attack_rate_seen": round(max_rate, 2),
        "aggregated_record": agg_record,
        "recent_events": recent_events
    }
    # Risk timeline, PageRank, threat-intel join and SHAP explanations all
    # come from precomputed artifacts. Missing artifacts produce
    # {"available": false} blocks, never invented values.
    payload.update(investigate_extras(ip))
    return jsonify(payload)


@app.route('/api/graph', methods=['GET'])
def get_graph():
    try:
        data = get_graph_data_for_ui()
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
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
    artifact = read_artifact("eval/classifier_metrics.json")
    if artifact:
        payload = {k: v for k, v in artifact.items() if k != "meta"}
        payload["generated_at"] = artifact.get("meta", {}).get("generated_at")
        return jsonify(payload)
    metrics_path = os.path.join(BASE_DIR, "data", "processed", "model_metrics.json")
    if os.path.exists(metrics_path):
        with open(metrics_path, 'r') as f:
            return jsonify(json.load(f))
    return jsonify({"trained": False})


@app.route('/api/train', methods=['POST'])
def train_model():
    """Retrain the interactive per-IP classifier on the temporal split.

    The model is still a lightweight scikit-learn pass over the aggregated
    features (a Spark job per HTTP request is not practical), but it now uses
    the same Mon-Wed / Thu-Fri split as the rest of the project and writes the
    full confusion matrix and per-class metrics into an artifact.
    """
    records = load_aggregated_features()
    if len(records) < 10:
        return jsonify({"error": "Not enough aggregated data. Run the batch pipeline first."}), 400
    try:
        result = classifier_metrics.compute(records)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    metrics_path = os.path.join(BASE_DIR, "data", "processed", "model_metrics.json")
    with open(metrics_path, "w") as f:
        json.dump(result, f, indent=2)

    # Keep the dashboard read path artifact-first, even when the user retrains
    # from the browser rather than running the evaluation job.
    classifier_metrics.write(records)
    result["trained_at"] = dt.utcnow().isoformat()
    return jsonify(result)


if __name__ == '__main__':
    # debug is opt-in: the auto-reloader keeps a second process alive, which
    # makes the demo server hard to stop cleanly from a run script.
    app.run(port=5001, debug=os.environ.get('FLASK_DEBUG') == '1')
