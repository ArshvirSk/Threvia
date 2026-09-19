import json
import os
import sys
from flask import Flask, jsonify
from flask_cors import CORS

# Add parent directory to path so we can import our modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient
from graph.graph_analytics import get_graph_data_for_ui

app = Flask(__name__)
CORS(app) # Enable CORS for all routes

def load_alerts():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    alerts_path = os.path.join(base_dir, "data", "processed", "alerts.json")
    if os.path.exists(alerts_path):
        with open(alerts_path, "r") as f:
            return json.load(f)
    return []

@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    alerts = load_alerts()
    
    total_events = len(events)
    detected_attacks = sum(1 for e in events if e.get('attack_type', 'BENIGN') != 'BENIGN')
    known_bad_hits = sum(1 for e in events if e.get('is_known_bad', False))
    
    # Calculate attack distribution
    distribution = {}
    for e in events:
        atype = e.get('attack_type', 'BENIGN')
        distribution[atype] = distribution.get(atype, 0) + 1
        
    return jsonify({
        "total_events": total_events,
        "detected_attacks": detected_attacks,
        "known_bad_hits": known_bad_hits,
        "attack_spikes": len(alerts),
        "distribution": distribution
    })

@app.route('/api/timeseries', methods=['GET'])
def get_timeseries():
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    
    # Group by minute for a cleaner chart
    ts_data = {}
    for e in events:
        ts_str = e.get('timestamp')
        if not ts_str: continue
        # Truncate to minute
        minute = ts_str[:16] # e.g. "2017-07-05T10:45"
        ts_data[minute] = ts_data.get(minute, 0) + 1
        
    # Format for Recharts
    formatted = [{"time": k, "count": v} for k, v in sorted(ts_data.items())]
    return jsonify(formatted)

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    alerts = load_alerts()
    # Return top 20 most recent
    sorted_alerts = sorted(alerts, key=lambda x: x.get('time', ''), reverse=True)[:20]
    return jsonify(sorted_alerts)

@app.route('/api/graph', methods=['GET'])
def get_graph():
    try:
        data = get_graph_data_for_ui()
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(port=5000, debug=True)
