import json
import time
import sys
from datetime import datetime
import os

# Adjust path to import from siblings
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from streaming.bloom_filter import load_bloom_filter
from streaming.dgim import DecayingWindow
from streaming.flajolet_martin import FlajoletMartin
from storage.db_client import DBClient

base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SPIKE_THRESHOLD = 10.0

def run_simulator(raw_data_path=os.path.join(base_dir, "data", "raw", "network_traffic.json"),
                  ref_data_path=os.path.join(base_dir, "data", "reference", "malicious_ips.txt"),
                  limit=None):
    """
    limit: optional cap on number of events to process, for a quick demo run.
    Defaults to None (process the whole file). The old hardcoded cap of 2000
    silently dropped every attack event, because network_traffic.json is
    sorted by timestamp and the first attack doesn't occur until row ~4737 --
    the first 2000 rows were, and always will be, 100% BENIGN.
    """
    print("Initializing Streaming Engine...")
    bf = load_bloom_filter(ref_data_path)
    spike_detector = DecayingWindow(decay_rate=0.95)
    fm_estimator = FlajoletMartin(num_hashes=15)
    db = DBClient(use_mongo=False)

    print(f"Reading from {raw_data_path}...")

    alerts = []
    # Tracks whether each host was already above the spike threshold on its
    # previous event, so we alert once per burst (rising edge) instead of
    # once per event while the host stays above threshold. Without this,
    # a single real spike floods alerts.json with dozens of near-identical
    # rows sharing the same minute-resolution timestamp.
    was_above_threshold = {}

    with open(raw_data_path, 'r') as f:
        lines = f.readlines()

    if limit is not None:
        lines = lines[:limit]

    start_sim_time = time.time()

    for i, line in enumerate(lines):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        src_ip = event.get('src_ip')
        timestamp_str = event.get('timestamp')
        attack_type = event.get('attack_type', 'BENIGN')
        try:
            ts = datetime.fromisoformat(timestamp_str).timestamp()
        except (TypeError, ValueError):
            ts = time.time()

        # 1. Bloom Filter Check
        is_known_bad = bf.check(src_ip)
        event['is_known_bad'] = is_known_bad

        # 2. DGIM/Decaying Window Spike Detection
        # We consider it a potential attack if it's known bad or a designated attack type
        is_attack = is_known_bad or attack_type != 'BENIGN'
        attack_rate = spike_detector.add_event(src_ip, ts, is_attack=is_attack)
        event['attack_rate'] = attack_rate

        crossed_now = attack_rate > SPIKE_THRESHOLD
        was_above = was_above_threshold.get(src_ip, False)
        if crossed_now and not was_above:
            severity = "HIGH" if attack_rate > SPIKE_THRESHOLD * 2 else "MEDIUM"
            label_note = f" [{attack_type}]" if attack_type != 'BENIGN' else ""
            alerts.append({
                "src_ip": src_ip,
                "ip": src_ip,  # kept for any code still reading the old field name
                "rate": round(attack_rate, 2),
                "time": timestamp_str,
                "severity": severity,
                "message": f"Attack rate spike ({attack_rate:.1f}) detected from {src_ip}{label_note}"
            })
        was_above_threshold[src_ip] = crossed_now

        # 3. Flajolet-Martin (distinct attacker estimation)
        if is_attack:
            fm_estimator.add(src_ip)

        # 4. Storage
        db.insert_event(event)

        if i % 500 == 0:
            print(f"Processed {i} events. Current distinct attackers est: {fm_estimator.estimate():.2f}")

    db.flush()
    end_sim_time = time.time()

    print(f"\nSimulation complete. Processed {len(lines)} events in {end_sim_time - start_sim_time:.2f}s.")
    print(f"Estimated distinct attackers (Flajolet-Martin): {fm_estimator.estimate():.2f}")
    print(f"Total Spikes detected: {len(alerts)}")

    # Save alerts
    alerts_path = os.path.join(base_dir, "data", "processed", "alerts.json")
    with open(alerts_path, "w") as f:
        json.dump(alerts, f)

if __name__ == "__main__":
    run_simulator()
