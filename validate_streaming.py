# Validate the three streaming algorithms on real THREVIA data (read-only wrt data/processed).
import json, math, os, sys, random

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "THREVIA")
sys.path.insert(0, base)

from streaming.bloom_filter import BloomFilter, load_bloom_filter
from streaming.flajolet_martin import FlajoletMartin
from streaming.dgim import DecayingWindow

# ---------- 1) Bloom filter: real FPR on 50k stream ----------
ref = os.path.join(base, "data/reference/malicious_ips.txt")
bf = load_bloom_filter(ref)
raw = [json.loads(l) for l in open(os.path.join(base, "data/raw/network_traffic.json"), encoding="utf-8")]
benign = [e["src_ip"] for e in raw if e.get("attack_type") == "BENIGN"]
attackers = [e["src_ip"] for e in raw if e.get("attack_type") != "BENIGN"]
fp = sum(1 for ip in benign if bf.check(ip))
tp = sum(1 for ip in attackers if bf.check(ip))
print(f"BLOOM: m={bf.size} bits, k={bf.hash_count} hashes, target p=0.01")
print(f"  benign tested: {len(benign)}, false positives: {fp}, measured FPR: {fp/len(benign)*100:.4f}%")
print(f"  attacker IPs tested: {len(attackers)}, true positives: {tp}, detection: {tp/len(attackers)*100:.2f}%")

# ---------- 2) FM distinct-attacker estimation on the real stream ----------
unique_attackers = sorted(set(attackers))
truth = len(unique_attackers)
est_by_k = {}
for k in (5, 15):
    fm = FlajoletMartin(num_hashes=k)
    for ip in attackers:
        fm.add(ip)
    est_by_k[k] = fm.estimate()
print(f"FM: true distinct attacker IPs = {truth}")
for k, est in est_by_k.items():
    print(f"  num_hashes={k}: estimate={est:.2f}  error={abs(est-truth)/truth*100:.1f}%")

# ---------- 3) Decaying-window spike replay with measured alert count ----------
SIM_THRESHOLD = 10.0
win = DecayingWindow(decay_rate=0.95)
events = sorted(raw, key=lambda e: e.get("timestamp", ""))
from datetime import datetime
alerts = 0
was_above = {}
peak = 0.0
for e in events:
    try:
        ts = datetime.fromisoformat(e["timestamp"]).timestamp()
    except (KeyError, ValueError, TypeError):
        continue
    atk = e.get("attack_type") != "BENIGN" or e["src_ip"] in set(
        l.strip() for l in open(ref) if l.strip())
    rate = win.add_event(e["src_ip"], ts, is_attack=atk)
    peak = max(peak, rate)
    crossed = rate > SIM_THRESHOLD
    if crossed and not was_above.get(e["src_ip"], False):
        alerts += 1
    was_above[e["src_ip"]] = crossed
print(f"DECAY: replay of {len(events)} events, threshold={SIM_THRESHOLD}, rising-edge alerts={alerts}")
print(f"  peak decayed rate observed: {peak:.1f}")

# ---------- 4) FM self-test (synthetic, like module's __main__) ----------
fm = FlajoletMartin(num_hashes=10)
for i in range(1000):
    fm.add(f"192.168.1.{i}")
    if i % 2 == 0:
        fm.add(f"192.168.1.{i}")
print(f"FM self-test: actual=1000, estimated={fm.estimate():.2f}")
