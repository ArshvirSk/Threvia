import sys
import json
from collections import OrderedDict

def reducer():
    """
    Reads mapper output from STDIN and aggregates features per (src_ip, date).

    NOTE on grouping: real Hadoop Streaming guarantees all records for a key
    arrive consecutively (the shuffle/sort phase does this), which is what
    lets a textbook reducer stream through once and flush on key-change. When
    running `python mapper.py | python reducer.py` locally WITHOUT an explicit
    `sort -k1,1` in between, that guarantee does not hold -- the previous
    version of this reducer assumed it did, and would silently fragment a
    single IP's stats into multiple partial records whenever that IP's rows
    weren't already consecutive in the input. This version aggregates into a
    dict keyed by (src_ip, date) instead, so it produces correct output either
    way (piped through `sort` or not).
    """
    groups = OrderedDict()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            key, value_str = line.split('\t', 1)
            src_ip, date_part = key.split('|', 1)
            bytes_sent, bytes_recv, duration, attack_type = value_str.split(',')

            bytes_sent = int(bytes_sent)
            bytes_recv = int(bytes_recv)
            duration = float(duration)

            if key not in groups:
                groups[key] = {
                    "src_ip": src_ip,
                    "date": date_part,
                    "total_bytes_sent": 0,
                    "total_bytes_recv": 0,
                    "total_duration": 0.0,
                    "connection_count": 0,
                    "attacks": []
                }

            g = groups[key]
            g["total_bytes_sent"] += bytes_sent
            g["total_bytes_recv"] += bytes_recv
            g["total_duration"] += duration
            g["connection_count"] += 1
            if attack_type != 'BENIGN':
                g["attacks"].append(attack_type)

        except ValueError:
            pass

    for g in groups.values():
        output_record(g)

def output_record(g):
    attacks = g["attacks"]
    # Determine majority attack type if any (within this src_ip's single day,
    # so it no longer has to arbitrate between attack types run on different days)
    dominant_attack = "BENIGN"
    if attacks:
        dominant_attack = max(set(attacks), key=attacks.count)

    count = g["connection_count"]
    result = {
        "src_ip": g["src_ip"],
        "date": g["date"],
        "total_bytes_sent": g["total_bytes_sent"],
        "total_bytes_recv": g["total_bytes_recv"],
        "total_duration": round(g["total_duration"], 3),
        "connection_count": count,
        "avg_bytes_sent": round(g["total_bytes_sent"] / count, 2) if count > 0 else 0,
        "avg_bytes_recv": round(g["total_bytes_recv"] / count, 2) if count > 0 else 0,
        "label": dominant_attack,
        "is_attacker": 1 if attacks else 0
    }

    print(json.dumps(result))

if __name__ == "__main__":
    reducer()
