"""Reduce-side natural-join mapper: tag flow records and intel records by IP.

Input (stdin, JSONL) has two record types:
  {"record_type": "flow",  "src_ip": ..., "dst_ip": ..., ...}
  {"record_type": "intel", "ip": ...}

Emits ``ip \t FLOW|INTEL \t <json>`` for each side of the join. A flow is
emitted for both its src and dst so a flow touching a known-bad IP on either
side joins; the reducer de-duplicates the (flow, match_side) pairs.
"""
import json
import sys


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind = record.get("record_type")
        if kind == "intel":
            ip = record.get("ip")
            if ip:
                print(f"{ip}\tINTEL\t{json.dumps({'ip': ip})}")
        elif kind == "flow":
            payload = {k: v for k, v in record.items() if k != "record_type"}
            for side, ip in (("src", payload.get("src_ip")), ("dst", payload.get("dst_ip"))):
                if ip:
                    payload["match_field"] = side
                    print(f"{ip}\tFLOW\t{json.dumps(payload, sort_keys=True)}")


if __name__ == "__main__":
    main()
