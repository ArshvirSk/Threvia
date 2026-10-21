"""Map-only selection: dst_port in a set AND bytes_sent > threshold.

Environment (or Hadoop -cmdenv):
  SELECT_PORTS      comma-separated port set, e.g. "22,53,80,443"
  SELECT_MIN_BYTES  exclusive lower bound on bytes_sent

A map-only job needs no reducer: the filters are row-local predicates.
"""
import json
import os
import sys


def main():
    ports = {int(p) for p in os.environ.get("SELECT_PORTS", "22,53,80,443").split(",") if p}
    min_bytes = int(os.environ.get("SELECT_MIN_BYTES", "1000"))

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("record_type") == "intel":
            continue
        try:
            port = int(record.get("dst_port"))
        except (TypeError, ValueError):
            continue
        if port in ports and int(record.get("bytes_sent") or 0) > min_bytes:
            record.pop("record_type", None)
            print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main()
