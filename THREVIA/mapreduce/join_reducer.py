"""Reduce-side natural-join reducer.

For each IP key: if the intel side is present, every tagged flow is emitted
once, enriched with ``known_bad_ip``. Flows whose key has no intel record are
dropped, which is exactly the natural join on the IP attribute.
"""
import json
import sys


def main():
    current = None
    intel_present = False
    flows = []

    def emit():
        if current is None or not intel_present:
            return
        for flow in flows:
            flow["known_bad_ip"] = current
            print(json.dumps(flow, sort_keys=True))

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            ip, tag, payload = line.split("\t", 2)
        except ValueError:
            continue
        if ip != current:
            emit()
            current, intel_present, flows = ip, False, []
        if tag == "INTEL":
            intel_present = True
        else:
            flows.append(json.loads(payload))
    emit()


if __name__ == "__main__":
    main()
