"""Projection mapper: keep only (src_ip, dst_port) from a flow record."""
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
        src, port = record.get("src_ip"), record.get("dst_port")
        if src is not None and port is not None:
            print(f"{src}\t{port}")


if __name__ == "__main__":
    main()
