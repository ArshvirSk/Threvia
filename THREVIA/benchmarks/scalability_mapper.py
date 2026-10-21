"""Hadoop Streaming mapper: per-source-IP traffic summary.

Reads JSON flow records on stdin, emits ``src_ip \t bytes_sent,dst_ip``.
The reducer is benchmarks/scalability_reducer.py. This is a real streaming job
that can be submitted with hadoop-streaming.jar; the benchmark driver runs it
locally through a pipe for the single-machine setup.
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
        src = record.get("src_ip")
        if not src:
            continue
        print(f"{src}\t{int(record.get('bytes_sent') or 0)},{record.get('dst_ip') or ''}")


if __name__ == "__main__":
    main()
