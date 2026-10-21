"""Local MapReduce driver for the per-(src_ip, date) feature aggregation.

This is the same mapper/reducer pair that runs under Hadoop Streaming; the
driver only adds the shuffle (sort) step that Hadoop would otherwise provide.
It also knows how to submit the job to a real cluster when one is configured:

    python batch/run_mapreduce.py --hadoop

On a pseudo-distributed single machine (the documented lab setup) the local
pipe is used instead, which is what the dashboard artifacts come from.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAPPER = os.path.join(BASE_DIR, "batch", "mapper.py")
REDUCER = os.path.join(BASE_DIR, "batch", "reducer.py")
DEFAULT_INPUT = os.path.join(BASE_DIR, "data", "raw", "network_traffic.json")
DEFAULT_OUTPUT = os.path.join(BASE_DIR, "data", "processed", "aggregated_features.json")


def run_local(input_path: str, output_path: str) -> int:
    """mapper -> shuffle(sort -k1,1) -> reducer, exactly like Hadoop Streaming.

    The shuffle is done in Python instead of shelling out to `sort`: on Windows
    `sort` resolves to System32's cmd sort (which rejects -t/-k), and a closed
    downstream pipe made the mapper fail with BrokenPipe. Sorting bytes in
    memory is fine at lab scale and is the same key ordering Hadoop applies.
    """
    env = dict(os.environ)
    with open(input_path, "r", encoding="utf-8") as src:
        mapper = subprocess.run(
            [sys.executable, MAPPER], stdin=src, stdout=subprocess.PIPE, env=env
        )
    if mapper.returncode:
        raise SystemExit(f"mapper failed with exit code {mapper.returncode}")

    lines = [line for line in mapper.stdout.splitlines() if line.strip()]
    lines.sort(key=lambda line: line.split(b"\t", 1)[0])

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as out:
        reducer = subprocess.run(
            [sys.executable, REDUCER], input=b"\n".join(lines) + b"\n",
            stdout=out, env=env,
        )
    if reducer.returncode:
        raise SystemExit(f"reducer failed with exit code {reducer.returncode}")
    return sum(1 for _ in open(output_path, "r", encoding="utf-8"))


def run_hadoop(input_path: str, output_path: str) -> int:
    """Submit the identical scripts through hadoop-streaming.jar.

    Requires HADOOP_HOME (or `hadoop` on PATH) plus HDFS paths. Input/output
    arguments are passed through as given by the caller, i.e. --input hdfs:///...
    """
    hadoop = shutil.which("hadoop")
    if not hadoop:
        raise SystemExit("--hadoop requested but `hadoop` is not on PATH")
    hdfs_out = output_path
    cmd = [
        hadoop, "jar", os.path.join(os.environ.get("HADOOP_HOME", ""),
                                    "share/hadoop/tools/lib/hadoop-streaming-*.jar"),
        "-files", f"{MAPPER},{REDUCER}",
        "-mapper", "python3 mapper.py",
        "-reducer", "python3 reducer.py",
        "-input", input_path,
        "-output", hdfs_out,
    ]
    print("Submitting:", " ".join(cmd))
    return subprocess.call(cmd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default=DEFAULT_INPUT)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--sample-frac", type=float, default=1.0,
                        help="not used by the Hadoop path; local only")
    parser.add_argument("--hadoop", action="store_true",
                        help="submit to a configured Hadoop cluster instead of a local pipe")
    args = parser.parse_args()

    if args.hadoop:
        run_hadoop(args.input, args.output)
        return

    if args.sample_frac < 1.0:
        sys.path.insert(0, BASE_DIR)
        from common.io_utils import read_events
        sampled = args.output + ".sample"
        os.makedirs(os.path.dirname(sampled), exist_ok=True)
        with open(sampled, "w", encoding="utf-8") as f:
            for event in read_events(args.input, sample_frac=args.sample_frac):
                f.write(json.dumps(event) + "\n")
        input_path = sampled
    else:
        input_path = args.input

    count = run_local(input_path, args.output)
    if input_path != args.input:
        os.remove(input_path)
    print(f"MapReduce aggregation wrote {count:,} records to {args.output}")


if __name__ == "__main__":
    main()
