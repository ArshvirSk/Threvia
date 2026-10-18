"""PageRank mapper: emits partial products of M * v.

Reads normalised edges ``src \\t dst \\t probability`` on stdin. The current
PageRank vector, alpha, N and dangling mass are supplied through environment
variables (a Hadoop Streaming job passes them with -files / -cmdenv).

Emits:
  v \\t alpha * v[u] * M[v][u]     for every edge u -> v
  n \\t base                        once per node, so dangling/no-in-edge nodes
                                    still receive the teleport/dangling mass

Base is emitted only by partition 0 (or a single local mapper), because on a
cluster every mapper reads the whole vector file and would otherwise add the
base once per mapper.
"""
import os
import sys


def main():
    vector_path = os.environ["PAGERANK_VECTOR"]
    alpha = float(os.environ["PAGERANK_ALPHA"])
    n = int(os.environ["PAGERANK_N"])
    dangling_mass = float(os.environ.get("PAGERANK_DANGLING_MASS", "0"))

    vector = {}
    with open(vector_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            node, score = line.split("\t")
            vector[node] = float(score)

    partition = os.environ.get("mapreduce_task_partition", "0")
    if partition == "0":
        base = (1 - alpha) / n + alpha * dangling_mass / n
        for node in vector:
            print(f"{node}\t{base:.12f}")

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            src, dst, probability = line.split("\t")
        except ValueError:
            continue
        score = vector.get(src, 0.0)
        if score == 0.0:
            continue
        print(f"{dst}\t{alpha * score * float(probability):.12f}")


if __name__ == "__main__":
    main()
