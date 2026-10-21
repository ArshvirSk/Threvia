"""PageRank as repeated matrix-vector multiplication, implemented by MapReduce.

Math
----
The communication graph is turned into a column-stochastic transition matrix
M: for an edge u -> v with weight w(u,v), M[v][u] = w(u,v) / out_weight(u).
PageRank is the fixed point of

    v_{t+1} = alpha * M v_t + (1 - alpha) * (1/N) + alpha * dangling_mass / N

where dangling nodes (out_weight = 0) are treated as jumping uniformly to all
N nodes. Each iteration is one matrix-vector product M v, which is exactly the
"matrix-vector multiplication by MapReduce" pattern from Module 2:

  map:    for edge (u -> v) emit (v, alpha * v[u] * M[v][u])
          emit (n, base) once per node so nodes with no in-edges still appear
  reduce: sum all contributions per row v

The reducer sums one row of the product, so the shuffle is the transpose that
matrix-vector multiplication by rows needs.

Normalisation happens once before iteration 1 (weights and out-degrees are
static). Convergence is measured by L1 change of the vector.
"""
from __future__ import annotations

import math
import os
import subprocess
import sys
import tempfile
from collections import Counter

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAPPER = os.path.join(BASE_DIR, "mapreduce", "pagerank_mapper.py")
REDUCER = os.path.join(BASE_DIR, "mapreduce", "pagerank_reducer.py")


def build_edge_counts(events) -> Counter:
    """(src, dst) -> flow count, over every event in the input."""
    edges = Counter()
    for event in events:
        src, dst = event.get("src_ip"), event.get("dst_ip")
        if src and dst:
            edges[(src, dst)] += 1
    return edges


def normalize(edge_counts: Counter):
    """Column-stochastic transition probabilities + outgoing weight totals."""
    out_weight = Counter()
    for (src, _), weight in edge_counts.items():
        out_weight[src] += weight

    nodes = set()
    probabilities = []
    for (src, dst), weight in sorted(edge_counts.items()):
        nodes.add(src)
        nodes.add(dst)
        probabilities.append((src, dst, weight / out_weight[src]))

    nodes = sorted(nodes)
    return nodes, out_weight, probabilities


def _write_lines(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")


def _shuffle(lines: bytes) -> bytes:
    rows = [line for line in lines.splitlines() if line.strip()]
    rows.sort(key=lambda line: line.split(b"\t", 1)[0])
    return b"\n".join(rows) + b"\n"


def run_pagerank(edge_counts: Counter, alpha: float = 0.85, tol: float = 1e-6,
                 max_iter: int = 100, verbose: bool = False) -> dict:
    """Iterate the MapReduce job until the L1 change is below ``tol``."""
    nodes, out_weight, probabilities = normalize(edge_counts)
    if not nodes:
        return {"scores": {}, "iterations": 0, "converged": True, "l1": 0.0,
                "nodes": 0, "edges": 0}

    n = len(nodes)
    vector = {node: 1.0 / n for node in nodes}
    dangling = [node for node in nodes if out_weight[node] == 0]

    env = dict(os.environ)
    env.setdefault("PYSPARK_PYTHON", sys.executable)
    with tempfile.TemporaryDirectory(prefix="threvia_pagerank_") as workdir:
        edge_path = os.path.join(workdir, "edges.tsv")
        vector_path = os.path.join(workdir, "vector.tsv")
        _write_lines(edge_path, [f"{src}\t{dst}\t{prob:.12f}" for src, dst, prob in probabilities])
        env["PAGERANK_VECTOR"] = vector_path
        env["PAGERANK_ALPHA"] = str(alpha)
        env["PAGERANK_N"] = str(n)

        l1 = math.inf
        iteration = 0
        for iteration in range(1, max_iter + 1):
            dangling_mass = sum(vector[node] for node in dangling)
            env["PAGERANK_DANGLING_MASS"] = str(dangling_mass)
            _write_lines(vector_path, [f"{node}\t{score:.12f}" for node, score in vector.items()])

            with open(edge_path, "rb") as src:
                mapped = subprocess.run(
                    [sys.executable, MAPPER], stdin=src,
                    stdout=subprocess.PIPE, env=env, check=True,
                )
            shuffled = _shuffle(mapped.stdout)
            reduced = subprocess.run(
                [sys.executable, REDUCER], input=shuffled,
                stdout=subprocess.PIPE, env=env, check=True,
            )

            new_vector = {}
            for line in reduced.stdout.decode().splitlines():
                if not line.strip():
                    continue
                node, score = line.split("\t")
                new_vector[node] = float(score)

            # Nodes emitted only by the graph (should not happen) fall back to
            # the uniform teleport probability.
            base = (1 - alpha) / n + alpha * dangling_mass / n
            for node in nodes:
                new_vector.setdefault(node, base)

            l1 = sum(abs(new_vector[node] - vector[node]) for node in nodes)
            vector = new_vector
            if verbose:
                print(f"  iteration {iteration}: L1={l1:.3e}")
            if l1 < tol:
                break

    return {
        "scores": vector,
        "iterations": iteration,
        "converged": l1 < tol,
        "l1": l1,
        "nodes": n,
        "edges": len(probabilities),
        "dangling_nodes": len(dangling),
        "alpha": alpha,
        "tolerance": tol,
    }


def validate_against_networkx(edge_counts: Counter, scores: dict) -> dict:
    import networkx as nx

    graph = nx.DiGraph()
    for (src, dst), weight in edge_counts.items():
        graph.add_edge(src, dst, weight=weight)
    reference = nx.pagerank(graph, alpha=0.85, weight="weight", tol=1e-10, max_iter=500)
    diffs = [abs(scores[node] - reference[node]) for node in reference]
    max_diff = max(diffs) if diffs else 0.0
    return {
        "networkx_max_abs_diff": max_diff,
        "tolerance": 1e-4,
        "passed": max_diff < 1e-4,
    }
