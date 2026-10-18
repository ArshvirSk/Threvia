from collections import Counter

import networkx as nx

from mapreduce.pagerank import (build_edge_counts, normalize, run_pagerank,
                                validate_against_networkx)


def _synthetic_edges():
    # Node e has no outgoing edges yet (a dangling node); it still receives mass.
    return Counter({
        ("a", "b"): 3,
        ("a", "c"): 1,
        ("b", "c"): 2,
        ("c", "a"): 1,
        ("d", "a"): 1,
        ("d", "e"): 1,
    })


def test_normalize_builds_a_column_stochastic_matrix():
    edges = _synthetic_edges()
    nodes, out_weight, probabilities = normalize(edges)
    assert set(nodes) == {"a", "b", "c", "d", "e"}
    column_sums = {}
    for src, _, probability in probabilities:
        column_sums[src] = column_sums.get(src, 0.0) + probability
    for src, total in column_sums.items():
        assert abs(total - 1.0) < 1e-12, src
    assert out_weight["d"] == 2  # dangling node still has outgoing edges here


def test_pagerank_matches_networkx_within_tolerance():
    edges = _synthetic_edges()
    result = run_pagerank(edges, tol=1e-10, max_iter=300)
    graph = nx.DiGraph()
    for (src, dst), weight in edges.items():
        graph.add_edge(src, dst, weight=weight)
    reference = nx.pagerank(graph, alpha=0.85, weight="weight", tol=1e-10, max_iter=500)

    for node in graph.nodes:
        assert abs(result["scores"][node] - reference[node]) < 1e-4
    assert result["converged"]
    assert abs(sum(result["scores"].values()) - 1.0) < 1e-9


def test_validation_reports_pass_for_the_mr_result():
    edges = _synthetic_edges()
    result = run_pagerank(edges, tol=1e-10, max_iter=300)
    validation = validate_against_networkx(edges, result["scores"])
    assert validation["passed"]
    assert validation["networkx_max_abs_diff"] < 1e-4


def test_edge_counts_skip_records_without_both_ips():
    events = [
        {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
        {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
        {"src_ip": None, "dst_ip": "2.2.2.2"},
    ]
    assert build_edge_counts(events) == Counter({("1.1.1.1", "2.2.2.2"): 2})
