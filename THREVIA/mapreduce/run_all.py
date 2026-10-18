"""Run the MapReduce PageRank job and the relational-algebra jobs.

    python -m mapreduce.run_all
    python -m mapreduce.run_all --sample-frac 0.3

Artifacts:
  artifacts/pagerank/scores.json
  artifacts/relational/known_bad_contacts.json
  artifacts/relational/selection.json
  artifacts/relational/projection.json
  artifacts/relational/set_ops.json
"""
from __future__ import annotations

import argparse
import sys
import time

import networkx as nx

from common.io_utils import (BLACKLIST_PATH, read_events, write_artifact)
from mapreduce.pagerank import (build_edge_counts, run_pagerank,
                                validate_against_networkx)
from mapreduce.relational import (attacker_sets, join_flows_with_intel,
                                  project_unique_pairs, select_flows)

SELECT_PORTS = (22, 53, 80, 443)
SELECT_MIN_BYTES = 1000
CONTACT_CAP = 3000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-frac", type=float, default=1.0)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--alpha", type=float, default=0.85)
    parser.add_argument("--tolerance", type=float, default=1e-6)
    parser.add_argument("--max-iter", type=int, default=100)
    args = parser.parse_args()

    started = time.time()
    events = list(read_events(sample_frac=args.sample_frac, limit=args.limit))
    if not events:
        raise SystemExit("No events found in data/raw/network_traffic.json")
    print(f"Loaded {len(events):,} events")

    # ---- PageRank --------------------------------------------------------
    print("PageRank: normalising the communication graph")
    edge_counts = build_edge_counts(events)
    result = run_pagerank(edge_counts, alpha=args.alpha,
                          tol=args.tolerance, max_iter=args.max_iter)
    validation = validate_against_networkx(edge_counts, result["scores"])
    ranked = sorted(result["scores"].items(), key=lambda pair: -pair[1])
    scores = [
        {"rank": rank, "host": host, "score": round(score, 10)}
        for rank, (host, score) in enumerate(ranked, start=1)
    ]
    write_artifact("pagerank/scores.json", {
        "alpha": args.alpha,
        "iterations": result["iterations"],
        "converged": result["converged"],
        "l1_change": result["l1"],
        "graph": {
            "nodes": result["nodes"],
            "edges": result["edges"],
            "dangling_nodes": result["dangling_nodes"],
        },
        "validation": validation,
        "scores": scores,
    }, generator="mapreduce.pagerank",
        params={"sample_frac": args.sample_frac, "limit": args.limit,
                "alpha": args.alpha, "tolerance": args.tolerance,
                "max_iter": args.max_iter},
        rows=len(scores))
    print(f"PageRank: {len(scores):,} hosts, {result['iterations']} iterations, "
          f"nx max diff={validation['networkx_max_abs_diff']:.2e}")

    # ---- Relational algebra ---------------------------------------------
    with open(BLACKLIST_PATH, "r", encoding="utf-8") as f:
        intel_ips = {line.strip() for line in f if line.strip()}

    print("Natural join: flows x threat intel")
    join_result = join_flows_with_intel(events, intel_ips)
    write_artifact("relational/known_bad_contacts.json", {
        "source": "threat_intel_join",
        "join_type": "reduce-side natural join on IP (src OR dst)",
        "intel_ips": sorted(intel_ips),
        "matched_join_rows": join_result["matched_join_rows"],
        "matched_flows": join_result["matched_flows"],
        "unique_contacts": join_result["unique_contacts"],
        "unique_known_bad_ips": join_result["unique_known_bad_ips"],
        "match_field_counts": join_result["match_field_counts"],
        "truncated": len(join_result["contacts"]) > CONTACT_CAP,
        "contacts": join_result["contacts"][:CONTACT_CAP],
    }, generator="mapreduce.relational_join",
        params={"sample_frac": args.sample_frac, "intel_ips": len(intel_ips)},
        rows=len(join_result["contacts"]))
    print(f"  matched flows={join_result['matched_flows']:,} "
          f"join rows={join_result['matched_join_rows']:,} "
          f"contacts={join_result['unique_contacts']:,}")

    print("Selection: dst_port in set AND bytes > threshold")
    selected = select_flows(events, ports=SELECT_PORTS, min_bytes=SELECT_MIN_BYTES)
    by_port = {}
    for row in selected:
        by_port[str(row.get("dst_port"))] = by_port.get(str(row.get("dst_port")), 0) + 1
    write_artifact("relational/selection.json", {
        "criteria": {"dst_ports": list(SELECT_PORTS), "min_bytes_exclusive": SELECT_MIN_BYTES},
        "selected_flows": len(selected),
        "selectivity": round(len(selected) / len(events), 4),
        "by_port": by_port,
        "sample": selected[:50],
    }, generator="mapreduce.relational_selection",
        params={"sample_frac": args.sample_frac}, rows=len(selected))
    print(f"  selected={len(selected):,} ({len(selected) / len(events):.2%})")

    print("Projection: unique (src_ip, dst_port) pairs")
    pairs = project_unique_pairs(selected)
    write_artifact("relational/projection.json", {
        "projected_from": "relational/selection.json",
        "unique_pairs": len(pairs),
        "sample": pairs[:50],
    }, generator="mapreduce.relational_projection",
        params={"sample_frac": args.sample_frac}, rows=len(pairs))
    print(f"  unique pairs={len(pairs):,}")

    print("Set operations: attackers on the last two days")
    days = sorted({event.get("timestamp", "")[:10] for event in events if event.get("timestamp")})
    day_a, day_b = days[-2], days[-1]
    sets = attacker_sets(events, day_a, day_b)
    write_artifact("relational/set_ops.json", sets,
                   generator="mapreduce.relational_setops",
                   params={"sample_frac": args.sample_frac},
                   rows=sets["union"])
    print(f"  {day_b} vs {day_a}: union={sets['union']} intersection={sets['intersection']} "
          f"new={sets['difference_b_minus_a']}")

    print(f"MapReduce jobs finished in {time.time() - started:.1f}s")


if __name__ == "__main__":
    main()
