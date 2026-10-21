"""Bloom filter: empirical false-positive rate vs (1 - e^(-kn/m))^k.

For each (n, m, k) configuration we insert n real IPs from the dataset (plus
synthetic fillers), then query 20,000 held-out non-members. The theoretical
rate is computed from the ACTUAL inserted count and the actual m/k, not from
the design target, so the comparison is fair even when the filter is
over-filled or under-provisioned.

Run: python -m benchmarks.bloom_bench [--sample-frac 1.0]
"""
from __future__ import annotations

import math
import time

from benchmarks.common import base_parser, load
from common.io_utils import write_artifact
from streaming.bloom_filter import BloomFilter

NEGATIVE_QUERIES = 20000


def _synthetic_ip(i: int) -> str:
    return f"203.0.{i // 250}.{i % 250 + 1}"


def _make_items(events, n):
    """Real IPs first, then synthetic fillers so every configuration has n."""
    seen, items = set(), []
    for event in events:
        for key in ("src_ip", "dst_ip"):
            ip = event.get(key)
            if ip and ip not in seen:
                seen.add(ip)
                items.append(ip)
        if len(items) >= n:
            break
    filler = 0
    while len(items) < n:
        if _synthetic_ip(filler) not in seen:
            items.append(_synthetic_ip(filler))
            seen.add(_synthetic_ip(filler))
        filler += 1
    return items[:n], seen


def run(args) -> dict:
    events = load(args)
    if not events:
        raise SystemExit("No events loaded; check data/raw/network_traffic.json")

    configs = []
    # Optimal m/k for the requested n and p.
    for n in (1000, 5000, 10000):
        for p in (0.01, 0.05):
            m = BloomFilter.get_size(n, p)
            k = BloomFilter.get_hash_count(m, n)
            configs.append((n, m, k, p, "optimal"))
    # Fixed-m sweep: isolates the effect of k at constant memory.
    for k in (1, 2, 3, 5, 8):
        configs.append((1000, 8000, k, None, "fixed-m-k-sweep"))

    rows = []
    for n, m, k, target_p, kind in configs:
        items, inserted = _make_items(events, n)
        bloom = BloomFilter(items_count=n, fp_prob=target_p or 0.01, size=m, hash_count=k)
        for item in items:
            bloom.add(item)

        false_negatives = sum(0 if bloom.check(item) else 1 for item in items)

        negatives = [f"198.18.{i // 250}.{i % 250 + 1}" for i in range(NEGATIVE_QUERIES)]
        negatives = [ip for ip in negatives if ip not in inserted]
        started = time.perf_counter()
        false_positives = sum(1 for ip in negatives if bloom.check(ip))
        elapsed = time.perf_counter() - started

        theoretical = bloom.theoretical_fp_rate(len(items))
        occupied = sum(1 for bit in bloom.bit_array if bit) / bloom.size
        rows.append({
            "config": kind,
            "n_inserted": len(items),
            "m_bits": bloom.size,
            "k_hashes": bloom.hash_count,
            "target_fp_prob": target_p,
            "theoretical_fpr": round(theoretical, 6),
            "empirical_fpr": round(false_positives / len(negatives), 6),
            "false_positives": false_positives,
            "negative_queries": len(negatives),
            "false_negatives": false_negatives,
            "bit_occupancy": round(occupied, 4),
            "bits_per_item": round(bloom.size / len(items), 2),
            "query_seconds": round(elapsed, 5),
            "queries_per_second": round(len(negatives) / elapsed, 1) if elapsed else None,
        })

    return {
        "configurations": rows,
        "notes": {
            "theoretical": "(1 - e^(-k*n/m))^k using the actual inserted count",
            "negatives": "held-out IPs never inserted (198.18.0.0/15 range)",
            "false_negatives": "must be 0; a Bloom filter never misses a member",
        },
    }


def main():
    args = base_parser(__doc__).parse_args()
    payload = run(args)
    write_artifact("benchmarks/bloom.json", payload, generator="benchmarks.bloom_bench",
                   params={"sample_frac": args.sample_frac, "limit": args.limit},
                   rows=len(payload["configurations"]))
    print(f"Bloom benchmark: {len(payload['configurations'])} configurations")


if __name__ == "__main__":
    main()
