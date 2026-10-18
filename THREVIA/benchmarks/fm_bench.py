"""Flajolet-Martin: estimated vs exact distinct source IPs per time window.

A sketch is built per window (the same way risk/features.py builds one per
host-window), then compared with the exact set size. Two estimators are
reported:
  * ``mean``: canonical 2^(mean R) / phi
  * ``median_of_means``: median of per-group canonical estimates (groups=4)
The point of the second is to show whether averaging more hash functions
actually helps on this data instead of asserting that it does.

Run: python -m benchmarks.fm_bench
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from benchmarks.common import base_parser, load, rel_error, summarize_errors
from common.io_utils import write_artifact
from streaming.flajolet_martin import FlajoletMartin

HASH_COUNTS = (8, 16, 32)
WINDOWS = (5, 15, 60)
SYNTHETIC_SIZES = (100_000, 1_000_000, 10_000_000)
SYNTHETIC_HASHES = 16


def _floor(ts: datetime, minutes: int) -> str:
    floored = (ts.hour * 60 + ts.minute) // minutes * minutes
    return ts.replace(hour=floored // 60, minute=floored % 60, second=0).isoformat()


def run(args) -> dict:
    events = load(args)
    if not events:
        raise SystemExit("No events loaded")

    parsed = []
    for event in events:
        try:
            ts = datetime.fromisoformat(event["timestamp"])
        except (KeyError, TypeError, ValueError):
            continue
        parsed.append((ts, event.get("src_ip")))

    tables = []
    for window_minutes in WINDOWS:
        exact = defaultdict(set)
        for ts, ip in parsed:
            if ip:
                exact[_floor(ts, window_minutes)].add(ip)

        for num_hashes in HASH_COUNTS:
            mean_errors, median_errors = [], []
            examples = []
            for window, ips in sorted(exact.items()):
                fm = FlajoletMartin(num_hashes=num_hashes)
                for ip in ips:
                    fm.add(ip)
                estimate = fm.estimate()
                median_estimate = fm.estimate_median_of_means(groups=4)
                mean_errors.append(rel_error(estimate, len(ips)))
                median_errors.append(rel_error(median_estimate, len(ips)))
                if len(examples) < 5:
                    examples.append({
                        "window": window,
                        "exact_distinct": len(ips),
                        "mean_estimate": round(estimate, 2),
                        "median_of_means_estimate": round(median_estimate, 2),
                    })
            mean_summary = summarize_errors(mean_errors)
            median_summary = summarize_errors(median_errors)
            tables.append({
                "window_minutes": window_minutes,
                "num_hashes": num_hashes,
                "mean_estimator": mean_summary,
                "median_of_means_estimator": median_summary,
                "examples": examples,
            })

    # Real CICIDS windows only contain tens of distinct hosts, where FM is
    # expected to be poor. The synthetic stream shows the same estimator on
    # the cardinalities FM was designed for, without hiding the real-data bars.
    synthetic = []
    for size in SYNTHETIC_SIZES:
        fm = FlajoletMartin(num_hashes=SYNTHETIC_HASHES)
        for index in range(size):
            fm.add(f"host-{index}")
        mean_estimate = fm.estimate()
        median_estimate = fm.estimate_median_of_hashes()
        mom_estimate = fm.estimate_median_of_means(groups=4)
        synthetic.append({
            "distinct_items": size,
            "num_hashes": SYNTHETIC_HASHES,
            "mean_estimate": round(mean_estimate, 2),
            "mean_relative_error": round(rel_error(mean_estimate, size), 6),
            "median_of_hashes_estimate": round(median_estimate, 2),
            "median_of_hashes_relative_error": round(rel_error(median_estimate, size), 6),
            "median_of_means_estimate": round(mom_estimate, 2),
            "median_of_means_relative_error": round(rel_error(mom_estimate, size), 6),
        })

    best = min(
        (row for row in tables if row["window_minutes"] == 5),
        key=lambda row: row["mean_estimator"]["mean_relative_error"] or 9e9,
    )
    return {
        "results": tables,            "synthetic": {
            "method": "sequential unique host IDs, one fresh FM sketch per size; median of per-hash estimates is shown",
            "num_hashes": SYNTHETIC_HASHES,
            "results": synthetic,
        },
        "best_5min_config": {
            "num_hashes": best["num_hashes"],
            "mean_relative_error": best["mean_estimator"]["mean_relative_error"],
        },
        "notes": {
            "sketch": "one sketch per (window) over source IPs, like the per-host sketches in risk/features.py",
            "caveat": "FM is designed for large cardinalities; these windows contain tens of hosts, "
                      "so absolute errors are large in relative terms. Reported as measured.",
            "synthetic": "The synthetic curve is the large-cardinality comparison; it is not real CICIDS traffic.",
        },
    }


def main():
    args = base_parser(__doc__).parse_args()
    payload = run(args)
    write_artifact("benchmarks/fm.json", payload, generator="benchmarks.fm_bench",
                   params={"sample_frac": args.sample_frac, "limit": args.limit},
                   rows=len(payload["results"]))
    print(f"FM benchmark: {len(payload['results'])} configurations")


if __name__ == "__main__":
    main()
