"""DGIM: estimated vs exact counts over sliding windows of several sizes.

The stream is the real event sequence (1 = attack event, 0 = benign), so the
window contents are exactly what the deployed detector would see. Every 20
positions we compare the DGIM estimate with the exact count in the last N
positions, check the 50% error bound, and record bucket memory.

Run: python -m benchmarks.dgim_bench
"""
from __future__ import annotations

from benchmarks.common import base_parser, load, rel_error, summarize_errors
from common.io_utils import write_artifact
from streaming.dgim import DGIMCounter

WINDOW_SIZES = (64, 256, 1024, 4096)
SAMPLE_EVERY = 20


def run(args) -> dict:
    events = load(args)
    if not events:
        raise SystemExit("No events loaded")
    bits = [0 if event.get("attack_type", "BENIGN") == "BENIGN" else 1 for event in events]

    results = []
    for window_size in WINDOW_SIZES:
        counter = DGIMCounter(window_size=window_size)
        errors, violations, memory = [], 0, []
        examples = []
        for position, bit in enumerate(bits):
            counter.advance_to(position, bit=bit)
            memory.append(counter.memory_used())
            if position < window_size or position % SAMPLE_EVERY != 0:
                continue
            exact = sum(bits[position - window_size + 1:position + 1])
            estimate = counter.count()
            if exact > 0:
                error = rel_error(estimate, exact)
                errors.append(error)
                if error > 0.5:
                    violations += 1
            if len(examples) < 6:
                examples.append({
                    "position": position,
                    "exact_in_window": exact,
                    "dgim_estimate": round(estimate, 2),
                    "absolute_error": round(abs(estimate - exact), 2),
                    "buckets": counter.memory_used(),
                })

        summary = summarize_errors(errors)
        results.append({
            "window_size_events": window_size,
            "samples": summary.pop("windows_measured"),
            **summary,
            "bound": 0.5,
            "bound_violations": violations,
            "bound_violation_rate": round(violations / len(errors), 4) if errors else None,
            "avg_buckets": round(sum(memory) / len(memory), 2) if memory else 0,
            "max_buckets": max(memory) if memory else 0,
            "log2_window": round(window_size.bit_length() - 1, 1),
            "examples": examples,
        })

    return {
        "stream_events": len(bits),
        "attack_events": sum(bits),
        "results": results,
        "notes": {
            "bound": "DGIM guarantees at most 50% relative error; violations are counted, not hidden",
            "memory": "buckets held; theoretical bound is O(log^2 N), at most 2 per power of two",
        },
    }


def main():
    args = base_parser(__doc__).parse_args()
    payload = run(args)
    write_artifact("benchmarks/dgim.json", payload, generator="benchmarks.dgim_bench",
                   params={"sample_frac": args.sample_frac, "limit": args.limit},
                   rows=len(payload["results"]))
    print(f"DGIM benchmark: {len(payload['results'])} window sizes")


if __name__ == "__main__":
    main()
