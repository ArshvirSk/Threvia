"""Streaming path: per-event latency and detection latency during replay.

Path measured (the same algorithms the simulator uses):
    Bloom filter membership -> DGIM per-host attack count -> FM sketch

For every event we time the whole check, then report p50/p95/p99 per-event
cost and events/sec. The old alert-latency tile was removed: a wall-clock gap
between the first attack event and the alert is not a meaningful latency here,
so only per-event path cost is reported.

Latency note: this is a file replay, so there is no network or Kafka transport
in the number. It measures the algorithmic path only -- stated explicitly in
the artifact so nobody quotes it as end-to-end network latency.

Run: python -m benchmarks.streaming_bench
"""
from __future__ import annotations

import time

from benchmarks.common import base_parser, load, percentile
from common.io_utils import BLACKLIST_PATH, write_artifact
from streaming.bloom_filter import load_bloom_filter
from streaming.dgim import DGIMCounter
from streaming.flajolet_martin import FlajoletMartin

SPIKE_THRESHOLD = 10
DGIM_WINDOW = 64
FM_HASHES = 16


def run(args) -> dict:
    events = load(args)
    if not events:
        raise SystemExit("No events loaded")

    bloom = load_bloom_filter(BLACKLIST_PATH)
    dgim = {}
    positions = {}
    fm = FlajoletMartin(num_hashes=FM_HASHES)
    was_above = {}

    per_event_ns = []
    alerts = 0
    distinct_attackers = set()

    replay_started = time.perf_counter()
    for event in events:
        started = time.perf_counter_ns()
        host = event.get("src_ip") or ""
        attack = event.get("attack_type", "BENIGN") != "BENIGN"

        known_bad = bloom.check(host)

        counter = dgim.get(host)
        if counter is None:
            counter = dgim[host] = DGIMCounter(window_size=DGIM_WINDOW)
            positions[host] = -1
        positions[host] += 1
        counter.advance_to(positions[host], bit=1 if (attack or known_bad) else 0)
        estimate = counter.count()

        if attack:
            fm.add(host)
            distinct_attackers.add(host)

        above = estimate > SPIKE_THRESHOLD
        if above and not was_above.get(host, False):
            alerts += 1
        was_above[host] = above

        per_event_ns.append(time.perf_counter_ns() - started)

    total_seconds = time.perf_counter() - replay_started
    latency_ms = [value / 1e6 for value in per_event_ns]

    return {
        "path": "Bloom filter -> DGIM per-host counter -> Flajolet-Martin",
        "events": len(events),
        "spike_threshold": SPIKE_THRESHOLD,
        "dgim_window_events": DGIM_WINDOW,
        "fm_hashes": FM_HASHES,
        "alerts": alerts,
        "distinct_attackers": len(distinct_attackers),
        "fm_distinct_attackers_estimate": round(fm.estimate(), 2),
        "total_seconds": round(total_seconds, 3),
        "throughput_events_per_sec": round(len(events) / total_seconds, 1) if total_seconds else None,
        "per_event_latency_ms": {
            "p50": round(percentile(latency_ms, 0.50), 4),
            "p95": round(percentile(latency_ms, 0.95), 4),
            "p99": round(percentile(latency_ms, 0.99), 4),
            "max": round(max(latency_ms), 4),
        },
        "notes": {
            "latency_scope": "file replay: algorithmic path only, no network/Kafka transport",
            "removed": "alert-latency tile removed; only per-event path latency is reported",
        },
    }


def main():
    args = base_parser(__doc__).parse_args()
    payload = run(args)
    write_artifact("benchmarks/streaming.json", payload,
                   generator="benchmarks.streaming_bench",
                   params={"sample_frac": args.sample_frac, "limit": args.limit},
                   rows=payload["events"])
    print(f"Streaming benchmark: {payload['throughput_events_per_sec']} events/s, "
          f"p95={payload['per_event_latency_ms']['p95']} ms")


if __name__ == "__main__":
    main()
