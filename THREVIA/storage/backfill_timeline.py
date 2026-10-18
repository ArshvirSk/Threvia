"""Backfill the (host, day) event timeline in Cassandra (or its file fallback).

    python -m storage.backfill_timeline --limit 5000 --hosts 50

Events are written to the column family described in docs/storage.md:
partition key (host, day), clustering column timestamp DESC. Only the most
active hosts are backfilled by default so the demo stays fast; pass --hosts 0
for every host in the window.
"""
from __future__ import annotations

import argparse
from collections import Counter

from common.io_utils import read_events
from storage.abstraction import get_timeline_store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=5000)
    parser.add_argument("--hosts", type=int, default=50,
                        help="backfill the N most active source hosts (0 = all)")
    parser.add_argument("--sample-frac", type=float, default=1.0)
    args = parser.parse_args()

    events = list(read_events(sample_frac=args.sample_frac, limit=args.limit))
    if not events:
        raise SystemExit("No events found")

    counts = Counter(event.get("src_ip") for event in events if event.get("src_ip"))
    selected = {host for host, _ in counts.most_common(args.hosts or len(counts))}
    store = get_timeline_store()

    written = 0
    for event in events:
        host = event.get("src_ip")
        day = (event.get("timestamp") or "")[:10]
        if host in selected and day:
            store.append_event(host, day, event.get("timestamp"), event)
            written += 1

    status = store.status()
    print(f"Backfilled {written:,} events for {len(selected)} hosts via {status['backend']}")
    if status["reason"]:
        print(f"Fallback reason: {status['reason']}")


if __name__ == "__main__":
    main()
