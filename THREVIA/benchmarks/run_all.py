"""Run every benchmark and write artifacts/benchmarks/*.json.

    python -m benchmarks.run_all
    python -m benchmarks.run_all --sample-frac 0.3   # fast dev run

All numbers shown on the Benchmarks page come from these JSON files; nothing
is hard-coded in the UI.
"""
from __future__ import annotations

import time

from benchmarks import (bloom_bench, dgim_bench, fm_bench,
                        scalability_bench, streaming_bench)
from benchmarks.common import base_parser
from common.io_utils import write_artifact

MODULES = [
    ("bloom", bloom_bench, "benchmarks/bloom.json"),
    ("fm", fm_bench, "benchmarks/fm.json"),
    ("dgim", dgim_bench, "benchmarks/dgim.json"),
    ("scalability", scalability_bench, "benchmarks/scalability.json"),
    ("streaming", streaming_bench, "benchmarks/streaming.json"),
]


def main():
    args = base_parser(__doc__).parse_args()
    started = time.time()
    print(f"Running {len(MODULES)} benchmarks (sample_frac={args.sample_frac})")
    for name, module, path in MODULES:
        step = time.time()
        payload = module.run(args)
        rows = payload.get("events") or len(payload.get("results", payload.get("configurations", [])))
        write_artifact(
            path, payload, generator=f"benchmarks.{name}_bench",
            params={"sample_frac": args.sample_frac, "limit": args.limit},
            rows=rows if isinstance(rows, int) else None,
        )
        print(f"  {name}: {time.time() - step:.1f}s -> {path}")
    print(f"All benchmarks finished in {time.time() - started:.1f}s")


if __name__ == "__main__":
    main()
