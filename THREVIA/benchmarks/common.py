"""Shared helpers for benchmark scripts."""
from __future__ import annotations

import argparse
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from common.io_utils import read_events  # noqa: E402


def base_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--sample-frac", type=float, default=1.0,
                        help="fraction of raw events to replay")
    parser.add_argument("--limit", type=int, default=None)
    return parser


def load(args) -> list[dict]:
    return list(read_events(sample_frac=args.sample_frac, limit=args.limit))


def rel_error(estimate: float, exact: float) -> float:
    if exact == 0:
        return 0.0 if estimate == 0 else float("inf")
    return abs(estimate - exact) / abs(exact)


def percentile(values, q: float):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return float(ordered[index])


def summarize_errors(errors) -> dict:
    finite = [e for e in errors if e != float("inf")]
    return {
        "mean_relative_error": round(sum(finite) / len(finite), 4) if finite else None,
        "median_relative_error": round(percentile(finite, 0.5), 4),
        "p95_relative_error": round(percentile(finite, 0.95), 4),
        "max_relative_error": round(max(finite), 4) if finite else None,
        "windows_measured": len(finite),
        "infinite_estimates": len(errors) - len(finite),
    }


def fmt_seconds(value: float) -> str:
    return f"{value:.4f}s"
