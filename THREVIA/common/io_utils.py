"""Small shared helpers: paths, artifact provenance, and JSONL event loading.

Every module is a plain script/package rooted at the project directory
(``THREVIA/``), matching the existing ``storage``/``graph``/``batch`` layout.
Import as ``from common.io_utils import ...`` after adding the project root to
``sys.path`` (the run scripts and ``pytest.ini`` already do this).
"""
from __future__ import annotations

import json
import os
import platform
import sys
import tempfile
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARTIFACTS_DIR = os.path.join(BASE_DIR, "artifacts")
RAW_PATH = os.path.join(BASE_DIR, "data", "raw", "network_traffic.json")
PROCESSED_DIR = os.path.join(BASE_DIR, "data", "processed")
BLACKLIST_PATH = os.path.join(BASE_DIR, "data", "reference", "malicious_ips.txt")


def ensure_project_root():
    """Make ``import storage``-style absolute imports work from anywhere."""
    if BASE_DIR not in sys.path:
        sys.path.insert(0, BASE_DIR)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def machine_info() -> dict:
    """Needed by the Benchmarks page so run numbers are interpretable."""
    info = {
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "cpu_cores": os.cpu_count(),
    }
    try:  # psutil is optional; fall back to platform-specific probes
        import psutil

        info["ram_gb"] = round(psutil.virtual_memory().total / (1024 ** 3), 1)
    except Exception:
        if os.name == "nt":
            try:
                import ctypes

                class MEMORYSTATUSEX(ctypes.Structure):
                    _fields_ = [
                        ("dwLength", ctypes.c_ulong),
                        ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong),
                        ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong),
                        ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong),
                        ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                    ]

                stat = MEMORYSTATUSEX()
                stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
                info["ram_gb"] = round(stat.ullTotalPhys / (1024 ** 3), 1)
            except Exception:
                info["ram_gb"] = None
        else:
            try:
                info["ram_gb"] = round(
                    os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / (1024 ** 3), 1
                )
            except Exception:
                info["ram_gb"] = None
    return info


def artifact_path(*parts: str) -> str:
    return os.path.join(ARTIFACTS_DIR, *parts)


def write_artifact(rel_path: str, payload: dict, generator: str, params: dict | None = None,
                   rows: int | None = None, data_summary: dict | None = None) -> dict:
    """Write ``artifacts/<rel_path>`` atomically with a provenance block.

    The returned dict is exactly what was serialized, so callers can print it.
    ``payload`` keys are kept at the top level; provenance lives under ``meta``
    so it can never collide with domain keys.
    """
    envelope = {
        "meta": {
            "schema_version": 1,
            "generated_at": utc_now(),
            "generator": generator,
            "params": params or {},
            "rows": rows,
            "machine": machine_info(),
            "data": data_summary or {},
        },
        **payload,
    }
    path = artifact_path(rel_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=2, default=_json_default)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return envelope


def read_artifact(rel_path: str):
    """Return the parsed artifact, or ``None`` when it has not been produced."""
    path = artifact_path(rel_path)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def _json_default(value):
    """numpy/pandas scalars -> native Python, so artifacts stay portable."""
    if hasattr(value, "item"):
        return value.item()
    if hasattr(value, "tolist"):
        return value.tolist()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def read_events(path: str = RAW_PATH, sample_frac: float = 1.0, limit: int | None = None,
                until: str | None = None):
    """Stream raw JSONL events.

    ``sample_frac`` is a deterministic hash-based subsample (not the first N
    rows) so dev runs still cover every day and attack class. ``until`` is an
    inclusive ISO date/time prefix used by leak-sensitive callers.
    """
    if not 0 < sample_frac <= 1:
        raise ValueError("sample_frac must be in (0, 1]")
    # 1.0 must return every row; hashing all rows would just be slower.
    use_hash = sample_frac < 1.0
    threshold = int(sample_frac * (2 ** 32))
    import hashlib

    count = 0
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if use_hash:
                digest = hashlib.md5(line[:200].encode("utf-8", "ignore")).digest()
                if int.from_bytes(digest[:4], "big") > threshold:
                    continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if until and event.get("timestamp", "") > until:
                continue
            yield event
            count += 1
            if limit is not None and count >= limit:
                return


def load_jsonl(path: str) -> list[dict]:
    records = []
    if not os.path.exists(path):
        return records
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def pct(values, q: float) -> float:
    """Percentile without numpy, used by the latency benchmark."""
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return float(ordered[idx])
