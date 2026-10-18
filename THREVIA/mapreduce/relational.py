"""Relational-algebra jobs: natural join, selection, projection, set operations.

Each function below runs the same mapper/reducer pair that a Hadoop Streaming
job would use, through a local pipe with an explicit key sort (the shuffle).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter, defaultdict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP_DIR = os.path.join(BASE_DIR, "mapreduce")


def _stream(mapper_name: str, reducer_name: str | None, payload: bytes,
            env_extra: dict | None = None) -> list[bytes]:
    env = dict(os.environ)
    env.update(env_extra or {})
    mapped = subprocess.run(
        [sys.executable, os.path.join(MAP_DIR, mapper_name)],
        input=payload, stdout=subprocess.PIPE, env=env, check=True,
    )
    if reducer_name is None:
        return [line for line in mapped.stdout.splitlines() if line.strip()]

    lines = [line for line in mapped.stdout.splitlines() if line.strip()]
    if reducer_name in ("join_reducer.py", "project_reducer.py", "setops_reducer.py"):
        lines.sort(key=lambda line: line.split(b"\t", 1)[0])
    reduced = subprocess.run(
        [sys.executable, os.path.join(MAP_DIR, reducer_name)],
        input=b"\n".join(lines) + b"\n", stdout=subprocess.PIPE, env=env, check=True,
    )
    return [line for line in reduced.stdout.splitlines() if line.strip()]


def join_flows_with_intel(flows, intel_ips) -> dict:
    """Natural join of flows with the threat-intel IP list, reduce-side."""
    payload = []
    for flow in flows:
        record = dict(flow)
        record["record_type"] = "flow"
        payload.append(json.dumps(record, sort_keys=True))
    for ip in intel_ips:
        payload.append(json.dumps({"record_type": "intel", "ip": ip}))
    raw = _stream("join_mapper.py", "join_reducer.py", ("\n".join(payload) + "\n").encode())

    matched = [json.loads(line) for line in raw]
    summaries = {}
    for row in matched:
        key = (row.get("src_ip"), row.get("dst_ip"), row.get("dst_port"),
               row.get("attack_type"), row.get("known_bad_ip"), row.get("match_field"))
        entry = summaries.get(key)
        timestamp = row.get("timestamp", "")
        if entry is None:
            summaries[key] = {
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "dst_port": row.get("dst_port"),
                "attack_type": row.get("attack_type"),
                "known_bad_ip": row.get("known_bad_ip"),
                "match_field": row.get("match_field"),
                "flows": 1,
                "bytes_sent": int(row.get("bytes_sent") or 0),
                "first_seen": timestamp,
                "last_seen": timestamp,
            }
        else:
            entry["flows"] += 1
            entry["bytes_sent"] += int(row.get("bytes_sent") or 0)
            entry["first_seen"] = min(entry["first_seen"], timestamp)
            entry["last_seen"] = max(entry["last_seen"], timestamp)

    contacts = sorted(summaries.values(), key=lambda row: -row["flows"])
    unique_flows = {
        (row.get("src_ip"), row.get("dst_ip"), row.get("src_port"),
         row.get("dst_port"), row.get("timestamp"))
        for row in matched
    }
    return {
        "matched_join_rows": len(matched),
        "matched_flows": len(unique_flows),
        "unique_contacts": len(contacts),
        "unique_known_bad_ips": len({row["known_bad_ip"] for row in matched}),
        "match_field_counts": dict(Counter(row["match_field"] for row in matched)),
        "contacts": contacts,
    }


def select_flows(flows, ports=(22, 53, 80, 443), min_bytes=1000) -> list[dict]:
    """Selection: dst_port in ``ports`` AND bytes_sent > ``min_bytes``."""
    payload = "\n".join(json.dumps(flow) for flow in flows) + "\n"
    env = {
        "SELECT_PORTS": ",".join(str(p) for p in ports),
        "SELECT_MIN_BYTES": str(min_bytes),
    }
    raw = _stream("select_mapper.py", None, payload.encode(), env)
    return [json.loads(line) for line in raw]


def project_unique_pairs(selected: list[dict]) -> list[dict]:
    """Projection onto (src_ip, dst_port) with duplicate elimination."""
    payload = "\n".join(json.dumps(row) for row in selected) + "\n"
    raw = _stream("project_mapper.py", "project_reducer.py", payload.encode())
    pairs = []
    for line in raw:
        src, port = line.decode().split("\t", 1)
        pairs.append({"src_ip": src, "dst_port": int(port)})
    return pairs


def attacker_sets(flows, day_a: str, day_b: str) -> dict:
    """Union/intersection/difference of attack source IPs on two days."""
    lines = []
    for flow in flows:
        timestamp = flow.get("timestamp", "")
        day = timestamp[:10]
        if day in (day_a, day_b) and flow.get("attack_type", "BENIGN") != "BENIGN":
            lines.append(f"{flow.get('src_ip')}\t{day}")

    raw = _stream("setops_mapper.py", "setops_reducer.py",
                  ("\n".join(lines) + "\n").encode(),
                  {"SETOPS_DAY_A": day_a, "SETOPS_DAY_B": day_b})
    members = defaultdict(set)
    for line in raw:
        ip, in_a, in_b = line.decode().split("\t")
        members[(in_a == "1", in_b == "1")].add(ip)

    union = members[(True, True)] | members[(True, False)] | members[(False, True)]
    intersection = members[(True, True)]
    difference = members[(False, True)]  # attackers on B that were not attackers on A
    return {
        "day_a": day_a,
        "day_b": day_b,
        "day_a_attackers": len(members[(True, False)] | members[(True, True)]),
        "day_b_attackers": len(members[(False, True)] | members[(True, True)]),
        "union": len(union),
        "intersection": len(intersection),
        "difference_b_minus_a": len(difference),
        "union_ips": sorted(union)[:200],
        "intersection_ips": sorted(intersection)[:200],
        "difference_ips": sorted(difference)[:200],
    }
