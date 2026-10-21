"""Host x attack-type implicit-feedback matrices.

Two entity choices are supported:

  * ``dest``     rows = destination hosts (the textbook formulation: what has
                 been aimed at this host)
  * ``involved`` rows = any host involved in the attack, as source or victim

``dest`` is the literal spec, but CICIDS2017 sends almost every attack class at
the single victim 192.168.10.50, so that matrix has ~9 rows. The pipeline
reports both and uses ``involved`` by default; see docs/FEATURES.md.

Values are log(1 + flow count) as required: implicit ALS treats the value as
confidence, so raw counts would let 7,000 DoS flows drown everything.
"""
from __future__ import annotations

from collections import Counter, defaultdict

import numpy as np

from risk.config import ATTACK_TYPES


def build_matrix(events, days, role: str = "involved"):
    """Return (hosts, attack_types, values, raw_counts) for the given days."""
    if role not in ("dest", "involved"):
        raise ValueError("role must be 'dest' or 'involved'")
    days = set(days)
    counts = defaultdict(Counter)
    for event in events:
        if event.get("attack_type", "BENIGN") == "BENIGN":
            continue
        if event.get("timestamp", "")[:10] not in days:
            continue
        attack_type = event["attack_type"]
        if attack_type not in ATTACK_TYPES:
            continue
        if role == "dest":
            hosts_involved = {event.get("dst_ip")}
        else:
            hosts_involved = {event.get("src_ip"), event.get("dst_ip")}
        for host in hosts_involved:
            if host:
                counts[host][attack_type] += 1

    hosts = sorted(counts)
    raw = np.zeros((len(hosts), len(ATTACK_TYPES)), dtype=float)
    for i, host in enumerate(hosts):
        for j, attack_type in enumerate(ATTACK_TYPES):
            raw[i, j] = counts[host].get(attack_type, 0)
    values = np.log1p(raw)
    return hosts, list(ATTACK_TYPES), values, raw


def observed_types(events, days, role: str = "involved") -> dict[str, set]:
    """Hosts -> set of attack types observed on the evaluation days."""
    days = set(days)
    observed = defaultdict(set)
    for event in events:
        if event.get("attack_type", "BENIGN") == "BENIGN":
            continue
        if event.get("timestamp", "")[:10] not in days:
            continue
        attack_type = event["attack_type"]
        if attack_type not in ATTACK_TYPES:
            continue
        hosts_involved = ({event.get("dst_ip")} if role == "dest"
                          else {event.get("src_ip"), event.get("dst_ip")})
        for host in hosts_involved:
            if host:
                observed[host].add(attack_type)
    return dict(observed)


def host_features(events, days) -> tuple[list[str], np.ndarray]:
    """Content features per host, from benign + attack flows on ``days``.

    These are behavioural descriptors (volume, breadth, port spread, attack
    share) used by the content-based recommender, not the risk model features.
    """
    from collections import defaultdict as dd

    days = set(days)
    stats = dd(lambda: {
        "flows": 0, "bytes": 0, "peers": set(), "ports": set(),
        "duration": 0.0, "attacks": 0,
    })
    for event in events:
        if event.get("timestamp", "")[:10] not in days:
            continue
        src, dst = event.get("src_ip"), event.get("dst_ip")
        if not src or not dst:
            continue
        for host, peer in ((src, dst), (dst, src)):
            entry = stats[host]
            entry["flows"] += 1
            entry["bytes"] += int(event.get("bytes_sent") or 0) + int(event.get("bytes_recv") or 0)
            entry["peers"].add(peer)
            entry["ports"].add(event.get("dst_port"))
            entry["duration"] += float(event.get("duration") or 0.0)
            if event.get("attack_type", "BENIGN") != "BENIGN":
                entry["attacks"] += 1

    hosts = sorted(stats)
    rows = []
    for host in hosts:
        entry = stats[host]
        flows = max(entry["flows"], 1)
        rows.append([
            np.log1p(entry["flows"]),
            np.log1p(entry["bytes"]),
            np.log1p(len(entry["peers"])),
            np.log1p(len(entry["ports"])),
            entry["duration"] / flows,
            entry["attacks"] / flows,
        ])
    return hosts, np.asarray(rows, dtype=float)


def scale_features(features) -> np.ndarray:
    from sklearn.preprocessing import StandardScaler

    return StandardScaler().fit_transform(features)


def content_scores(target_host: str, hosts, scaled_features, binary_types) -> np.ndarray:
    """Cosine-similarity-weighted type scores for one host.

    ``scaled_features`` must already be standardised (call ``scale_features``
    once) so scoring many hosts does not refit the scaler per host.
    """
    from sklearn.metrics.pairwise import cosine_similarity

    if target_host not in hosts or len(hosts) < 2:
        return np.zeros(binary_types.shape[1])
    index = hosts.index(target_host)
    similarities = cosine_similarity(scaled_features[index:index + 1], scaled_features).ravel()
    similarities[index] = 0.0  # never recommend from the host to itself
    weight = similarities.sum()
    if weight <= 0:
        return np.zeros(binary_types.shape[1])
    return (similarities @ binary_types) / weight
