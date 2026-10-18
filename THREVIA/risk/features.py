"""Host × time-window feature engineering for the learned risk score.

Leakage rule (enforced by construction and by tests/test_risk_leakage.py):
a row for window *t* may only read events with timestamp < end of t.
Concretely:

  * traffic and stream features aggregate only events inside window t;
  * graph features come from a snapshot taken at (or before) the START of t,
    built from edges whose timestamps are strictly before that snapshot time;
  * cumulative "already flagged" sets include labels up to and including t
    (labels for t are known when predicting t+1);
  * the K-Means model and the high-risk cluster assignment are fitted on the
    training days only (``add_cluster_features``).
"""
from __future__ import annotations

import math
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

import networkx as nx
import numpy as np
import pandas as pd

from risk.config import ATTACK_TYPES, ATTACK_TO_STATE, STATE_SEVERITY, RiskConfig
from risk.labels import add_next_window_labels
from streaming.dgim import DGIMCounter
from streaming.flajolet_martin import FlajoletMartin

# Feature columns handed to the model (label-derived columns are excluded).
TRAFFIC_FEATURES = [
    "flows_sent", "flows_recv", "flows_total", "bytes_sent", "bytes_recv",
    "unique_dst", "unique_src", "unique_ports", "peer_count", "avg_duration",
]
STREAM_FEATURES = [
    "dgim_count", "dgim_trend", "fm_distinct_peers",
    "prev_attack_flows", "prev_attack_classes",
] + [f"prev_{t.lower()}" for t in ATTACK_TYPES]
GRAPH_FEATURES = [
    "out_degree", "in_degree", "pagerank", "betweenness",
    "community_size", "community_attack_frac", "hops_to_known_bad",
    "infection_exposure", "known_bad",
]
CLUSTER_FEATURES = ["cluster", "cluster_distance", "cluster_is_high_risk"]
MODEL_FEATURES = TRAFFIC_FEATURES + STREAM_FEATURES + GRAPH_FEATURES + CLUSTER_FEATURES


def _floor(dt: datetime, minutes: int) -> datetime:
    total = dt.hour * 60 + dt.minute
    floored = total - (total % minutes)
    return dt.replace(hour=floored // 60, minute=floored % 60, second=0, microsecond=0)


def _parse_ts(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _window_index(start: datetime, epoch: datetime, minutes: int) -> int:
    return int((start - epoch).total_seconds() // (minutes * 60))


def normalise_events(events) -> list[dict]:
    """Parse timestamps once and normalise the numeric fields."""
    out = []
    for event in events:
        ts = _parse_ts(event.get("timestamp"))
        src, dst = event.get("src_ip"), event.get("dst_ip")
        if ts is None or not src or not dst:
            continue
        out.append({
            "ts": ts,
            "src": src,
            "dst": dst,
            "attack_type": event.get("attack_type", "BENIGN"),
            "bytes_sent": int(event.get("bytes_sent") or 0),
            "bytes_recv": int(event.get("bytes_recv") or 0),
            "duration": float(event.get("duration") or 0.0),
            "dst_port": event.get("dst_port"),
        })
    out.sort(key=lambda e: e["ts"])
    return out


class GraphSnapshot:
    """Structural features of the communication graph at one point in time."""

    __slots__ = (
        "pagerank", "in_degree", "out_degree", "degree", "betweenness",
        "community", "community_members", "hops", "adjacency", "nodes",
        "edges", "communities",
    )

    def __init__(self):
        self.pagerank = {}
        self.in_degree = {}
        self.out_degree = {}
        self.degree = {}
        self.betweenness = {}
        self.community = {}
        self.community_members = {}
        self.hops = {}
        self.adjacency = {}
        self.nodes = 0
        self.edges = 0
        self.communities = 0

    def community_attack_fractions(self, flagged) -> dict:
        """Share of each community already involved in an attack (labels ≤ t)."""
        counts = Counter()
        for host in flagged:
            community = self.community.get(host)
            if community is not None:
                counts[community] += 1
        return {
            community: counts.get(community, 0) / len(members)
            for community, members in self.community_members.items()
            if members
        }


EMPTY_SNAPSHOT = GraphSnapshot()


def make_snapshot(edge_counts: Counter, cfg: RiskConfig, blacklist: set) -> GraphSnapshot:
    snap = GraphSnapshot()
    if not edge_counts:
        return snap

    graph = nx.DiGraph()
    for (src, dst), count in edge_counts.items():
        if graph.has_edge(src, dst):
            graph[src][dst]["weight"] += count
        else:
            graph.add_edge(src, dst, weight=count)

    snap.nodes = graph.number_of_nodes()
    snap.edges = graph.number_of_edges()

    snap.pagerank = nx.pagerank(graph, alpha=0.85, weight="weight", tol=1e-8, max_iter=200)
    snap.in_degree = dict(graph.in_degree())
    snap.out_degree = dict(graph.out_degree())

    undirected = graph.to_undirected()
    snap.degree = dict(undirected.degree())
    snap.adjacency = {node: set(neighbours) for node, neighbours in undirected.adjacency()}

    try:
        from networkx.algorithms.community import louvain_communities

        communities = louvain_communities(undirected, seed=cfg.seed)
    except Exception:  # pragma: no cover - very old networkx
        communities = list(nx.weakly_connected_components(graph))
    snap.communities = len(communities)
    for index, members in enumerate(communities):
        snap.community_members[index] = set(members)
        for node in members:
            snap.community[node] = index

    if snap.nodes > 2 and cfg.betweenness_sample > 0:
        k = min(cfg.betweenness_sample, snap.nodes)
        snap.betweenness = nx.betweenness_centrality(
            undirected, k=k, seed=cfg.seed, normalized=True
        )

    # Hops to the nearest blacklisted host, capped at max_hops.
    hops = {}
    queue = deque()
    for host in blacklist:
        if host in snap.adjacency:
            hops[host] = 0
            queue.append(host)
    while queue:
        node = queue.popleft()
        if hops[node] >= cfg.max_hops:
            continue
        for neighbour in snap.adjacency[node]:
            if neighbour not in hops:
                hops[neighbour] = hops[node] + 1
                queue.append(neighbour)
    snap.hops = hops
    return snap


def build_snapshots(events: list[dict], cfg: RiskConfig, blacklist: set) -> list[tuple[datetime, GraphSnapshot]]:
    """Hourly cumulative graph snapshots, built only from edges before each time."""
    if not events:
        return []
    step = timedelta(minutes=cfg.snapshot_minutes)
    boundary = _floor(events[0]["ts"], cfg.snapshot_minutes)
    last_ts = events[-1]["ts"]
    edge_counts = Counter()
    snapshots = []
    index = 0
    last_total = -1
    while boundary <= last_ts:
        while index < len(events) and events[index]["ts"] < boundary:
            event = events[index]
            edge_counts[(event["src"], event["dst"])] += 1
            index += 1
        total = sum(edge_counts.values())
        if total != last_total or not snapshots:
            snapshots.append((boundary, make_snapshot(edge_counts, cfg, blacklist)))
            last_total = total
        boundary += step
    return snapshots


def _new_entity() -> dict:
    return {
        "flows_sent": 0, "flows_recv": 0,
        "bytes_sent": 0, "bytes_recv": 0,
        "duration_sum": 0.0, "durations": 0,
        "dsts": set(), "srcs": set(), "ports": set(),
        "attack_flows": 0, "attack_src": 0, "attack_dst": 0,
        "attack_classes": set(),
    }


def _aggregate(normalised: list[dict], cfg: RiskConfig):
    """Group events into windows and accumulate per-host counters."""
    windows = {}
    # window -> host -> Counter(attack_type -> count)
    per_window_attack_src = defaultdict(lambda: defaultdict(Counter))
    per_window_attack_dst = defaultdict(lambda: defaultdict(Counter))

    for event in normalised:
        start = _floor(event["ts"], cfg.window_minutes)
        bucket = windows.get(start)
        if bucket is None:
            bucket = windows[start] = {"entities": {}}
        entities = bucket["entities"]

        src = entities.get(event["src"])
        if src is None:
            src = entities[event["src"]] = _new_entity()
        src["flows_sent"] += 1
        src["bytes_sent"] += event["bytes_sent"]
        src["duration_sum"] += event["duration"]
        src["durations"] += 1
        src["dsts"].add(event["dst"])
        src["ports"].add(event["dst_port"])

        dst = entities.get(event["dst"])
        if dst is None:
            dst = entities[event["dst"]] = _new_entity()
        dst["flows_recv"] += 1
        dst["bytes_recv"] += event["bytes_sent"]
        dst["bytes_sent"] += event["bytes_recv"]
        dst["duration_sum"] += event["duration"]
        dst["durations"] += 1
        dst["srcs"].add(event["src"])
        dst["ports"].add(event["dst_port"])

        if event["attack_type"] != "BENIGN":
            attack_type = event["attack_type"]
            src["attack_flows"] += 1
            src["attack_src"] += 1
            src["attack_classes"].add(attack_type)
            dst["attack_flows"] += 1
            dst["attack_dst"] += 1
            dst["attack_classes"].add(attack_type)
            per_window_attack_src[start][event["src"]][attack_type] += 1
            per_window_attack_dst[start][event["dst"]][attack_type] += 1

    return windows, per_window_attack_src, per_window_attack_dst


def _state_for(attack_classes) -> str:
    if not attack_classes:
        return "Normal"
    best = max(attack_classes, key=lambda a: STATE_SEVERITY.get(ATTACK_TO_STATE.get(a, "Normal"), 0))
    return ATTACK_TO_STATE.get(best, "Normal")


def build_feature_table(events, cfg: RiskConfig, blacklist: set | None = None) -> pd.DataFrame:
    """Build the raw (pre-KMeans) host×window table.

    ``events`` is any iterable of raw JSONL-style dicts. The returned frame has
    one row per (host, window) where the host had at least one flow, plus the
    next-window label columns. K-Means cluster columns are added separately by
    ``add_cluster_features`` because they must be fitted on training days only.
    """
    blacklist = blacklist or set()
    normalised = normalise_events(events)
    if not normalised:
        return pd.DataFrame()

    epoch = _floor(normalised[0]["ts"], cfg.window_minutes)
    windows, attack_src, attack_dst = _aggregate(normalised, cfg)
    snapshots = build_snapshots(normalised, cfg, blacklist)
    snapshot_times = [time for time, _ in snapshots]

    dgim = {}
    dgim_history = {}
    rows = []

    previous_start = None
    previous_idx = None
    flagged = set()  # hosts involved in an attack in any window up to and incl. t

    for start in sorted(windows):
        index = _window_index(start, epoch, cfg.window_minutes)
        entities = windows[start]["entities"]

        # Graph snapshot at or before the START of this window (leak-safe).
        position = bisect_right(snapshot_times, start) - 1
        snap = snapshots[position][1] if position >= 0 else EMPTY_SNAPSHOT

        # Add this window's labels to the cumulative flagged set before
        # computing exposure: labels for t are available when predicting t+1.
        flagged.update(attack_src.get(start, {}))
        flagged.update(attack_dst.get(start, {}))
        community_fractions = snap.community_attack_fractions(flagged)

        prev_src = attack_src.get(previous_start, {}) if previous_idx == index - 1 else {}
        prev_dst = attack_dst.get(previous_start, {}) if previous_idx == index - 1 else {}

        for host in sorted(entities):
            stats = entities[host]
            peers = stats["dsts"] | stats["srcs"]

            # DGIM: one bit per window the host was active, window of 12 slots.
            counter = dgim.get(host)
            if counter is None:
                counter = dgim[host] = DGIMCounter(cfg.dgim_window_windows)
            counter.advance_to(index, bit=1)
            dgim_count = counter.count()
            history = dgim_history.setdefault(host, deque(maxlen=3))
            history.append((index, dgim_count))
            if len(history) >= 2:
                (old_idx, old_count), (new_idx, new_count) = history[0], history[-1]
                span = max(1, new_idx - old_idx)
                dgim_trend = (new_count - old_count) / span
            else:
                dgim_trend = 0.0

            fm = FlajoletMartin(num_hashes=16)
            for peer in peers:
                fm.add(peer)

            community = snap.community.get(host)
            neighbours = snap.adjacency.get(host, ())
            if neighbours:
                exposure = len(neighbours & flagged) / len(neighbours)
            else:
                exposure = 0.0

            attacks_prev = Counter()
            for attack_type, count in prev_src.get(host, {}).items():
                attacks_prev[attack_type] += count
            for attack_type, count in prev_dst.get(host, {}).items():
                attacks_prev[attack_type] += count

            rows.append({
                "host": host,
                "window_start": start.isoformat(),
                "window_idx": index,
                "day": start.date().isoformat(),
                "flows_sent": stats["flows_sent"],
                "flows_recv": stats["flows_recv"],
                "flows_total": stats["flows_sent"] + stats["flows_recv"],
                "bytes_sent": stats["bytes_sent"],
                "bytes_recv": stats["bytes_recv"],
                "unique_dst": len(stats["dsts"]),
                "unique_src": len(stats["srcs"]),
                "unique_ports": len(stats["ports"]),
                "peer_count": len(peers),
                "avg_duration": stats["duration_sum"] / stats["durations"] if stats["durations"] else 0.0,
                "known_bad": int(host in blacklist),
                "out_degree": snap.out_degree.get(host, 0),
                "in_degree": snap.in_degree.get(host, 0),
                "pagerank": snap.pagerank.get(host, 0.0),
                "betweenness": snap.betweenness.get(host, 0.0),
                "community_id": community if community is not None else -1,
                "community_size": len(snap.community_members.get(community, ())),
                "community_attack_frac": community_fractions.get(community, 0.0),
                "hops_to_known_bad": snap.hops.get(host, cfg.max_hops + 1),
                "infection_exposure": exposure,
                "dgim_count": dgim_count,
                "dgim_trend": dgim_trend,
                "fm_distinct_peers": fm.estimate(),
                "attack_flows_now": stats["attack_flows"],
                "attack_as_src_now": stats["attack_src"],
                "attack_as_dst_now": stats["attack_dst"],
                "state_now": _state_for(stats["attack_classes"]),
                "prev_attack_flows": sum(attacks_prev.values()),
                "prev_attack_classes": len(attacks_prev),
                **{f"prev_{t.lower()}": attacks_prev.get(t, 0) for t in ATTACK_TYPES},
            })

        previous_start = start
        previous_idx = index

    table = pd.DataFrame(rows)
    if table.empty:
        return table

    table["bytes_total"] = table["bytes_sent"] + table["bytes_recv"]
    table = add_next_window_labels(table)
    return table


def add_cluster_features(table: pd.DataFrame, cfg: RiskConfig, train_mask=None):
    """Fit K-Means on training windows only and attach cluster columns.

    Returns ``(table, info)`` where info documents the high-risk cluster and
    per-cluster attack rates for the UI.
    """
    from sklearn.cluster import KMeans
    from sklearn.preprocessing import StandardScaler

    if table.empty:
        return table, {}

    train_mask = table["label_next"].isin([0, 1]) if train_mask is None else train_mask
    fit_rows = table[train_mask]
    if fit_rows.empty:
        fit_rows = table

    raw = ["flows_total", "bytes_total", "peer_count", "unique_ports", "avg_duration"]
    values = np.log1p(np.maximum(table[raw].to_numpy(dtype=float), 0.0))
    scaler = StandardScaler().fit(np.log1p(np.maximum(fit_rows[raw].to_numpy(dtype=float), 0.0)))
    scaled = scaler.transform(values)

    k = min(cfg.kmeans_k, len(fit_rows), len(table))
    if k < 2:
        table["cluster"] = 0
        table["cluster_distance"] = 0.0
        table["cluster_risk_rate"] = float(table.loc[train_mask, "label_next"].mean()) if train_mask.any() else 0.0
        table["cluster_is_high_risk"] = 0
        return table, {"k": 1, "high_risk_cluster": None, "cluster_risk_rate": {}}

    fit_scaled = scaler.transform(np.log1p(np.maximum(fit_rows[raw].to_numpy(dtype=float), 0.0)))
    model = KMeans(n_clusters=k, random_state=cfg.seed, n_init=10)
    model.fit(fit_scaled)

    labels = model.predict(scaled)
    distances = model.transform(scaled)
    table["cluster"] = labels
    table["cluster_distance"] = distances[np.arange(len(table)), labels]

    rates = {}
    labelled = table[train_mask]
    for cluster in range(k):
        subset = labelled[labelled["cluster"] == cluster]
        rates[cluster] = float(subset["label_next"].mean()) if len(subset) else 0.0
    high_risk = max(rates, key=rates.get) if rates else None
    table["cluster_risk_rate"] = table["cluster"].map(rates).astype(float)
    table["cluster_is_high_risk"] = (table["cluster"] == high_risk).astype(int) if high_risk is not None else 0

    info = {
        "k": k,
        "high_risk_cluster": int(high_risk) if high_risk is not None else None,
        "cluster_risk_rate": {int(c): round(r, 4) for c, r in rates.items()},
    }
    return table, info


def split_masks(table: pd.DataFrame, cfg: RiskConfig) -> dict:
    return {
        "train": table["day"].isin(cfg.train_days),
        "val": table["day"].isin(cfg.val_days),
        "test": table["day"].isin(cfg.test_days),
        "labelled": table["label_next"].isin([0, 1]),
    }
